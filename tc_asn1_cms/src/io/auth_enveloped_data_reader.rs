use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;

use tc_asn1::{Asn1Integer, Asn1OctetString, Asn1Reader, Asn1SetOf, DecodingContext};
use tc_asn1_x500::Attribute;

use super::EncryptedContentInfoReader;
use super::support::{Ahead, Slot, check_sequence, guard_read, misuse, read_failed};
use crate::content::OriginatorInfo;
use crate::recipient::RecipientInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    Version,
    Originator,
    Recipients,
    // authEncryptedContentInfo is open in a child reader
    Info,
    AuthAttrs,
    Mac,
    UnauthAttrs,
}

/// Reads an `AuthEnvelopedData` (RFC 5083) field by field from the reader.
///
/// Every field method is called once, in schema order; an OPTIONAL field
/// gives `None` when absent. `authEncryptedContentInfo` is a child reader, so
/// encrypted content of any size is read as a stream; DER, CER and BER are
/// all read. `recipientInfos` is read whole, as a SET OF is: under DER its
/// order is checked.
///
/// The `mac` comes after the content: decrypted content is not authentic
/// until the tag checks out, so it is not to be released before then.
///
/// ```text
/// AuthEnvelopedData ::= SEQUENCE {                  -- init
///     version CMSVersion,                           -- read_version
///     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
///                                                   -- read_originator_info
///     recipientInfos RecipientInfos,                -- read_recipient_infos
///     authEncryptedContentInfo EncryptedContentInfo,
///                                                   -- auth_encrypted_content_info
///     authAttrs [1] IMPLICIT AuthAttributes OPTIONAL,
///                                                   -- read_auth_attrs
///     mac MessageAuthenticationCode,                -- read_mac
///     unauthAttrs [2] IMPLICIT UnauthAttributes OPTIONAL }
///                                                   -- read_unauth_attrs
///                                                   -- finish
/// RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo
/// MessageAuthenticationCode ::= OCTET STRING
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Read};
/// use tc_asn1::{Asn1OctetString, Asn1Reader, DecodingContext, DecodingOptions};
/// use tc_asn1::{Encode, EncodingOptions};
/// use tc_asn1_cms::content::{AuthEnvelopedData, ContentType, EncryptedContentInfo};
/// use tc_asn1_cms::io::AuthEnvelopedDataReader;
/// use tc_asn1_cms::recipient::{KekIdentifier, KekRecipientInfo};
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The input may be a file or a socket; DER from memory here
/// let kek = KekRecipientInfo::new(
///     KekIdentifier::new(Asn1OctetString::new(b"kek-1")),
///     AlgorithmIdentifier::new("2.16.840.1.101.3.4.1.5".parse()?),
///     Asn1OctetString::new(&[0x66; 24]),
/// );
/// let encoded = AuthEnvelopedData::new(
///     vec![kek.into()],
///     EncryptedContentInfo::new(
///         ContentType::DATA.oid(),
///         AlgorithmIdentifier::new("2.16.840.1.101.3.4.1.46".parse()?),
///     )
///     .with_encrypted_content(Asn1OctetString::new(&[0xC3; 2500])),
///     Asn1OctetString::new(&[0x7A; 16]),
/// )
/// .encode_to_vec(&EncodingOptions::DER)?;
///
/// let mut context = DecodingContext::new(DecodingOptions::default());
/// let mut reader = Asn1Reader::new(&encoded[..], DecodingOptions::default());
/// reader.read()?;
///
/// let mut enveloped = AuthEnvelopedDataReader::new(&mut reader, &context);
/// enveloped.init()?;
/// let version = enveloped.read_version(&mut context)?;
/// let originator = enveloped.read_originator_info(&mut context)?;
/// // Find the recipient the content-authenticated-encryption key is for
/// let recipients = enveloped.read_recipient_infos(&mut context)?;
///
/// // authEncryptedContentInfo is a stream of its own; decrypt the content as it comes
/// let info = enveloped.auth_encrypted_content_info()?;
/// let content_type = info.read_content_type(&mut context)?;
/// let algorithm = info.read_content_encryption_algorithm(&mut context)?;
/// if let Some(content) = info.encrypted_content()? {
///     let mut ciphertext = Vec::new();
///     content.read_to_end(&mut ciphertext)?;
/// }
///
/// // read_auth_attrs ends authEncryptedContentInfo first
/// let auth_attrs = enveloped.read_auth_attrs(&mut context)?;
/// // Check the tag before the decrypted content is used
/// let mac = enveloped.read_mac(&mut context)?;
/// let unauth_attrs = enveloped.read_unauth_attrs(&mut context)?;
/// enveloped.finish()?;
/// # Ok::<(), io::Error>(())
/// ```
pub struct AuthEnvelopedDataReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    slot: Slot<A, EncryptedContentInfoReader<R, A>>,
    ahead: Ahead,
    // Whether DER applies, from the context new was given
    der: bool,
    step: Step,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> AuthEnvelopedDataReader<R, A> {
    /// Takes the reader, and from `context` whether DER applies; the fields
    /// take the context again, and so do those of the child reader. Nothing
    /// is read until [`init`](Self::init). Constant time: reads nothing.
    pub fn new(reader: A, context: &DecodingContext) -> Self {
        Self::with_der(reader, context.is_der())
    }

    pub(super) fn with_der(reader: A, der: bool) -> Self {
        Self {
            slot: Slot::Here(reader),
            ahead: Ahead::Unread,
            der,
            step: Step::New,
            _read: PhantomData,
        }
    }

    /// Checks the SEQUENCE the reader is at, once `read` has given its
    /// `Begin`. Called once, first. Another tag is `UnexpectedTag`; under DER
    /// a length not in the DER form is `NotDer`. Variable time: branches only
    /// on the encoding structure.
    pub fn init(&mut self) -> io::Result<()> {
        if self.step != Step::New {
            return Err(misuse("init once, first"));
        }
        let der = self.der;
        let result = check_sequence(self.reader()?, der);
        guard_read(&mut self.slot, result)?;
        self.step = Step::Init;
        Ok(())
    }

    /// The `version` field, decoded under `context`, right after
    /// [`init`](Self::init). A SEQUENCE that ends first is `UnexpectedEof`.
    /// Variable time: branches only on the encoding structure.
    pub fn read_version(&mut self, context: &mut DecodingContext) -> io::Result<Asn1Integer> {
        if self.step != Step::Init {
            return Err(misuse("read_version right after init"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let version = self.ahead.field(reader, context);
        let version = guard_read(&mut self.slot, version)?;
        self.step = Step::Version;
        Ok(version)
    }

    /// The `originatorInfo` field, decoded under `context`, right after
    /// [`read_version`](Self::read_version). `None` when it is absent.
    /// Variable time: branches only on the encoding structure.
    pub fn read_originator_info(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Option<OriginatorInfo>> {
        if self.step != Step::Version {
            return Err(misuse("read_originator_info right after read_version"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let originator = self.ahead.field_implicit_opt(reader, &[0xA0], context);
        let originator = guard_read(&mut self.slot, originator)?;
        self.step = Step::Originator;
        Ok(originator)
    }

    /// The `recipientInfos` field, decoded whole under `context`, right after
    /// [`read_originator_info`](Self::read_originator_info). A SEQUENCE that
    /// ends first is `UnexpectedEof`. Variable time: branches only on the
    /// encoding structure.
    pub fn read_recipient_infos(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Asn1SetOf<RecipientInfo>> {
        if self.step != Step::Originator {
            return Err(misuse(
                "read_recipient_infos right after read_originator_info",
            ));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let recipients = self.ahead.field(reader, context);
        let recipients = guard_read(&mut self.slot, recipients)?;
        self.step = Step::Recipients;
        Ok(recipients)
    }

    /// The `authEncryptedContentInfo` field as a child reader, right after
    /// [`read_recipient_infos`](Self::read_recipient_infos), already
    /// [`init`](EncryptedContentInfoReader::init)ed; every call gives the
    /// same reader. [`read_auth_attrs`](Self::read_auth_attrs) ends it. A
    /// SEQUENCE that ends first is `UnexpectedEof`; the child's `init`
    /// refusals are its own. Variable time: branches only on the encoding
    /// structure.
    pub fn auth_encrypted_content_info(
        &mut self,
    ) -> io::Result<&mut EncryptedContentInfoReader<R, A>> {
        match self.step {
            Step::Recipients => {
                let reader = self.slot.here(read_failed)?.borrow_mut();
                let result = self.ahead.take(reader);
                guard_read(&mut self.slot, result)?;
                let der = self.der;
                self.slot.open(read_failed, |reader| {
                    let mut info = EncryptedContentInfoReader::with_der(reader, der);
                    info.init()?;
                    Ok(info)
                })?;
                self.step = Step::Info;
            }
            Step::Info => {}
            _ => {
                return Err(misuse(
                    "auth_encrypted_content_info right after read_recipient_infos",
                ));
            }
        }
        self.slot.child(read_failed)
    }

    /// The `authAttrs` field, decoded under `context`, once the child reader
    /// from [`auth_encrypted_content_info`](Self::auth_encrypted_content_info)
    /// has read its `contentEncryptionAlgorithm`; the child is ended first,
    /// what is left of its content skipped. `None` when it is absent.
    /// Variable time: branches only on the encoding structure.
    pub fn read_auth_attrs(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Option<Asn1SetOf<Attribute>>> {
        if self.step != Step::Info {
            return Err(misuse("read_auth_attrs after auth_encrypted_content_info"));
        }
        self.slot.close(
            read_failed,
            "read_auth_attrs once authEncryptedContentInfo has read its algorithm",
        )?;
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let attrs = self.ahead.field_implicit_opt(reader, &[0xA1], context);
        let attrs = guard_read(&mut self.slot, attrs)?;
        self.step = Step::AuthAttrs;
        Ok(attrs)
    }

    /// The `mac` field, decoded under `context`, right after
    /// [`read_auth_attrs`](Self::read_auth_attrs). A SEQUENCE that ends first
    /// is `UnexpectedEof`. Variable time: branches only on the encoding
    /// structure; the tag is to be compared in constant time by the caller.
    pub fn read_mac(&mut self, context: &mut DecodingContext) -> io::Result<Asn1OctetString> {
        if self.step != Step::AuthAttrs {
            return Err(misuse("read_mac right after read_auth_attrs"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let mac = self.ahead.field(reader, context);
        let mac = guard_read(&mut self.slot, mac)?;
        self.step = Step::Mac;
        Ok(mac)
    }

    /// The `unauthAttrs` field, decoded under `context`, right after
    /// [`read_mac`](Self::read_mac). `None` when it is absent. Variable time:
    /// branches only on the encoding structure.
    pub fn read_unauth_attrs(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Option<Asn1SetOf<Attribute>>> {
        if self.step != Step::Mac {
            return Err(misuse("read_unauth_attrs right after read_mac"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let attrs = self.ahead.field_implicit_opt(reader, &[0xA2], context);
        let attrs = guard_read(&mut self.slot, attrs)?;
        self.step = Step::UnauthAttrs;
        Ok(attrs)
    }

    pub(super) fn is_finishable(&self) -> bool {
        self.step == Step::UnauthAttrs
    }

    /// Reads the end of the SEQUENCE and gives back the reader, past this
    /// value. Called after [`read_unauth_attrs`](Self::read_unauth_attrs).
    /// An element after the last field is `InvalidData`. Variable time:
    /// branches only on the encoding structure.
    pub fn finish(mut self) -> io::Result<A> {
        if !self.is_finishable() {
            return Err(misuse("finish after read_unauth_attrs"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let result = self.ahead.end(reader);
        guard_read(&mut self.slot, result)?;
        self.slot
            .into_held(read_failed, "finish after read_unauth_attrs")
    }

    fn reader(&mut self) -> io::Result<&mut Asn1Reader<R>> {
        Ok(self.slot.here(read_failed)?.borrow_mut())
    }
}

#[cfg(test)]
mod tests {
    use tc_asn1::{Asn1Writer, Encode, EncodingOptions};

    use super::*;
    use crate::content::AuthEnvelopedData;
    use crate::fixtures::{attribute, crl, encrypted_content, recipients};
    use crate::io::AuthEnvelopedDataWriter;
    use crate::io::testing::{ber, der, read_encrypted, started, write_encrypted};
    use crate::test_util::{Failure, failure};

    fn mac() -> Asn1OctetString {
        Asn1OctetString::new(&[0x7A; 16])
    }

    // With every optional field when `full`, none otherwise
    fn value(full: bool) -> AuthEnvelopedData {
        let value = AuthEnvelopedData::new(recipients(), encrypted_content(), mac());
        if full {
            value
                .with_originator_info(OriginatorInfo::new().with_crls(vec![crl().into()]))
                .with_auth_attrs(vec![attribute()])
                .with_unauth_attrs(vec![attribute()])
        } else {
            value
        }
    }

    fn read_back(encoding: &[u8], context: &mut DecodingContext) -> io::Result<AuthEnvelopedData> {
        let mut reader = started(encoding);
        let mut enveloped = AuthEnvelopedDataReader::new(&mut reader, context);
        enveloped.init()?;
        let version = enveloped.read_version(context)?;
        let originator = enveloped.read_originator_info(context)?;
        let recipients = enveloped.read_recipient_infos(context)?;
        let info = read_encrypted(enveloped.auth_encrypted_content_info()?, context)?;
        let auth_attrs = enveloped.read_auth_attrs(context)?;
        let mac = enveloped.read_mac(context)?;
        let unauth_attrs = enveloped.read_unauth_attrs(context)?;
        enveloped.finish()?;
        let mut value = AuthEnvelopedData::new(recipients.members().to_vec(), info, mac);
        if let Some(originator) = originator {
            value = value.with_originator_info(originator);
        }
        if let Some(attrs) = auth_attrs {
            value = value.with_auth_attrs(attrs.members().to_vec());
        }
        if let Some(attrs) = unauth_attrs {
            value = value.with_unauth_attrs(attrs.members().to_vec());
        }
        assert_eq!(version, value.version());
        Ok(value)
    }

    fn written(value: &AuthEnvelopedData) -> Vec<u8> {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut enveloped = AuthEnvelopedDataWriter::new(&mut writer, &EncodingOptions::CER);
        enveloped.init().unwrap();
        enveloped.write_version(&value.version()).unwrap();
        if let Some(originator) = value.originator_info() {
            enveloped.write_originator_info(originator).unwrap();
        }
        enveloped
            .write_recipient_infos(&Asn1SetOf::new(value.recipient_infos().to_vec()))
            .unwrap();
        let info = enveloped.auth_encrypted_content_info().unwrap();
        write_encrypted(info, value.auth_encrypted_content_info()).unwrap();
        if let Some(attrs) = value.auth_attrs() {
            enveloped
                .write_auth_attrs(&Asn1SetOf::new(attrs.to_vec()))
                .unwrap();
        }
        enveloped.write_mac(value.mac()).unwrap();
        if let Some(attrs) = value.unauth_attrs() {
            enveloped
                .write_unauth_attrs(&Asn1SetOf::new(attrs.to_vec()))
                .unwrap();
        }
        enveloped.finish().unwrap();
        writer.into_inner()
    }

    #[test]
    fn a_der_encoding_reads_back_field_by_field_with_or_without_the_optional_fields() {
        for full in [false, true] {
            let encoding = value(full).encode_to_vec(&EncodingOptions::DER).unwrap();
            assert_eq!(read_back(&encoding, &mut der()).unwrap(), value(full));
        }
    }

    #[test]
    fn a_stream_written_under_cer_reads_back_field_by_field() {
        for full in [false, true] {
            let read = read_back(&written(&value(full)), &mut ber()).unwrap();
            assert_eq!(read, value(full));
        }
    }

    #[test]
    fn read_auth_attrs_before_the_child_reads_its_algorithm_keeps_the_reader() {
        let encoding = value(true).encode_to_vec(&EncodingOptions::DER).unwrap();
        let mut context = der();
        let mut reader = started(&encoding);
        let mut enveloped = AuthEnvelopedDataReader::new(&mut reader, &context);
        enveloped.init().unwrap();
        enveloped.read_version(&mut context).unwrap();
        enveloped.read_originator_info(&mut context).unwrap();
        enveloped.read_recipient_infos(&mut context).unwrap();
        enveloped.auth_encrypted_content_info().unwrap();
        assert_eq!(
            enveloped.read_auth_attrs(&mut context).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let info = enveloped.auth_encrypted_content_info().unwrap();
        info.read_content_type(&mut context).unwrap();
        info.read_content_encryption_algorithm(&mut context)
            .unwrap();
        enveloped.read_auth_attrs(&mut context).unwrap();
        assert_eq!(enveloped.read_mac(&mut context).unwrap(), mac());
        enveloped.read_unauth_attrs(&mut context).unwrap();
        enveloped.finish().unwrap();
        assert_eq!(reader.read().unwrap(), None);
    }

    #[test]
    fn a_missing_mac_is_unexpected_eof() {
        let full = value(false).encode_to_vec(&EncodingOptions::DER).unwrap();
        // the mac is last: 04 10 and 16 octets
        let mut encoding = full[..full.len() - 18].to_vec();
        let length = u16::from_be_bytes([encoding[2], encoding[3]]) - 18;
        encoding[2..4].copy_from_slice(&length.to_be_bytes());
        assert_eq!(
            failure(read_back(&encoding, &mut ber())),
            Err(Failure::Kind(io::ErrorKind::UnexpectedEof))
        );
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let encoding = value(false).encode_to_vec(&EncodingOptions::DER).unwrap();
        let mut context = der();
        let mut reader = started(&encoding);
        let mut enveloped = AuthEnvelopedDataReader::new(&mut reader, &context);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        enveloped.init().unwrap();
        enveloped.read_version(&mut context).unwrap();
        enveloped.read_originator_info(&mut context).unwrap();
        enveloped.read_recipient_infos(&mut context).unwrap();
        assert_eq!(
            kind(enveloped.read_mac(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        let info = enveloped.auth_encrypted_content_info().unwrap();
        info.read_content_type(&mut context).unwrap();
        info.read_content_encryption_algorithm(&mut context)
            .unwrap();
        assert_eq!(
            kind(enveloped.read_unauth_attrs(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        enveloped.read_auth_attrs(&mut context).unwrap();
        assert_eq!(
            kind(enveloped.finish().map(drop)),
            io::ErrorKind::InvalidInput
        );
    }
}
