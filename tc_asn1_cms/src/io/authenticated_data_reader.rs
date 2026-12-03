use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;

use tc_asn1::{Asn1Integer, Asn1OctetString, Asn1Reader, Asn1SetOf, DecodingContext};
use tc_asn1_x500::Attribute;
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::EncapsulatedContentInfoReader;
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
    MacAlgorithm,
    DigestAlgorithm,
    // encapContentInfo is open in a child reader
    Info,
    AuthAttrs,
    Mac,
    UnauthAttrs,
}

/// Reads an `AuthenticatedData` (RFC 5652 §9.1) field by field from the
/// reader.
///
/// Every field method is called once, in schema order; an OPTIONAL field
/// gives `None` when absent. `encapContentInfo` is a child reader, so content
/// of any size is read as a stream and can be MACed as it comes; DER, CER and
/// BER are all read. `recipientInfos` is read whole, as a SET OF is: under
/// DER its order is checked.
///
/// The `mac` comes after the content: the content is not authentic until it
/// checks out, so it is not to be released before then.
///
/// ```text
/// AuthenticatedData ::= SEQUENCE {                  -- init
///     version CMSVersion,                           -- read_version
///     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
///                                                   -- read_originator_info
///     recipientInfos RecipientInfos,                -- read_recipient_infos
///     macAlgorithm MessageAuthenticationCodeAlgorithm,
///                                                   -- read_mac_algorithm
///     digestAlgorithm [1] DigestAlgorithmIdentifier OPTIONAL,
///                                                   -- read_digest_algorithm
///     encapContentInfo EncapsulatedContentInfo,     -- encap_content_info
///     authAttrs [2] IMPLICIT AuthAttributes OPTIONAL,
///                                                   -- read_auth_attrs
///     mac MessageAuthenticationCode,                -- read_mac
///     unauthAttrs [3] IMPLICIT UnauthAttributes OPTIONAL }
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
/// use tc_asn1::{Asn1Any, Asn1OctetString, Asn1Reader, DecodingContext, DecodingOptions};
/// use tc_asn1::{Encode, EncodingOptions, tag};
/// use tc_asn1_cms::content::{AuthenticatedData, ContentInfo, ContentType};
/// use tc_asn1_cms::io::AuthenticatedDataReader;
/// use tc_asn1_cms::recipient::{KekIdentifier, KekRecipientInfo};
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The input may be a file or a socket; DER from memory here
/// let kek = KekRecipientInfo::new(
///     KekIdentifier::new(Asn1OctetString::new(b"kek-1")),
///     AlgorithmIdentifier::new("2.16.840.1.101.3.4.1.5".parse()?),
///     Asn1OctetString::new(&[0x66; 24]),
/// );
/// let encoded = AuthenticatedData::new(
///     vec![kek.into()],
///     AlgorithmIdentifier::new("1.2.840.113549.2.9".parse()?),
///     ContentInfo::new(ContentType::DATA.oid())
///         .with_content(Asn1Any::primitive(tag::OCTET_STRING, b"hello")),
///     Asn1OctetString::new(&[0x4D; 32]),
/// )
/// .encode_to_vec(&EncodingOptions::DER)?;
///
/// let mut context = DecodingContext::new(DecodingOptions::default());
/// let mut reader = Asn1Reader::new(&encoded[..], DecodingOptions::default());
/// reader.read()?;
///
/// let mut authenticated = AuthenticatedDataReader::new(&mut reader, &context);
/// authenticated.init()?;
/// let version = authenticated.read_version(&mut context)?;
/// let originator = authenticated.read_originator_info(&mut context)?;
/// // Find the recipient the MAC key is for
/// let recipients = authenticated.read_recipient_infos(&mut context)?;
/// let mac_algorithm = authenticated.read_mac_algorithm(&mut context)?;
/// let digest_algorithm = authenticated.read_digest_algorithm(&mut context)?;
///
/// // encapContentInfo is a stream of its own; MAC the content as it comes
/// let info = authenticated.encap_content_info()?;
/// let content_type = info.read_content_type(&mut context)?;
/// if let Some(content) = info.content()? {
///     let mut octets = Vec::new();
///     content.read_to_end(&mut octets)?;
/// }
///
/// // read_auth_attrs ends encapContentInfo first
/// let auth_attrs = authenticated.read_auth_attrs(&mut context)?;
/// // Check the MAC before the content is used
/// let mac = authenticated.read_mac(&mut context)?;
/// let unauth_attrs = authenticated.read_unauth_attrs(&mut context)?;
/// authenticated.finish()?;
/// # Ok::<(), io::Error>(())
/// ```
pub struct AuthenticatedDataReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    slot: Slot<A, EncapsulatedContentInfoReader<R, A>>,
    ahead: Ahead,
    // Whether DER applies, from the context new was given
    der: bool,
    step: Step,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> AuthenticatedDataReader<R, A> {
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

    /// The `macAlgorithm` field, decoded under `context`, right after
    /// [`read_recipient_infos`](Self::read_recipient_infos). A SEQUENCE that
    /// ends first is `UnexpectedEof`. Variable time: branches only on the
    /// encoding structure.
    pub fn read_mac_algorithm(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<AlgorithmIdentifier> {
        if self.step != Step::Recipients {
            return Err(misuse(
                "read_mac_algorithm right after read_recipient_infos",
            ));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let algorithm = self.ahead.field(reader, context);
        let algorithm = guard_read(&mut self.slot, algorithm)?;
        self.step = Step::MacAlgorithm;
        Ok(algorithm)
    }

    /// The `digestAlgorithm` field, decoded under `context`, right after
    /// [`read_mac_algorithm`](Self::read_mac_algorithm). `None` when it is
    /// absent, as it is without `authAttrs`. Variable time: branches only on
    /// the encoding structure.
    pub fn read_digest_algorithm(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Option<AlgorithmIdentifier>> {
        if self.step != Step::MacAlgorithm {
            return Err(misuse(
                "read_digest_algorithm right after read_mac_algorithm",
            ));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let algorithm = self.ahead.field_implicit_opt(reader, &[0xA1], context);
        let algorithm = guard_read(&mut self.slot, algorithm)?;
        self.step = Step::DigestAlgorithm;
        Ok(algorithm)
    }

    /// The `encapContentInfo` field as a child reader, right after
    /// [`read_digest_algorithm`](Self::read_digest_algorithm), already
    /// [`init`](EncapsulatedContentInfoReader::init)ed; every call gives the
    /// same reader. [`read_auth_attrs`](Self::read_auth_attrs) ends it. A
    /// SEQUENCE that ends first is `UnexpectedEof`; the child's `init`
    /// refusals are its own. Variable time: branches only on the encoding
    /// structure.
    pub fn encap_content_info(&mut self) -> io::Result<&mut EncapsulatedContentInfoReader<R, A>> {
        match self.step {
            Step::DigestAlgorithm => {
                let reader = self.slot.here(read_failed)?.borrow_mut();
                let result = self.ahead.take(reader);
                guard_read(&mut self.slot, result)?;
                let der = self.der;
                self.slot.open(read_failed, |reader| {
                    let mut info = EncapsulatedContentInfoReader::with_der(reader, der);
                    info.init()?;
                    Ok(info)
                })?;
                self.step = Step::Info;
            }
            Step::Info => {}
            _ => {
                return Err(misuse(
                    "encap_content_info right after read_digest_algorithm",
                ));
            }
        }
        self.slot.child(read_failed)
    }

    /// The `authAttrs` field, decoded under `context`, once the child reader
    /// from [`encap_content_info`](Self::encap_content_info) has read its
    /// `eContentType`; the child is ended first, what is left of its content
    /// skipped. `None` when it is absent. Variable time: branches only on the
    /// encoding structure.
    pub fn read_auth_attrs(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Option<Asn1SetOf<Attribute>>> {
        if self.step != Step::Info {
            return Err(misuse("read_auth_attrs after encap_content_info"));
        }
        self.slot.close(
            read_failed,
            "read_auth_attrs once encapContentInfo has read its content type",
        )?;
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let attrs = self.ahead.field_implicit_opt(reader, &[0xA2], context);
        let attrs = guard_read(&mut self.slot, attrs)?;
        self.step = Step::AuthAttrs;
        Ok(attrs)
    }

    /// The `mac` field, decoded under `context`, right after
    /// [`read_auth_attrs`](Self::read_auth_attrs). A SEQUENCE that ends first
    /// is `UnexpectedEof`. Variable time: branches only on the encoding
    /// structure; the MAC is to be compared in constant time by the caller.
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
        let attrs = self.ahead.field_implicit_opt(reader, &[0xA3], context);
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
    use crate::content::{AuthenticatedData, ContentType};
    use crate::fixtures::{alg, attribute, crl, recipients, sha256};
    use crate::io::AuthenticatedDataWriter;
    use crate::io::testing::{ber, der, encap, read_encap, started, write_encap};
    use crate::test_util::{Failure, failure};

    fn hmac() -> AlgorithmIdentifier {
        alg("1.2.840.113549.2.9")
    }

    fn mac() -> Asn1OctetString {
        Asn1OctetString::new(&[0x4D; 32])
    }

    // With every optional field when `full`, none otherwise
    fn value(full: bool, content: Option<&[u8]>) -> AuthenticatedData {
        let info = encap(ContentType::DATA.oid(), content);
        let value = AuthenticatedData::new(recipients(), hmac(), info, mac());
        if full {
            value
                .with_originator_info(OriginatorInfo::new().with_crls(vec![crl().into()]))
                .with_digest_algorithm(sha256())
                .with_auth_attrs(vec![attribute()])
                .with_unauth_attrs(vec![attribute()])
        } else {
            value
        }
    }

    fn read_back(encoding: &[u8], context: &mut DecodingContext) -> io::Result<AuthenticatedData> {
        let mut reader = started(encoding);
        let mut authenticated = AuthenticatedDataReader::new(&mut reader, context);
        authenticated.init()?;
        let version = authenticated.read_version(context)?;
        let originator = authenticated.read_originator_info(context)?;
        let recipients = authenticated.read_recipient_infos(context)?;
        let mac_algorithm = authenticated.read_mac_algorithm(context)?;
        let digest_algorithm = authenticated.read_digest_algorithm(context)?;
        let info = read_encap(authenticated.encap_content_info()?, context)?;
        let auth_attrs = authenticated.read_auth_attrs(context)?;
        let mac = authenticated.read_mac(context)?;
        let unauth_attrs = authenticated.read_unauth_attrs(context)?;
        authenticated.finish()?;
        let mut value =
            AuthenticatedData::new(recipients.members().to_vec(), mac_algorithm, info, mac);
        if let Some(originator) = originator {
            value = value.with_originator_info(originator);
        }
        if let Some(algorithm) = digest_algorithm {
            value = value.with_digest_algorithm(algorithm);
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

    fn written(value: &AuthenticatedData, content: Option<&[u8]>) -> Vec<u8> {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut authenticated = AuthenticatedDataWriter::new(&mut writer, &EncodingOptions::CER);
        authenticated.init().unwrap();
        authenticated.write_version(&value.version()).unwrap();
        if let Some(originator) = value.originator_info() {
            authenticated.write_originator_info(originator).unwrap();
        }
        authenticated
            .write_recipient_infos(&Asn1SetOf::new(value.recipient_infos().to_vec()))
            .unwrap();
        authenticated
            .write_mac_algorithm(value.mac_algorithm())
            .unwrap();
        if let Some(algorithm) = value.digest_algorithm() {
            authenticated.write_digest_algorithm(algorithm).unwrap();
        }
        let info = authenticated.encap_content_info().unwrap();
        write_encap(info, value.encap_content_info().content_type(), content).unwrap();
        if let Some(attrs) = value.auth_attrs() {
            authenticated
                .write_auth_attrs(&Asn1SetOf::new(attrs.to_vec()))
                .unwrap();
        }
        authenticated.write_mac(value.mac()).unwrap();
        if let Some(attrs) = value.unauth_attrs() {
            authenticated
                .write_unauth_attrs(&Asn1SetOf::new(attrs.to_vec()))
                .unwrap();
        }
        authenticated.finish().unwrap();
        writer.into_inner()
    }

    #[test]
    fn a_der_encoding_reads_back_field_by_field_with_or_without_the_optional_fields() {
        for full in [false, true] {
            for content in [None, Some(&b"hello"[..])] {
                let encoding = value(full, content)
                    .encode_to_vec(&EncodingOptions::DER)
                    .unwrap();
                let read = read_back(&encoding, &mut der()).unwrap();
                assert_eq!(read, value(full, content));
            }
        }
    }

    #[test]
    fn a_stream_written_under_cer_reads_back_field_by_field() {
        let content: Vec<u8> = (0..2500u32).map(|i| i as u8).collect();
        for full in [false, true] {
            for content in [None, Some(&content[..])] {
                let encoding = written(&value(full, content), content);
                let read = read_back(&encoding, &mut ber()).unwrap();
                assert_eq!(read, value(full, content));
            }
        }
    }

    #[test]
    fn read_auth_attrs_before_the_child_reads_its_content_type_keeps_the_reader() {
        let encoding = value(true, Some(&[0xC3; 300]))
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap();
        let mut context = der();
        let mut reader = started(&encoding);
        let mut authenticated = AuthenticatedDataReader::new(&mut reader, &context);
        authenticated.init().unwrap();
        authenticated.read_version(&mut context).unwrap();
        authenticated.read_originator_info(&mut context).unwrap();
        authenticated.read_recipient_infos(&mut context).unwrap();
        authenticated.read_mac_algorithm(&mut context).unwrap();
        authenticated.read_digest_algorithm(&mut context).unwrap();
        authenticated.encap_content_info().unwrap();
        assert_eq!(
            authenticated
                .read_auth_attrs(&mut context)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let info = authenticated.encap_content_info().unwrap();
        info.read_content_type(&mut context).unwrap();
        info.content()
            .unwrap()
            .unwrap()
            .read_exact(&mut [0u8; 10])
            .unwrap();
        authenticated.read_auth_attrs(&mut context).unwrap();
        assert_eq!(authenticated.read_mac(&mut context).unwrap(), mac());
        authenticated.read_unauth_attrs(&mut context).unwrap();
        authenticated.finish().unwrap();
        assert_eq!(reader.read().unwrap(), None);
    }

    #[test]
    fn a_missing_mac_is_unexpected_eof() {
        let full = value(false, None)
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap();
        // the mac is last: 04 20 and 32 octets
        let mut encoding = full[..full.len() - 34].to_vec();
        let length = u16::from_be_bytes([encoding[2], encoding[3]]) - 34;
        encoding[2..4].copy_from_slice(&length.to_be_bytes());
        assert_eq!(
            failure(read_back(&encoding, &mut ber())),
            Err(Failure::Kind(io::ErrorKind::UnexpectedEof))
        );
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let encoding = value(false, None)
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap();
        let mut context = der();
        let mut reader = started(&encoding);
        let mut authenticated = AuthenticatedDataReader::new(&mut reader, &context);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        authenticated.init().unwrap();
        authenticated.read_version(&mut context).unwrap();
        authenticated.read_originator_info(&mut context).unwrap();
        assert_eq!(
            kind(authenticated.read_mac_algorithm(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        authenticated.read_recipient_infos(&mut context).unwrap();
        authenticated.read_mac_algorithm(&mut context).unwrap();
        assert_eq!(
            kind(authenticated.encap_content_info().map(drop)),
            io::ErrorKind::InvalidInput
        );
        authenticated.read_digest_algorithm(&mut context).unwrap();
        assert_eq!(
            kind(authenticated.read_mac(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(authenticated.finish().map(drop)),
            io::ErrorKind::InvalidInput
        );
    }
}
