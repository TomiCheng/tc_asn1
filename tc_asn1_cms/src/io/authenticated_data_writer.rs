use std::borrow::BorrowMut;
use std::io::{self, Write};
use std::marker::PhantomData;

use tc_asn1::{
    Asn1Integer, Asn1Length, Asn1OctetString, Asn1SetOf, Asn1Writer, Encode, EncodingOptions,
    EncodingType, Implicit, tag,
};
use tc_asn1_x500::Attribute;
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::EncapsulatedContentInfoWriter;
use super::support::{Slot, misuse, write_failed};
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
    // encapContentInfo is open in a child writer
    Info,
    AuthAttrs,
    Mac,
    UnauthAttrs,
}

const CHILD_NOT_DONE: &str =
    "the field after encap_content_info once it has written its content type";

/// Writes an `AuthenticatedData` (RFC 5652 §9.1) field by field to the
/// writer.
///
/// The fields are written in schema order; an OPTIONAL one is left out by
/// not calling its method. `encapContentInfo` is a child writer, so content
/// of any size is written as it is MACed, and the `mac` follows it.
/// `recipientInfos` is written whole, as a SET OF is, so that CER can sort
/// it. The lengths are indefinite: BER or CER, not DER. For DER, encode an
/// [`AuthenticatedData`](crate::content::AuthenticatedData) instead.
///
/// ```text
/// AuthenticatedData ::= SEQUENCE {                  -- init
///     version CMSVersion,                           -- write_version
///     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
///                                                   -- write_originator_info, or left out
///     recipientInfos RecipientInfos,                -- write_recipient_infos
///     macAlgorithm MessageAuthenticationCodeAlgorithm,
///                                                   -- write_mac_algorithm
///     digestAlgorithm [1] DigestAlgorithmIdentifier OPTIONAL,
///                                                   -- write_digest_algorithm, or left out
///     encapContentInfo EncapsulatedContentInfo,     -- encap_content_info
///     authAttrs [2] IMPLICIT AuthAttributes OPTIONAL,
///                                                   -- write_auth_attrs, or left out
///     mac MessageAuthenticationCode,                -- write_mac
///     unauthAttrs [3] IMPLICIT UnauthAttributes OPTIONAL }
///                                                   -- write_unauth_attrs, or left out
///                                                   -- finish
/// RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo
/// MessageAuthenticationCode ::= OCTET STRING
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Write};
/// use tc_asn1::{Asn1OctetString, Asn1SetOf, Asn1Writer, EncodingOptions};
/// use tc_asn1_cms::content::ContentType;
/// use tc_asn1_cms::io::AuthenticatedDataWriter;
/// use tc_asn1_cms::recipient::{KekIdentifier, KekRecipientInfo};
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The output may be a file or a socket; a Vec here
/// let mut writer = Asn1Writer::new(Vec::new());
///
/// let mut authenticated = AuthenticatedDataWriter::new(&mut writer, &EncodingOptions::CER);
/// authenticated.init()?;
/// // 0 without originatorInfo (RFC 5652 §9.1)
/// authenticated.write_version(&0.into())?;
/// // The MAC key wrapped for each recipient
/// let kek = KekRecipientInfo::new(
///     KekIdentifier::new(Asn1OctetString::new(b"kek-1")),
///     AlgorithmIdentifier::new("2.16.840.1.101.3.4.1.5".parse()?),
///     Asn1OctetString::new(&[0x66; 24]),
/// );
/// authenticated.write_recipient_infos(&Asn1SetOf::new(vec![kek.into()]))?;
/// authenticated.write_mac_algorithm(&AlgorithmIdentifier::new("1.2.840.113549.2.9".parse()?))?;
///
/// // encapContentInfo is a stream of its own; MAC the content as it is written
/// let info = authenticated.encap_content_info()?;
/// info.write_content_type(&ContentType::DATA.oid())?;
/// info.content()?.write_all(b"hello")?;
///
/// // write_mac ends encapContentInfo first; the MAC over the content
/// authenticated.write_mac(&Asn1OctetString::new(&[0x4D; 32]))?;
/// authenticated.finish()?;
/// let encoded = writer.into_inner();
/// # Ok::<(), io::Error>(())
/// ```
pub struct AuthenticatedDataWriter<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> {
    slot: Slot<A, EncapsulatedContentInfoWriter<'r, W, A>>,
    rules: &'r EncodingOptions,
    step: Step,
    _write: PhantomData<W>,
}

impl<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> AuthenticatedDataWriter<'r, W, A> {
    /// Takes the writer and the rules every field is encoded under, those of
    /// the child writer included; nothing is written until
    /// [`init`](Self::init). Constant time: writes nothing.
    pub fn new(writer: A, rules: &'r EncodingOptions) -> Self {
        Self {
            slot: Slot::Here(writer),
            rules,
            step: Step::New,
            _write: PhantomData,
        }
    }

    /// Writes the SEQUENCE header with an indefinite length, as the length
    /// is not known while streaming. Called once, first. Under DER, which
    /// requires definite lengths, it is `InvalidInput` with nothing written.
    /// Variable time: branches only on the encoding structure.
    pub fn init(&mut self) -> io::Result<()> {
        if self.step != Step::New {
            return Err(misuse("init once, first"));
        }
        if matches!(self.rules.encoding_type(), EncodingType::Der) {
            return Err(misuse(
                "DER needs definite lengths, which a stream cannot write",
            ));
        }
        self.writer()?
            .begin(tag::SEQUENCE, Asn1Length::Indefinite)?;
        self.step = Step::Init;
        Ok(())
    }

    /// Writes the `version` field, right after [`init`](Self::init): 0, 1 or
    /// 3, as RFC 5652 §9.1 sets it from `originatorInfo`. Variable time:
    /// branches only on the encoding structure.
    pub fn write_version(&mut self, version: &Asn1Integer) -> io::Result<()> {
        if self.step != Step::Init {
            return Err(misuse("write_version right after init"));
        }
        let rules = self.rules;
        version.encode_to_writer(rules, self.writer()?)?;
        self.step = Step::Version;
        Ok(())
    }

    /// Writes the OPTIONAL `originatorInfo` field, right after
    /// [`write_version`](Self::write_version). Variable time: branches only
    /// on the encoding structure.
    pub fn write_originator_info(&mut self, originator: &OriginatorInfo) -> io::Result<()> {
        if self.step != Step::Version {
            return Err(misuse("write_originator_info right after write_version"));
        }
        let rules = self.rules;
        Implicit::new(&[0xA0], originator).encode_to_writer(rules, self.writer()?)?;
        self.step = Step::Originator;
        Ok(())
    }

    /// Writes the `recipientInfos` field, after
    /// [`write_version`](Self::write_version) and the optional
    /// [`write_originator_info`](Self::write_originator_info). Variable time:
    /// branches only on the encoding structure.
    pub fn write_recipient_infos(
        &mut self,
        recipients: &Asn1SetOf<RecipientInfo>,
    ) -> io::Result<()> {
        if !matches!(self.step, Step::Version | Step::Originator) {
            return Err(misuse(
                "write_recipient_infos after write_version or write_originator_info",
            ));
        }
        let rules = self.rules;
        recipients.encode_to_writer(rules, self.writer()?)?;
        self.step = Step::Recipients;
        Ok(())
    }

    /// Writes the `macAlgorithm` field, right after
    /// [`write_recipient_infos`](Self::write_recipient_infos). Variable time:
    /// branches only on the encoding structure.
    pub fn write_mac_algorithm(&mut self, algorithm: &AlgorithmIdentifier) -> io::Result<()> {
        if self.step != Step::Recipients {
            return Err(misuse(
                "write_mac_algorithm right after write_recipient_infos",
            ));
        }
        let rules = self.rules;
        algorithm.encode_to_writer(rules, self.writer()?)?;
        self.step = Step::MacAlgorithm;
        Ok(())
    }

    /// Writes the OPTIONAL `digestAlgorithm` field, right after
    /// [`write_mac_algorithm`](Self::write_mac_algorithm); RFC 5652 §9.1
    /// requires it with `authAttrs`. Variable time: branches only on the
    /// encoding structure.
    pub fn write_digest_algorithm(&mut self, algorithm: &AlgorithmIdentifier) -> io::Result<()> {
        if self.step != Step::MacAlgorithm {
            return Err(misuse(
                "write_digest_algorithm right after write_mac_algorithm",
            ));
        }
        let rules = self.rules;
        Implicit::new(&[0xA1], algorithm).encode_to_writer(rules, self.writer()?)?;
        self.step = Step::DigestAlgorithm;
        Ok(())
    }

    /// The `encapContentInfo` field as a child writer, after
    /// [`write_mac_algorithm`](Self::write_mac_algorithm) and the optional
    /// [`write_digest_algorithm`](Self::write_digest_algorithm), already
    /// [`init`](EncapsulatedContentInfoWriter::init)ed; every call gives the
    /// same writer. The next field ends it. Variable time: branches only on
    /// the encoding structure.
    pub fn encap_content_info(
        &mut self,
    ) -> io::Result<&mut EncapsulatedContentInfoWriter<'r, W, A>> {
        match self.step {
            Step::MacAlgorithm | Step::DigestAlgorithm => {
                let rules = self.rules;
                self.slot.open(write_failed, |writer| {
                    let mut info = EncapsulatedContentInfoWriter::new(writer, rules);
                    info.init()?;
                    Ok(info)
                })?;
                self.step = Step::Info;
            }
            Step::Info => {}
            _ => {
                return Err(misuse(
                    "encap_content_info after write_mac_algorithm or write_digest_algorithm",
                ));
            }
        }
        self.slot.child(write_failed)
    }

    /// Writes the OPTIONAL `authAttrs` field, once the child writer from
    /// [`encap_content_info`](Self::encap_content_info) has written its
    /// `eContentType`; the child is ended first. Variable time: branches only
    /// on the encoding structure.
    pub fn write_auth_attrs(&mut self, attrs: &Asn1SetOf<Attribute>) -> io::Result<()> {
        if self.step != Step::Info {
            return Err(misuse("write_auth_attrs after encap_content_info"));
        }
        self.slot.close(write_failed, CHILD_NOT_DONE)?;
        let rules = self.rules;
        Implicit::new(&[0xA2], attrs).encode_to_writer(rules, self.writer()?)?;
        self.step = Step::AuthAttrs;
        Ok(())
    }

    /// Writes the `mac` field, after
    /// [`encap_content_info`](Self::encap_content_info) and the optional
    /// [`write_auth_attrs`](Self::write_auth_attrs); a child still open is
    /// ended first, once it has written its `eContentType`. Variable time:
    /// branches only on the encoding structure.
    pub fn write_mac(&mut self, mac: &Asn1OctetString) -> io::Result<()> {
        if !matches!(self.step, Step::Info | Step::AuthAttrs) {
            return Err(misuse(
                "write_mac after encap_content_info or write_auth_attrs",
            ));
        }
        self.slot.close(write_failed, CHILD_NOT_DONE)?;
        let rules = self.rules;
        mac.encode_to_writer(rules, self.writer()?)?;
        self.step = Step::Mac;
        Ok(())
    }

    /// Writes the OPTIONAL `unauthAttrs` field, right after
    /// [`write_mac`](Self::write_mac). Variable time: branches only on the
    /// encoding structure.
    pub fn write_unauth_attrs(&mut self, attrs: &Asn1SetOf<Attribute>) -> io::Result<()> {
        if self.step != Step::Mac {
            return Err(misuse("write_unauth_attrs right after write_mac"));
        }
        let rules = self.rules;
        Implicit::new(&[0xA3], attrs).encode_to_writer(rules, self.writer()?)?;
        self.step = Step::UnauthAttrs;
        Ok(())
    }

    pub(super) fn is_finishable(&self) -> bool {
        matches!(self.step, Step::Mac | Step::UnauthAttrs)
    }

    /// Ends the SEQUENCE and gives back the writer, past this value. Called
    /// after [`write_mac`](Self::write_mac) and the optional
    /// [`write_unauth_attrs`](Self::write_unauth_attrs). Variable time:
    /// branches only on the encoding structure.
    pub fn finish(self) -> io::Result<A> {
        if !self.is_finishable() {
            return Err(misuse("finish after write_mac"));
        }
        let mut writer = self.slot.into_held(write_failed, CHILD_NOT_DONE)?;
        writer.borrow_mut().end()?;
        Ok(writer)
    }

    fn writer(&mut self) -> io::Result<&mut Asn1Writer<W>> {
        Ok(self.slot.here(write_failed)?.borrow_mut())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::{AuthenticatedData, ContentType};
    use crate::fixtures::{alg, attribute, crl, kek, recipients, sha256};
    use crate::io::testing::{decoded, encap, write_encap};

    fn hmac() -> AlgorithmIdentifier {
        alg("1.2.840.113549.2.9")
    }

    fn mac() -> Asn1OctetString {
        Asn1OctetString::new(&[0x4D; 32])
    }

    #[test]
    fn detached_content_decodes_to_the_same_value_as_der_under_ber_and_cer() {
        let originator = OriginatorInfo::new().with_crls(vec![crl().into()]);
        let info = encap(ContentType::DATA.oid(), None);
        let full = AuthenticatedData::new(recipients(), hmac(), info, mac())
            .with_originator_info(originator.clone())
            .with_digest_algorithm(sha256())
            .with_auth_attrs(vec![attribute()])
            .with_unauth_attrs(vec![attribute()]);
        for rules in [EncodingOptions::BER, EncodingOptions::CER] {
            let mut writer = Asn1Writer::new(Vec::new());
            let mut authenticated = AuthenticatedDataWriter::new(&mut writer, &rules);
            let attrs = Asn1SetOf::new(vec![attribute()]);
            authenticated.init().unwrap();
            authenticated.write_version(&0.into()).unwrap();
            authenticated.write_originator_info(&originator).unwrap();
            authenticated
                .write_recipient_infos(&Asn1SetOf::new(recipients()))
                .unwrap();
            authenticated.write_mac_algorithm(&hmac()).unwrap();
            authenticated.write_digest_algorithm(&sha256()).unwrap();
            let info = authenticated.encap_content_info().unwrap();
            write_encap(info, &ContentType::DATA.oid(), None).unwrap();
            authenticated.write_auth_attrs(&attrs).unwrap();
            authenticated.write_mac(&mac()).unwrap();
            authenticated.write_unauth_attrs(&attrs).unwrap();
            authenticated.finish().unwrap();

            let encoding = writer.into_inner();
            assert_eq!(&encoding[..2], [0x30, 0x80]);
            assert_eq!(decoded::<AuthenticatedData>(&encoding), full);
        }
    }

    #[test]
    fn write_mac_ends_the_child_when_no_auth_attrs_come_between() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut authenticated = AuthenticatedDataWriter::new(&mut writer, &EncodingOptions::CER);
        authenticated.init().unwrap();
        authenticated.write_version(&0.into()).unwrap();
        authenticated
            .write_recipient_infos(&Asn1SetOf::new(vec![kek().into()]))
            .unwrap();
        authenticated.write_mac_algorithm(&hmac()).unwrap();
        authenticated.encap_content_info().unwrap();
        assert_eq!(
            authenticated.write_mac(&mac()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let info = authenticated.encap_content_info().unwrap();
        write_encap(info, &ContentType::DATA.oid(), Some(b"hello")).unwrap();
        authenticated.write_mac(&mac()).unwrap();
        authenticated.finish().unwrap();

        let value = decoded::<AuthenticatedData>(&writer.into_inner());
        assert_eq!(value.digest_algorithm(), None);
        assert_eq!(value.mac(), &mac());
        let content = value.encap_content_info().content().unwrap();
        assert_eq!(content.as_ref().tag(), [0x24]);
    }

    #[test]
    fn der_is_refused_by_init_with_nothing_written() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut authenticated = AuthenticatedDataWriter::new(&mut writer, &EncodingOptions::DER);
        assert_eq!(
            authenticated.init().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        drop(authenticated);
        assert!(writer.into_inner().is_empty());
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut authenticated = AuthenticatedDataWriter::new(&mut writer, &EncodingOptions::BER);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        authenticated.init().unwrap();
        authenticated.write_version(&0.into()).unwrap();
        assert_eq!(
            kind(authenticated.write_mac_algorithm(&hmac())),
            io::ErrorKind::InvalidInput
        );
        authenticated
            .write_recipient_infos(&Asn1SetOf::new(vec![kek().into()]))
            .unwrap();
        assert_eq!(
            kind(authenticated.write_digest_algorithm(&sha256())),
            io::ErrorKind::InvalidInput
        );
        authenticated.write_mac_algorithm(&hmac()).unwrap();
        assert_eq!(
            kind(authenticated.write_mac(&mac())),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(authenticated.finish().map(drop)),
            io::ErrorKind::InvalidInput
        );
    }
}
