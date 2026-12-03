use std::borrow::BorrowMut;
use std::io::{self, Write};
use std::marker::PhantomData;

use tc_asn1::{
    Asn1Integer, Asn1Length, Asn1OctetString, Asn1SetOf, Asn1Writer, Encode, EncodingOptions,
    EncodingType, Implicit, tag,
};
use tc_asn1_x500::Attribute;

use super::EncryptedContentInfoWriter;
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
    // authEncryptedContentInfo is open in a child writer
    Info,
    AuthAttrs,
    Mac,
    UnauthAttrs,
}

const CHILD_NOT_DONE: &str =
    "the field after auth_encrypted_content_info once it has written its algorithm";

/// Writes an `AuthEnvelopedData` (RFC 5083) field by field to the writer.
///
/// The fields are written in schema order; an OPTIONAL one is left out by
/// not calling its method. `authEncryptedContentInfo` is a child writer, so
/// encrypted content of any size is written as it comes, and the `mac` the
/// encryption ends with follows it. `recipientInfos` is written whole, as a
/// SET OF is, so that CER can sort it. The lengths are indefinite: BER or
/// CER, not DER. For DER, encode an
/// [`AuthEnvelopedData`](crate::content::AuthEnvelopedData) instead.
///
/// ```text
/// AuthEnvelopedData ::= SEQUENCE {                  -- init
///     version CMSVersion,                           -- write_version
///     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
///                                                   -- write_originator_info, or left out
///     recipientInfos RecipientInfos,                -- write_recipient_infos
///     authEncryptedContentInfo EncryptedContentInfo,
///                                                   -- auth_encrypted_content_info
///     authAttrs [1] IMPLICIT AuthAttributes OPTIONAL,
///                                                   -- write_auth_attrs, or left out
///     mac MessageAuthenticationCode,                -- write_mac
///     unauthAttrs [2] IMPLICIT UnauthAttributes OPTIONAL }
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
/// use tc_asn1_cms::io::AuthEnvelopedDataWriter;
/// use tc_asn1_cms::recipient::{KekIdentifier, KekRecipientInfo};
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The output may be a file or a socket; a Vec here
/// let mut writer = Asn1Writer::new(Vec::new());
///
/// let mut enveloped = AuthEnvelopedDataWriter::new(&mut writer, &EncodingOptions::CER);
/// enveloped.init()?;
/// // always 0 (RFC 5083)
/// enveloped.write_version(&0.into())?;
/// // The content-authenticated-encryption key wrapped for each recipient
/// let kek = KekRecipientInfo::new(
///     KekIdentifier::new(Asn1OctetString::new(b"kek-1")),
///     AlgorithmIdentifier::new("2.16.840.1.101.3.4.1.5".parse()?),
///     Asn1OctetString::new(&[0x66; 24]),
/// );
/// enveloped.write_recipient_infos(&Asn1SetOf::new(vec![kek.into()]))?;
///
/// // authEncryptedContentInfo is a stream of its own; encrypt the content as it is written
/// let info = enveloped.auth_encrypted_content_info()?;
/// info.write_content_type(&ContentType::DATA.oid())?;
/// info.write_content_encryption_algorithm(&AlgorithmIdentifier::new(
///     "2.16.840.1.101.3.4.1.46".parse()?,
/// ))?;
/// info.encrypted_content()?.write_all(&[0xC3; 2500])?;
///
/// // write_mac ends authEncryptedContentInfo first; the tag the encryption ended with
/// enveloped.write_mac(&Asn1OctetString::new(&[0x7A; 16]))?;
/// enveloped.finish()?;
/// let encoded = writer.into_inner();
/// # Ok::<(), io::Error>(())
/// ```
pub struct AuthEnvelopedDataWriter<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> {
    slot: Slot<A, EncryptedContentInfoWriter<'r, W, A>>,
    rules: &'r EncodingOptions,
    step: Step,
    _write: PhantomData<W>,
}

impl<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> AuthEnvelopedDataWriter<'r, W, A> {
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

    /// Writes the `version` field, right after [`init`](Self::init): always
    /// 0 (RFC 5083). Variable time: branches only on the encoding structure.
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

    /// The `authEncryptedContentInfo` field as a child writer, right after
    /// [`write_recipient_infos`](Self::write_recipient_infos), already
    /// [`init`](EncryptedContentInfoWriter::init)ed; every call gives the
    /// same writer. The next field ends it. Variable time: branches only on
    /// the encoding structure.
    pub fn auth_encrypted_content_info(
        &mut self,
    ) -> io::Result<&mut EncryptedContentInfoWriter<'r, W, A>> {
        match self.step {
            Step::Recipients => {
                let rules = self.rules;
                self.slot.open(write_failed, |writer| {
                    let mut info = EncryptedContentInfoWriter::new(writer, rules);
                    info.init()?;
                    Ok(info)
                })?;
                self.step = Step::Info;
            }
            Step::Info => {}
            _ => {
                return Err(misuse(
                    "auth_encrypted_content_info right after write_recipient_infos",
                ));
            }
        }
        self.slot.child(write_failed)
    }

    /// Writes the OPTIONAL `authAttrs` field, once the child writer from
    /// [`auth_encrypted_content_info`](Self::auth_encrypted_content_info) has
    /// written its `contentEncryptionAlgorithm`; the child is ended first.
    /// Variable time: branches only on the encoding structure.
    pub fn write_auth_attrs(&mut self, attrs: &Asn1SetOf<Attribute>) -> io::Result<()> {
        if self.step != Step::Info {
            return Err(misuse("write_auth_attrs after auth_encrypted_content_info"));
        }
        self.slot.close(write_failed, CHILD_NOT_DONE)?;
        let rules = self.rules;
        Implicit::new(&[0xA1], attrs).encode_to_writer(rules, self.writer()?)?;
        self.step = Step::AuthAttrs;
        Ok(())
    }

    /// Writes the `mac` field, after
    /// [`auth_encrypted_content_info`](Self::auth_encrypted_content_info) and
    /// the optional [`write_auth_attrs`](Self::write_auth_attrs); a child
    /// still open is ended first, once it has written its
    /// `contentEncryptionAlgorithm`. Variable time: branches only on the
    /// encoding structure.
    pub fn write_mac(&mut self, mac: &Asn1OctetString) -> io::Result<()> {
        if !matches!(self.step, Step::Info | Step::AuthAttrs) {
            return Err(misuse(
                "write_mac after auth_encrypted_content_info or write_auth_attrs",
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
        Implicit::new(&[0xA2], attrs).encode_to_writer(rules, self.writer()?)?;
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
    use crate::content::AuthEnvelopedData;
    use crate::fixtures::{attribute, crl, encrypted_content, kek, recipients};
    use crate::io::testing::{decoded, write_encrypted};

    fn mac() -> Asn1OctetString {
        Asn1OctetString::new(&[0x7A; 16])
    }

    #[test]
    fn the_fields_decode_as_the_auth_enveloped_data_under_ber_and_cer() {
        let originator = OriginatorInfo::new().with_crls(vec![crl().into()]);
        let full = AuthEnvelopedData::new(recipients(), encrypted_content(), mac())
            .with_originator_info(originator.clone())
            .with_auth_attrs(vec![attribute()])
            .with_unauth_attrs(vec![attribute()]);
        for rules in [EncodingOptions::BER, EncodingOptions::CER] {
            let mut writer = Asn1Writer::new(Vec::new());
            let mut enveloped = AuthEnvelopedDataWriter::new(&mut writer, &rules);
            let attrs = Asn1SetOf::new(vec![attribute()]);
            enveloped.init().unwrap();
            enveloped.write_version(&0.into()).unwrap();
            enveloped.write_originator_info(&originator).unwrap();
            enveloped
                .write_recipient_infos(&Asn1SetOf::new(recipients()))
                .unwrap();
            let info = enveloped.auth_encrypted_content_info().unwrap();
            write_encrypted(info, &encrypted_content()).unwrap();
            enveloped.write_auth_attrs(&attrs).unwrap();
            enveloped.write_mac(&mac()).unwrap();
            enveloped.write_unauth_attrs(&attrs).unwrap();
            enveloped.finish().unwrap();

            let encoding = writer.into_inner();
            assert_eq!(&encoding[..2], [0x30, 0x80]);
            assert_eq!(decoded::<AuthEnvelopedData>(&encoding), full);
        }
    }

    #[test]
    fn write_mac_ends_the_child_when_no_auth_attrs_come_between() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut enveloped = AuthEnvelopedDataWriter::new(&mut writer, &EncodingOptions::CER);
        enveloped.init().unwrap();
        enveloped.write_version(&0.into()).unwrap();
        enveloped
            .write_recipient_infos(&Asn1SetOf::new(vec![kek().into()]))
            .unwrap();
        let info = enveloped.auth_encrypted_content_info().unwrap();
        info.write_content_type(encrypted_content().content_type())
            .unwrap();
        assert_eq!(
            enveloped.write_mac(&mac()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let info = enveloped.auth_encrypted_content_info().unwrap();
        info.write_content_encryption_algorithm(encrypted_content().content_encryption_algorithm())
            .unwrap();
        info.encrypted_content()
            .unwrap()
            .write_all(encrypted_content().encrypted_content().unwrap().as_bytes())
            .unwrap();
        enveloped.write_mac(&mac()).unwrap();
        enveloped.finish().unwrap();

        let expected = AuthEnvelopedData::new(vec![kek().into()], encrypted_content(), mac());
        assert_eq!(decoded::<AuthEnvelopedData>(&writer.into_inner()), expected);
    }

    #[test]
    fn der_is_refused_by_init_with_nothing_written() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut enveloped = AuthEnvelopedDataWriter::new(&mut writer, &EncodingOptions::DER);
        assert_eq!(
            enveloped.init().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        drop(enveloped);
        assert!(writer.into_inner().is_empty());
    }

    #[test]
    fn finish_without_the_mac_is_invalid_input() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut enveloped = AuthEnvelopedDataWriter::new(&mut writer, &EncodingOptions::BER);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();
        enveloped.init().unwrap();
        enveloped.write_version(&0.into()).unwrap();
        enveloped
            .write_recipient_infos(&Asn1SetOf::new(vec![kek().into()]))
            .unwrap();
        assert_eq!(
            kind(enveloped.write_mac(&mac())),
            io::ErrorKind::InvalidInput
        );
        let info = enveloped.auth_encrypted_content_info().unwrap();
        write_encrypted(info, &encrypted_content()).unwrap();
        assert_eq!(
            kind(enveloped.write_unauth_attrs(&Asn1SetOf::new(vec![attribute()]))),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(enveloped.finish().map(drop)),
            io::ErrorKind::InvalidInput
        );
    }
}
