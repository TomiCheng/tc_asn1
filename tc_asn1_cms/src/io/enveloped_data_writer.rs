use std::borrow::BorrowMut;
use std::io::{self, Write};
use std::marker::PhantomData;

use tc_asn1::{
    Asn1Integer, Asn1Length, Asn1SetOf, Asn1Writer, Encode, EncodingOptions, EncodingType,
    Implicit, tag,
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
    // encryptedContentInfo is open in a child writer
    Info,
    Attrs,
}

const CHILD_NOT_DONE: &str =
    "the field after encrypted_content_info once it has written its algorithm";

/// Writes an `EnvelopedData` (RFC 5652 §6.1) field by field to the writer.
///
/// The fields are written in schema order; an OPTIONAL one is left out by
/// not calling its method. `encryptedContentInfo` is a child writer, so
/// encrypted content of any size is written as it comes. `recipientInfos` is
/// written whole, as a SET OF is, so that CER can sort it. The lengths are
/// indefinite: BER or CER, not DER. For DER, encode an
/// [`EnvelopedData`](crate::content::EnvelopedData) instead.
///
/// ```text
/// EnvelopedData ::= SEQUENCE {                      -- init
///     version CMSVersion,                           -- write_version
///     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
///                                                   -- write_originator_info, or left out
///     recipientInfos RecipientInfos,                -- write_recipient_infos
///     encryptedContentInfo EncryptedContentInfo,    -- encrypted_content_info
///     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }
///                                                   -- write_unprotected_attrs, or left out
///                                                   -- finish
/// RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo
/// UnprotectedAttributes ::= SET SIZE (1..MAX) OF Attribute
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Write};
/// use tc_asn1::{Asn1OctetString, Asn1SetOf, Asn1Writer, EncodingOptions};
/// use tc_asn1_cms::content::ContentType;
/// use tc_asn1_cms::io::EnvelopedDataWriter;
/// use tc_asn1_cms::recipient::{KekIdentifier, KekRecipientInfo};
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The output may be a file or a socket; a Vec here
/// let mut writer = Asn1Writer::new(Vec::new());
///
/// let mut enveloped = EnvelopedDataWriter::new(&mut writer, &EncodingOptions::CER);
/// enveloped.init()?;
/// // 2 for a KEK recipient (RFC 5652 §6.1)
/// enveloped.write_version(&2.into())?;
/// // The content-encryption key wrapped for each recipient
/// let kek = KekRecipientInfo::new(
///     KekIdentifier::new(Asn1OctetString::new(b"kek-1")),
///     AlgorithmIdentifier::new("2.16.840.1.101.3.4.1.5".parse()?),
///     Asn1OctetString::new(&[0x66; 24]),
/// );
/// enveloped.write_recipient_infos(&Asn1SetOf::new(vec![kek.into()]))?;
///
/// // encryptedContentInfo is a stream of its own; encrypt the content as it is written
/// let info = enveloped.encrypted_content_info()?;
/// info.write_content_type(&ContentType::DATA.oid())?;
/// info.write_content_encryption_algorithm(&AlgorithmIdentifier::new(
///     "2.16.840.1.101.3.4.1.42".parse()?,
/// ))?;
/// info.encrypted_content()?.write_all(&[0xC3; 2500])?;
///
/// // finish ends encryptedContentInfo and the SEQUENCE, and gives the writer back
/// enveloped.finish()?;
/// let encoded = writer.into_inner();
/// # Ok::<(), io::Error>(())
/// ```
pub struct EnvelopedDataWriter<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> {
    slot: Slot<A, EncryptedContentInfoWriter<'r, W, A>>,
    rules: &'r EncodingOptions,
    step: Step,
    _write: PhantomData<W>,
}

impl<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> EnvelopedDataWriter<'r, W, A> {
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

    /// Writes the `version` field, right after [`init`](Self::init): 0, 2, 3
    /// or 4, as RFC 5652 §6.1 sets it from the other fields. Variable time:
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

    /// The `encryptedContentInfo` field as a child writer, right after
    /// [`write_recipient_infos`](Self::write_recipient_infos), already
    /// [`init`](EncryptedContentInfoWriter::init)ed; every call gives the
    /// same writer. The next field, or [`finish`](Self::finish), ends it.
    /// Variable time: branches only on the encoding structure.
    pub fn encrypted_content_info(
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
                    "encrypted_content_info right after write_recipient_infos",
                ));
            }
        }
        self.slot.child(write_failed)
    }

    /// Writes the OPTIONAL `unprotectedAttrs` field, once the child writer
    /// from [`encrypted_content_info`](Self::encrypted_content_info) has
    /// written its `contentEncryptionAlgorithm`; the child is ended first.
    /// Variable time: branches only on the encoding structure.
    pub fn write_unprotected_attrs(&mut self, attrs: &Asn1SetOf<Attribute>) -> io::Result<()> {
        if self.step != Step::Info {
            return Err(misuse(
                "write_unprotected_attrs after encrypted_content_info",
            ));
        }
        self.slot.close(write_failed, CHILD_NOT_DONE)?;
        let rules = self.rules;
        Implicit::new(&[0xA1], attrs).encode_to_writer(rules, self.writer()?)?;
        self.step = Step::Attrs;
        Ok(())
    }

    pub(super) fn is_finishable(&self) -> bool {
        matches!(self.step, Step::Info | Step::Attrs) && self.slot.is_done()
    }

    /// Ends `encryptedContentInfo` if still open, then the SEQUENCE, and gives
    /// back the writer, past this value. Called once
    /// `encryptedContentInfo` has written its `contentEncryptionAlgorithm`.
    /// Variable time: branches only on the encoding structure.
    pub fn finish(self) -> io::Result<A> {
        if !matches!(self.step, Step::Info | Step::Attrs) {
            return Err(misuse("finish after encrypted_content_info"));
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
    use crate::content::EnvelopedData;
    use crate::fixtures::{attribute, crl, encrypted_content, kek, recipients};
    use crate::io::testing::{decoded, write_encrypted};

    #[test]
    fn the_fields_decode_as_the_enveloped_data_under_ber_and_cer() {
        let originator = OriginatorInfo::new().with_crls(vec![crl().into()]);
        let full = EnvelopedData::new(recipients(), encrypted_content())
            .with_originator_info(originator.clone())
            .with_unprotected_attrs(vec![attribute()]);
        for rules in [EncodingOptions::BER, EncodingOptions::CER] {
            let mut writer = Asn1Writer::new(Vec::new());
            let mut enveloped = EnvelopedDataWriter::new(&mut writer, &rules);
            enveloped.init().unwrap();
            enveloped.write_version(&full.version()).unwrap();
            enveloped.write_originator_info(&originator).unwrap();
            enveloped
                .write_recipient_infos(&Asn1SetOf::new(recipients()))
                .unwrap();
            let info = enveloped.encrypted_content_info().unwrap();
            write_encrypted(info, &encrypted_content()).unwrap();
            enveloped
                .write_unprotected_attrs(&Asn1SetOf::new(vec![attribute()]))
                .unwrap();
            enveloped.finish().unwrap();

            let encoding = writer.into_inner();
            assert_eq!(&encoding[..2], [0x30, 0x80]);
            assert_eq!(decoded::<EnvelopedData>(&encoding), full);
        }
    }

    #[test]
    fn the_optional_fields_left_uncalled_are_absent() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut enveloped = EnvelopedDataWriter::new(&mut writer, &EncodingOptions::CER);
        enveloped.init().unwrap();
        enveloped.write_version(&2.into()).unwrap();
        enveloped
            .write_recipient_infos(&Asn1SetOf::new(vec![kek().into()]))
            .unwrap();
        let info = enveloped.encrypted_content_info().unwrap();
        write_encrypted(info, &encrypted_content()).unwrap();
        enveloped.finish().unwrap();

        let expected = EnvelopedData::new(vec![kek().into()], encrypted_content());
        assert_eq!(decoded::<EnvelopedData>(&writer.into_inner()), expected);
    }

    #[test]
    fn der_is_refused_by_init_with_nothing_written() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut enveloped = EnvelopedDataWriter::new(&mut writer, &EncodingOptions::DER);
        assert_eq!(
            enveloped.init().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        drop(enveloped);
        assert!(writer.into_inner().is_empty());
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut enveloped = EnvelopedDataWriter::new(&mut writer, &EncodingOptions::BER);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();
        let recipients = Asn1SetOf::new(vec![kek().into()]);

        enveloped.init().unwrap();
        assert_eq!(
            kind(enveloped.write_recipient_infos(&recipients)),
            io::ErrorKind::InvalidInput
        );
        enveloped.write_version(&2.into()).unwrap();
        assert_eq!(
            kind(enveloped.encrypted_content_info().map(drop)),
            io::ErrorKind::InvalidInput
        );
        enveloped.write_recipient_infos(&recipients).unwrap();
        assert_eq!(
            kind(enveloped.write_originator_info(&OriginatorInfo::new())),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(enveloped.finish().map(drop)),
            io::ErrorKind::InvalidInput
        );
    }
}
