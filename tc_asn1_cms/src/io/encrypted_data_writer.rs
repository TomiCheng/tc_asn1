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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    Version,
    // encryptedContentInfo is open in a child writer
    Info,
    Attrs,
}

const CHILD_NOT_DONE: &str =
    "the field after encrypted_content_info once it has written its algorithm";

/// Writes an `EncryptedData` (RFC 5652 §8) field by field to the writer.
///
/// The fields are written in schema order; an OPTIONAL one is left out by
/// not calling its method. `encryptedContentInfo` is a child writer, so
/// encrypted content of any size is written as it comes. The lengths are
/// indefinite: BER or CER, not DER. For DER, encode an
/// [`EncryptedData`](crate::content::EncryptedData) instead.
///
/// ```text
/// EncryptedData ::= SEQUENCE {                      -- init
///     version CMSVersion,                           -- write_version
///     encryptedContentInfo EncryptedContentInfo,    -- encrypted_content_info
///     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }
///                                                   -- write_unprotected_attrs, or left out
///                                                   -- finish
/// UnprotectedAttributes ::= SET SIZE (1..MAX) OF Attribute
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Write};
/// use tc_asn1::{Asn1Writer, EncodingOptions};
/// use tc_asn1_cms::content::ContentType;
/// use tc_asn1_cms::io::EncryptedDataWriter;
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The output may be a file or a socket; a Vec here
/// let mut writer = Asn1Writer::new(Vec::new());
///
/// let mut data = EncryptedDataWriter::new(&mut writer, &EncodingOptions::CER);
/// data.init()?;
/// // 0, or 2 with unprotectedAttrs (RFC 5652 §8)
/// data.write_version(&0.into())?;
///
/// // encryptedContentInfo is a stream of its own; encrypt the content as it is written
/// let info = data.encrypted_content_info()?;
/// info.write_content_type(&ContentType::DATA.oid())?;
/// info.write_content_encryption_algorithm(&AlgorithmIdentifier::new(
///     "2.16.840.1.101.3.4.1.42".parse()?,
/// ))?;
/// info.encrypted_content()?.write_all(&[0xC3; 2500])?;
///
/// // finish ends encryptedContentInfo and the SEQUENCE, and gives the writer back
/// data.finish()?;
/// let encoded = writer.into_inner();
/// # Ok::<(), io::Error>(())
/// ```
pub struct EncryptedDataWriter<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> {
    slot: Slot<A, EncryptedContentInfoWriter<'r, W, A>>,
    rules: &'r EncodingOptions,
    step: Step,
    _write: PhantomData<W>,
}

impl<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> EncryptedDataWriter<'r, W, A> {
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

    /// Writes the `version` field, right after [`init`](Self::init): 0, or 2
    /// when `unprotectedAttrs` is written (RFC 5652 §8). Variable time:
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

    /// The `encryptedContentInfo` field as a child writer, right after
    /// [`write_version`](Self::write_version), already
    /// [`init`](EncryptedContentInfoWriter::init)ed; every call gives the
    /// same writer. The next field, or [`finish`](Self::finish), ends it.
    /// Variable time: branches only on the encoding structure.
    pub fn encrypted_content_info(
        &mut self,
    ) -> io::Result<&mut EncryptedContentInfoWriter<'r, W, A>> {
        match self.step {
            Step::Version => {
                let rules = self.rules;
                self.slot.open(write_failed, |writer| {
                    let mut info = EncryptedContentInfoWriter::new(writer, rules);
                    info.init()?;
                    Ok(info)
                })?;
                self.step = Step::Info;
            }
            Step::Info => {}
            _ => return Err(misuse("encrypted_content_info right after write_version")),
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
    use crate::content::EncryptedData;
    use crate::fixtures::{attribute, encrypted_content};
    use crate::io::testing::{decoded, write_encrypted};

    #[test]
    fn the_fields_decode_as_the_encrypted_data_under_ber_and_cer() {
        for rules in [EncodingOptions::BER, EncodingOptions::CER] {
            for attrs in [false, true] {
                let mut writer = Asn1Writer::new(Vec::new());
                let mut data = EncryptedDataWriter::new(&mut writer, &rules);
                data.init().unwrap();
                data.write_version(&(if attrs { 2 } else { 0 }).into())
                    .unwrap();
                write_encrypted(data.encrypted_content_info().unwrap(), &encrypted_content())
                    .unwrap();
                if attrs {
                    data.write_unprotected_attrs(&Asn1SetOf::new(vec![attribute()]))
                        .unwrap();
                }
                data.finish().unwrap();

                let encoding = writer.into_inner();
                assert_eq!(&encoding[..2], [0x30, 0x80]);
                let expected = EncryptedData::new(encrypted_content());
                let expected = if attrs {
                    expected.with_unprotected_attrs(vec![attribute()])
                } else {
                    expected
                };
                assert_eq!(decoded::<EncryptedData>(&encoding), expected);
            }
        }
    }

    #[test]
    fn write_unprotected_attrs_before_the_child_writes_its_algorithm_keeps_the_writer() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut data = EncryptedDataWriter::new(&mut writer, &EncodingOptions::BER);
        let attrs = Asn1SetOf::new(vec![attribute()]);
        data.init().unwrap();
        data.write_version(&2.into()).unwrap();
        let info = data.encrypted_content_info().unwrap();
        info.write_content_type(encrypted_content().content_type())
            .unwrap();
        assert_eq!(
            data.write_unprotected_attrs(&attrs).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let info = data.encrypted_content_info().unwrap();
        info.write_content_encryption_algorithm(encrypted_content().content_encryption_algorithm())
            .unwrap();
        data.write_unprotected_attrs(&attrs).unwrap();
        data.finish().unwrap();

        let value = decoded::<EncryptedData>(&writer.into_inner());
        assert_eq!(value.unprotected_attrs(), Some(&[attribute()][..]));
    }

    #[test]
    fn der_is_refused_by_init_with_nothing_written() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut data = EncryptedDataWriter::new(&mut writer, &EncodingOptions::DER);
        assert_eq!(data.init().unwrap_err().kind(), io::ErrorKind::InvalidInput);
        drop(data);
        assert!(writer.into_inner().is_empty());
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut data = EncryptedDataWriter::new(&mut writer, &EncodingOptions::BER);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        assert_eq!(
            kind(data.write_version(&0.into())),
            io::ErrorKind::InvalidInput
        );
        data.init().unwrap();
        assert_eq!(
            kind(data.encrypted_content_info().map(drop)),
            io::ErrorKind::InvalidInput
        );
        data.write_version(&0.into()).unwrap();
        assert_eq!(
            kind(data.write_unprotected_attrs(&Asn1SetOf::new(vec![attribute()]))),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(kind(data.finish().map(drop)), io::ErrorKind::InvalidInput);
    }
}
