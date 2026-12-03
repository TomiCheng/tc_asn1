use std::borrow::BorrowMut;
use std::io::{self, Write};
use std::marker::PhantomData;

use tc_asn1::{Asn1Integer, Asn1Length, Asn1Writer, Encode, EncodingOptions, EncodingType, tag};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::EncapsulatedContentInfoWriter;
use super::support::{Slot, misuse, write_failed};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    Version,
    Algorithm,
    // encapContentInfo is open in a child writer
    Info,
}

const CHILD_NOT_DONE: &str = "finish once encapContentInfo has written its content type";

/// Writes a `CompressedData` (RFC 3274) field by field to the writer.
///
/// The fields are written in schema order. `encapContentInfo` is a child
/// writer, so compressed content of any size is written as it comes. The
/// lengths are indefinite: BER or CER, not DER. For DER, encode a
/// [`CompressedData`](crate::content::CompressedData) instead.
///
/// ```text
/// CompressedData ::= SEQUENCE {                     -- init
///     version CMSVersion,                           -- write_version
///     compressionAlgorithm CompressionAlgorithmIdentifier,
///                                                   -- write_compression_algorithm
///     encapContentInfo EncapsulatedContentInfo }    -- encap_content_info
///                                                   -- finish
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Write};
/// use tc_asn1::{Asn1Writer, EncodingOptions};
/// use tc_asn1_cms::content::ContentType;
/// use tc_asn1_cms::io::CompressedDataWriter;
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The output may be a file or a socket; a Vec here
/// let mut writer = Asn1Writer::new(Vec::new());
///
/// let mut compressed = CompressedDataWriter::new(&mut writer, &EncodingOptions::CER);
/// compressed.init()?;
/// compressed.write_version(&0.into())?;
/// compressed.write_compression_algorithm(&AlgorithmIdentifier::new(
///     "1.2.840.113549.1.9.16.3.8".parse()?,
/// ))?;
///
/// // encapContentInfo is a stream of its own; compress the content as it is written
/// let info = compressed.encap_content_info()?;
/// info.write_content_type(&ContentType::DATA.oid())?;
/// info.content()?.write_all(b"zlib stream")?;
///
/// // finish ends encapContentInfo and the SEQUENCE, and gives the writer back
/// compressed.finish()?;
/// let encoded = writer.into_inner();
/// # Ok::<(), io::Error>(())
/// ```
pub struct CompressedDataWriter<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> {
    slot: Slot<A, EncapsulatedContentInfoWriter<'r, W, A>>,
    rules: &'r EncodingOptions,
    step: Step,
    _write: PhantomData<W>,
}

impl<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> CompressedDataWriter<'r, W, A> {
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

    /// Writes the `version` field, right after [`init`](Self::init): 0 (RFC
    /// 3274). Variable time: branches only on the encoding structure.
    pub fn write_version(&mut self, version: &Asn1Integer) -> io::Result<()> {
        if self.step != Step::Init {
            return Err(misuse("write_version right after init"));
        }
        let rules = self.rules;
        version.encode_to_writer(rules, self.writer()?)?;
        self.step = Step::Version;
        Ok(())
    }

    /// Writes the `compressionAlgorithm` field, right after
    /// [`write_version`](Self::write_version). Variable time: branches only on
    /// the encoding structure.
    pub fn write_compression_algorithm(
        &mut self,
        algorithm: &AlgorithmIdentifier,
    ) -> io::Result<()> {
        if self.step != Step::Version {
            return Err(misuse(
                "write_compression_algorithm right after write_version",
            ));
        }
        let rules = self.rules;
        algorithm.encode_to_writer(rules, self.writer()?)?;
        self.step = Step::Algorithm;
        Ok(())
    }

    /// The `encapContentInfo` field as a child writer, right after
    /// [`write_compression_algorithm`](Self::write_compression_algorithm),
    /// already [`init`](EncapsulatedContentInfoWriter::init)ed; every call
    /// gives the same writer. [`finish`](Self::finish) ends it. Variable time:
    /// branches only on the encoding structure.
    pub fn encap_content_info(
        &mut self,
    ) -> io::Result<&mut EncapsulatedContentInfoWriter<'r, W, A>> {
        match self.step {
            Step::Algorithm => {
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
                    "encap_content_info right after write_compression_algorithm",
                ));
            }
        }
        self.slot.child(write_failed)
    }

    pub(super) fn is_finishable(&self) -> bool {
        self.step == Step::Info && self.slot.is_done()
    }

    /// Ends `encapContentInfo`, then the SEQUENCE, and gives back the writer,
    /// past this value. Called once the child writer from
    /// [`encap_content_info`](Self::encap_content_info) has written its
    /// `eContentType`. Variable time: branches only on the encoding structure.
    pub fn finish(self) -> io::Result<A> {
        if self.step != Step::Info {
            return Err(misuse("finish after encap_content_info"));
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
    use crate::content::{CompressedData, ContentType};
    use crate::fixtures::alg;
    use crate::io::testing::{decoded, encap, write_encap};

    fn zlib() -> AlgorithmIdentifier {
        alg("1.2.840.113549.1.9.16.3.8")
    }

    fn written(rules: &EncodingOptions, content: Option<&[u8]>) -> Vec<u8> {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut compressed = CompressedDataWriter::new(&mut writer, rules);
        compressed.init().unwrap();
        compressed.write_version(&0.into()).unwrap();
        compressed.write_compression_algorithm(&zlib()).unwrap();
        let info = compressed.encap_content_info().unwrap();
        write_encap(info, &ContentType::DATA.oid(), content).unwrap();
        compressed.finish().unwrap();
        writer.into_inner()
    }

    #[test]
    fn detached_content_decodes_to_the_same_value_as_der_under_ber_and_cer() {
        for rules in [EncodingOptions::BER, EncodingOptions::CER] {
            let encoding = written(&rules, None);
            assert_eq!(&encoding[..2], [0x30, 0x80]);
            let expected = CompressedData::new(zlib(), encap(ContentType::DATA.oid(), None));
            assert_eq!(decoded::<CompressedData>(&encoding), expected);
        }
    }

    #[test]
    fn the_content_is_written_as_a_constructed_octet_string() {
        let value = decoded::<CompressedData>(&written(&EncodingOptions::CER, Some(b"hello")));
        let content = value.encap_content_info().content().unwrap();
        assert_eq!(content.as_ref().tag(), [0x24]);
    }

    #[test]
    fn der_is_refused_by_init_with_nothing_written() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut compressed = CompressedDataWriter::new(&mut writer, &EncodingOptions::DER);
        assert_eq!(
            compressed.init().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        drop(compressed);
        assert!(writer.into_inner().is_empty());
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut compressed = CompressedDataWriter::new(&mut writer, &EncodingOptions::BER);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        assert_eq!(
            kind(compressed.write_version(&0.into())),
            io::ErrorKind::InvalidInput
        );
        compressed.init().unwrap();
        assert_eq!(
            kind(compressed.write_compression_algorithm(&zlib())),
            io::ErrorKind::InvalidInput
        );
        compressed.write_version(&0.into()).unwrap();
        assert_eq!(
            kind(compressed.encap_content_info().map(drop)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(compressed.finish().map(drop)),
            io::ErrorKind::InvalidInput
        );
    }
}
