use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;

use tc_asn1::{Asn1Integer, Asn1Reader, DecodingContext};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::EncapsulatedContentInfoReader;
use super::support::{Ahead, Slot, check_sequence, guard_read, misuse, read_failed};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    Version,
    Algorithm,
    // encapContentInfo is open in a child reader
    Info,
}

const CHILD_NOT_DONE: &str = "finish once encapContentInfo has read its content type";

/// Reads a `CompressedData` (RFC 3274) field by field from the reader.
///
/// Every field method is called once, in schema order. `encapContentInfo` is
/// a child reader, so compressed content of any size is read as a stream and
/// can be decompressed as it comes; DER, CER and BER are all read.
///
/// ```text
/// CompressedData ::= SEQUENCE {                     -- init
///     version CMSVersion,                           -- read_version
///     compressionAlgorithm CompressionAlgorithmIdentifier,
///                                                   -- read_compression_algorithm
///     encapContentInfo EncapsulatedContentInfo }    -- encap_content_info
///                                                   -- finish
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Read};
/// use tc_asn1::{Asn1Any, Asn1Reader, DecodingContext, DecodingOptions};
/// use tc_asn1::{Encode, EncodingOptions, tag};
/// use tc_asn1_cms::content::{CompressedData, ContentInfo, ContentType};
/// use tc_asn1_cms::io::CompressedDataReader;
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The input may be a file or a socket; DER from memory here
/// let encoded = CompressedData::new(
///     AlgorithmIdentifier::new("1.2.840.113549.1.9.16.3.8".parse()?),
///     ContentInfo::new(ContentType::DATA.oid())
///         .with_content(Asn1Any::primitive(tag::OCTET_STRING, b"zlib stream")),
/// )
/// .encode_to_vec(&EncodingOptions::DER)?;
///
/// let mut context = DecodingContext::new(DecodingOptions::default());
/// let mut reader = Asn1Reader::new(&encoded[..], DecodingOptions::default());
/// reader.read()?;
///
/// let mut compressed = CompressedDataReader::new(&mut reader, &context);
/// compressed.init()?;
/// let version = compressed.read_version(&mut context)?;
/// let algorithm = compressed.read_compression_algorithm(&mut context)?;
///
/// // encapContentInfo is a stream of its own; decompress the content as it comes
/// let info = compressed.encap_content_info()?;
/// let content_type = info.read_content_type(&mut context)?;
/// if let Some(content) = info.content()? {
///     let mut deflated = Vec::new();
///     content.read_to_end(&mut deflated)?;
/// }
///
/// // finish ends encapContentInfo first
/// compressed.finish()?;
/// # Ok::<(), io::Error>(())
/// ```
pub struct CompressedDataReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    slot: Slot<A, EncapsulatedContentInfoReader<R, A>>,
    ahead: Ahead,
    // Whether DER applies, from the context new was given
    der: bool,
    step: Step,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> CompressedDataReader<R, A> {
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

    /// The `compressionAlgorithm` field, decoded under `context`, right after
    /// [`read_version`](Self::read_version). A SEQUENCE that ends first is
    /// `UnexpectedEof`. Variable time: branches only on the encoding
    /// structure.
    pub fn read_compression_algorithm(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<AlgorithmIdentifier> {
        if self.step != Step::Version {
            return Err(misuse(
                "read_compression_algorithm right after read_version",
            ));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let algorithm = self.ahead.field(reader, context);
        let algorithm = guard_read(&mut self.slot, algorithm)?;
        self.step = Step::Algorithm;
        Ok(algorithm)
    }

    /// The `encapContentInfo` field as a child reader, right after
    /// [`read_compression_algorithm`](Self::read_compression_algorithm),
    /// already [`init`](EncapsulatedContentInfoReader::init)ed; every call
    /// gives the same reader. [`finish`](Self::finish) ends it. A SEQUENCE
    /// that ends first is `UnexpectedEof`; the child's `init` refusals are its
    /// own. Variable time: branches only on the encoding structure.
    pub fn encap_content_info(&mut self) -> io::Result<&mut EncapsulatedContentInfoReader<R, A>> {
        match self.step {
            Step::Algorithm => {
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
                    "encap_content_info right after read_compression_algorithm",
                ));
            }
        }
        self.slot.child(read_failed)
    }

    pub(super) fn is_finishable(&self) -> bool {
        self.step == Step::Info && self.slot.is_done()
    }

    /// Ends `encapContentInfo`, what is left of its content skipped, then
    /// reads the end of the SEQUENCE and gives back the reader, past this
    /// value. Called once the child reader from
    /// [`encap_content_info`](Self::encap_content_info) has read its
    /// `eContentType`. An element after the last field is `InvalidData`.
    /// Variable time: branches only on the encoding structure.
    pub fn finish(mut self) -> io::Result<A> {
        if self.step != Step::Info {
            return Err(misuse("finish after encap_content_info"));
        }
        self.slot.close(read_failed, CHILD_NOT_DONE)?;
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let result = self.ahead.end(reader);
        guard_read(&mut self.slot, result)?;
        self.slot.into_held(read_failed, CHILD_NOT_DONE)
    }

    fn reader(&mut self) -> io::Result<&mut Asn1Reader<R>> {
        Ok(self.slot.here(read_failed)?.borrow_mut())
    }
}

#[cfg(test)]
mod tests {
    use tc_asn1::{Asn1Writer, Encode, EncodingOptions};

    use super::*;
    use crate::content::{CompressedData, ContentType};
    use crate::fixtures::alg;
    use crate::io::CompressedDataWriter;
    use crate::io::testing::{ber, der, encap, read_encap, started, with_null_after, write_encap};
    use crate::test_util::{Failure, failure};

    fn zlib() -> AlgorithmIdentifier {
        alg("1.2.840.113549.1.9.16.3.8")
    }

    fn value(content: Option<&[u8]>) -> CompressedData {
        CompressedData::new(zlib(), encap(ContentType::DATA.oid(), content))
    }

    fn read_back(encoding: &[u8], context: &mut DecodingContext) -> io::Result<CompressedData> {
        let mut reader = started(encoding);
        let mut compressed = CompressedDataReader::new(&mut reader, context);
        compressed.init()?;
        let version = compressed.read_version(context)?;
        let algorithm = compressed.read_compression_algorithm(context)?;
        let info = read_encap(compressed.encap_content_info()?, context)?;
        compressed.finish()?;
        let value = CompressedData::new(algorithm, info);
        assert_eq!(version, value.version());
        Ok(value)
    }

    fn written(content: Option<&[u8]>) -> Vec<u8> {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut compressed = CompressedDataWriter::new(&mut writer, &EncodingOptions::CER);
        compressed.init().unwrap();
        compressed.write_version(&0.into()).unwrap();
        compressed.write_compression_algorithm(&zlib()).unwrap();
        let info = compressed.encap_content_info().unwrap();
        write_encap(info, &ContentType::DATA.oid(), content).unwrap();
        compressed.finish().unwrap();
        writer.into_inner()
    }

    #[test]
    fn a_der_encoding_reads_back_field_by_field_with_or_without_content() {
        for content in [None, Some(&b"hello"[..])] {
            let encoding = value(content).encode_to_vec(&EncodingOptions::DER).unwrap();
            assert_eq!(read_back(&encoding, &mut der()).unwrap(), value(content));
        }
    }

    #[test]
    fn a_stream_written_under_cer_reads_back_field_by_field() {
        let content: Vec<u8> = (0..2500u32).map(|i| i as u8).collect();
        for content in [None, Some(&content[..])] {
            let read = read_back(&written(content), &mut ber()).unwrap();
            assert_eq!(read, value(content));
        }
    }

    #[test]
    fn finish_skips_what_is_left_of_the_content() {
        let encoding = value(Some(&[0xC3; 300]))
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap();
        let mut context = der();
        let mut reader = started(&encoding);
        let mut compressed = CompressedDataReader::new(&mut reader, &context);
        compressed.init().unwrap();
        compressed.read_version(&mut context).unwrap();
        compressed.read_compression_algorithm(&mut context).unwrap();
        let info = compressed.encap_content_info().unwrap();
        info.read_content_type(&mut context).unwrap();
        info.content()
            .unwrap()
            .unwrap()
            .read_exact(&mut [0u8; 10])
            .unwrap();
        compressed.finish().unwrap();
        assert_eq!(reader.read().unwrap(), None);
    }

    #[test]
    fn finish_before_the_child_reads_its_content_type_is_invalid_input() {
        let encoding = value(None).encode_to_vec(&EncodingOptions::DER).unwrap();
        let mut context = der();
        let mut reader = started(&encoding);
        let mut compressed = CompressedDataReader::new(&mut reader, &context);
        compressed.init().unwrap();
        compressed.read_version(&mut context).unwrap();
        compressed.read_compression_algorithm(&mut context).unwrap();
        compressed.encap_content_info().unwrap();
        assert_eq!(
            compressed.finish().map(drop).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn an_element_after_the_last_field_is_invalid_data() {
        let encoding = with_null_after(&value(None).encode_to_vec(&EncodingOptions::DER).unwrap());
        assert_eq!(
            failure(read_back(&encoding, &mut ber())),
            Err(Failure::Kind(io::ErrorKind::InvalidData))
        );
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let encoding = value(None).encode_to_vec(&EncodingOptions::DER).unwrap();
        let mut context = der();
        let mut reader = started(&encoding);
        let mut compressed = CompressedDataReader::new(&mut reader, &context);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        assert_eq!(
            kind(compressed.read_version(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        compressed.init().unwrap();
        assert_eq!(
            kind(
                compressed
                    .read_compression_algorithm(&mut context)
                    .map(drop)
            ),
            io::ErrorKind::InvalidInput
        );
        compressed.read_version(&mut context).unwrap();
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
