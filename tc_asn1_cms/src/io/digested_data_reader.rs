use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;
use std::mem;

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::{Asn1Error, Asn1Integer, Asn1OctetString, Asn1Reader, DecodingContext, Kind, tag};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::EncapsulatedContentInfoReader;
use super::support::{misuse, read_end, read_failed, read_field};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    Version,
    Algorithm,
    // encapContentInfo is open in a child reader
    Info,
    Digest,
}

// The reader, or the child reading encapContentInfo that holds it
enum Source<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    Reader(A),
    Info(EncapsulatedContentInfoReader<R, A>),
    // a child that failed to open or finish took the reader with it
    Gone,
}

/// Reads a `DigestedData` field by field from the reader.
///
/// `encapContentInfo` is a child reader, so content of any size is read as a
/// stream and can be digested as it comes; DER, CER and BER are all read.
///
/// ```text
/// DigestedData ::= SEQUENCE {                       -- init
///     version CMSVersion,                           -- read_version
///     digestAlgorithm DigestAlgorithmIdentifier,    -- read_digest_algorithm
///     encapContentInfo EncapsulatedContentInfo,     -- encap_content_info
///     digest Digest }                               -- read_digest
///                                                   -- finish
/// Digest ::= OCTET STRING
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Read};
/// use tc_asn1::{Asn1Any, Asn1OctetString, Asn1Reader, DecodingContext, DecodingOptions};
/// use tc_asn1::{Encode, EncodingOptions, tag};
/// use tc_asn1_cms::content::{ContentInfo, ContentType, DigestedData};
/// use tc_asn1_cms::io::DigestedDataReader;
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The input may be a file or a socket; DER from memory here
/// let encoded = DigestedData::new(
///     AlgorithmIdentifier::new("2.16.840.1.101.3.4.2.1".parse()?),
///     ContentInfo::new(ContentType::DATA.oid())
///         .with_content(Asn1Any::primitive(tag::OCTET_STRING, b"hello")),
///     Asn1OctetString::new(&[0x11; 32]),
/// )
/// .encode_to_vec(&EncodingOptions::DER)?;
///
/// let mut context = DecodingContext::new(DecodingOptions::default());
/// let mut reader = Asn1Reader::new(&encoded[..], DecodingOptions::default());
/// reader.read()?;
///
/// let mut digested = DigestedDataReader::new(&mut reader, &context);
/// digested.init()?;
/// let version = digested.read_version(&mut context)?;
/// let algorithm = digested.read_digest_algorithm(&mut context)?;
///
/// // encapContentInfo is a stream of its own; feed the content to the digest as it comes
/// let info = digested.encap_content_info()?;
/// let content_type = info.read_content_type(&mut context)?;
/// if let Some(content) = info.content()? {
///     let mut text = String::new();
///     content.read_to_string(&mut text)?;
/// }
///
/// // read_digest ends encapContentInfo first; compare it with the digest computed
/// let digest = digested.read_digest(&mut context)?;
/// digested.finish()?;
/// # Ok::<(), io::Error>(())
/// ```
pub struct DigestedDataReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    source: Source<R, A>,
    // Whether DER applies, from the context new was given
    der: bool,
    step: Step,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> DigestedDataReader<R, A> {
    /// Takes the reader, and from `context` whether DER applies; the fields
    /// take the context again, and so do those of the child reader.
    /// Nothing is read until [`init`](Self::init). Constant time: reads
    /// nothing.
    pub fn new(reader: A, context: &DecodingContext) -> Self {
        Self::with_der(reader, context.is_der())
    }

    pub(super) fn with_der(reader: A, der: bool) -> Self {
        Self {
            source: Source::Reader(reader),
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
        let reader = reader_of(&mut self.source)?;
        if reader.kind() != Some(Kind::Begin) {
            return Err(misuse("init only after read gives Begin"));
        }
        let checked = if reader.tag() != tag::SEQUENCE {
            Err(Asn1Error::UnexpectedTag.into())
        } else if self.der && !reader.is_der_length() {
            Err(Asn1Error::NotDer.into())
        } else {
            Ok(())
        };
        self.guard(checked)?;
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
        let version = read_field(reader_of(&mut self.source)?, context);
        let version = self.guard(version)?;
        self.step = Step::Version;
        Ok(version)
    }

    /// The `digestAlgorithm` field, decoded under `context`, right after
    /// [`read_version`](Self::read_version). A SEQUENCE that ends first is
    /// `UnexpectedEof`. Variable time: branches only on the encoding
    /// structure.
    pub fn read_digest_algorithm(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<AlgorithmIdentifier> {
        if self.step != Step::Version {
            return Err(misuse("read_digest_algorithm right after read_version"));
        }
        let algorithm = read_field(reader_of(&mut self.source)?, context);
        let algorithm = self.guard(algorithm)?;
        self.step = Step::Algorithm;
        Ok(algorithm)
    }

    /// The `encapContentInfo` field as a child reader, after
    /// [`read_digest_algorithm`](Self::read_digest_algorithm), already
    /// [`init`](EncapsulatedContentInfoReader::init)ed; every call gives the
    /// same reader. Its fields are read through it, and
    /// [`read_digest`](Self::read_digest) ends it. A SEQUENCE that ends first
    /// is `UnexpectedEof`; the child's `init` refusals are its own. Variable
    /// time: branches only on the encoding structure.
    pub fn encap_content_info(&mut self) -> io::Result<&mut EncapsulatedContentInfoReader<R, A>> {
        match self.step {
            Step::Algorithm => self.open_info()?,
            Step::Info => {}
            _ => {
                return Err(misuse("encap_content_info after read_digest_algorithm"));
            }
        }
        match &mut self.source {
            Source::Info(info) => Ok(info),
            _ => Err(read_failed()),
        }
    }

    fn open_info(&mut self) -> io::Result<()> {
        let opened = self.open_child();
        self.guard(opened)
    }

    fn open_child(&mut self) -> io::Result<()> {
        match reader_of(&mut self.source)?.read()? {
            Some(Kind::Begin | Kind::Primitive) => {}
            _ => return Err(io::ErrorKind::UnexpectedEof.into()),
        }
        let Source::Reader(reader) = mem::replace(&mut self.source, Source::Gone) else {
            return Err(read_failed());
        };
        let mut info = EncapsulatedContentInfoReader::with_der(reader, self.der);
        info.init()?;
        self.source = Source::Info(info);
        self.step = Step::Info;
        Ok(())
    }

    /// The `digest` field, decoded under `context`, after the child reader
    /// from [`encap_content_info`](Self::encap_content_info) has read its
    /// `eContentType`; the child is ended first, what is left of its content
    /// skipped. A SEQUENCE that ends first is `UnexpectedEof`. Variable time:
    /// branches only on the encoding structure.
    pub fn read_digest(&mut self, context: &mut DecodingContext) -> io::Result<Asn1OctetString> {
        let Source::Info(info) = &self.source else {
            return Err(misuse("read_digest after encap_content_info"));
        };
        if self.step != Step::Info || !info.is_finishable() {
            return Err(misuse(
                "read_digest after encap_content_info has read its content type",
            ));
        }
        let Source::Info(info) = mem::replace(&mut self.source, Source::Gone) else {
            return Err(read_failed());
        };
        self.source = Source::Reader(info.finish()?);
        let digest = read_field(reader_of(&mut self.source)?, context);
        let digest = self.guard(digest)?;
        self.step = Step::Digest;
        Ok(digest)
    }

    // Whether finish can be called: a parent checks before taking the reader back
    pub(super) fn is_finishable(&self) -> bool {
        self.step == Step::Digest
    }

    /// Reads the end of the SEQUENCE and gives back the reader, past this
    /// value. Called after [`read_digest`](Self::read_digest). An element
    /// after the last field is `InvalidData`. Variable time: branches only on
    /// the encoding structure.
    pub fn finish(self) -> io::Result<A> {
        if self.step != Step::Digest {
            return Err(misuse("finish after read_digest"));
        }
        let Source::Reader(mut reader) = self.source else {
            return Err(read_failed());
        };
        let ended = read_end(reader.borrow_mut());
        reader.borrow_mut().guard(ended)?;
        Ok(reader)
    }

    // Gives `result` back; an error other than a call out of order leaves the
    // reader underneath failed, and this stream failed with it
    fn guard<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        match result {
            Err(error) if error.kind() != io::ErrorKind::InvalidInput => {
                let result = match &mut self.source {
                    Source::Reader(reader) => reader.borrow_mut().guard(Err(error)),
                    _ => Err(error),
                };
                self.source = Source::Gone;
                result
            }
            result => result,
        }
    }
}

fn reader_of<R: Read, A: BorrowMut<Asn1Reader<R>>>(
    source: &mut Source<R, A>,
) -> io::Result<&mut Asn1Reader<R>> {
    match source {
        Source::Reader(reader) => Ok(reader.borrow_mut()),
        Source::Info(_) => Err(misuse("the reader is lent to encapContentInfo")),
        Source::Gone => Err(read_failed()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use tc_asn1::{Asn1Any, Asn1Oid, Asn1Writer, DecodingOptions, Encode, EncodingOptions};

    use super::*;
    use crate::content::{ContentInfo, ContentType, DigestedData};
    use crate::fixtures::sha256;
    use crate::io::DigestedDataWriter;
    use crate::test_util::{Failure, failure};

    // The fields of a DigestedData read through the reader, the content read to its end
    #[derive(Debug, PartialEq)]
    struct Fields {
        version: Asn1Integer,
        algorithm: AlgorithmIdentifier,
        content_type: Asn1Oid,
        content: Option<Vec<u8>>,
        digest: Asn1OctetString,
    }

    fn expected(content: Option<&[u8]>) -> Fields {
        Fields {
            version: 0.into(),
            algorithm: sha256(),
            content_type: ContentType::DATA.oid(),
            content: content.map(<[u8]>::to_vec),
            digest: Asn1OctetString::new(&[0x11; 32]),
        }
    }

    fn der_digested(content: Option<&[u8]>) -> Vec<u8> {
        let info = ContentInfo::new(ContentType::DATA.oid());
        let info = match content {
            Some(content) => info.with_content(Asn1Any::primitive(tag::OCTET_STRING, content)),
            None => info,
        };
        DigestedData::new(sha256(), info, Asn1OctetString::new(&[0x11; 32]))
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap()
    }

    fn started(encoding: &[u8]) -> Asn1Reader<&[u8]> {
        let mut reader = Asn1Reader::new(encoding, DecodingOptions::default());
        reader.read().unwrap();
        reader
    }

    fn ber() -> DecodingContext {
        DecodingContext::new(DecodingOptions::default())
    }

    fn der() -> DecodingContext {
        DecodingContext::new_der(DecodingOptions::default())
    }

    fn read_back(encoding: &[u8], context: &mut DecodingContext) -> io::Result<Fields> {
        let mut reader = started(encoding);
        let mut digested = DigestedDataReader::new(&mut reader, context);
        digested.init()?;
        let version = digested.read_version(context)?;
        let algorithm = digested.read_digest_algorithm(context)?;
        let info = digested.encap_content_info()?;
        let content_type = info.read_content_type(context)?;
        let content = match info.content()? {
            Some(content) => {
                let mut octets = Vec::new();
                content.read_to_end(&mut octets)?;
                Some(octets)
            }
            None => None,
        };
        let digest = digested.read_digest(context)?;
        digested.finish()?;
        Ok(Fields {
            version,
            algorithm,
            content_type,
            content,
            digest,
        })
    }

    // The fields of `expected(content)` through the writer
    fn written(content: Option<&[u8]>) -> Vec<u8> {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut digested = DigestedDataWriter::new(&mut writer, &EncodingOptions::CER);
        digested.init().unwrap();
        digested.write_version(&0.into()).unwrap();
        digested.write_digest_algorithm(&sha256()).unwrap();
        let info = digested.encap_content_info().unwrap();
        info.write_content_type(&ContentType::DATA.oid()).unwrap();
        if let Some(content) = content {
            info.content().unwrap().write_all(content).unwrap();
        }
        digested
            .write_digest(&Asn1OctetString::new(&[0x11; 32]))
            .unwrap();
        digested.finish().unwrap();
        writer.into_inner()
    }

    #[test]
    fn a_der_encoding_reads_back_field_by_field_with_or_without_content() {
        for content in [None, Some(&b"hello"[..])] {
            let read = read_back(&der_digested(content), &mut der()).unwrap();
            assert_eq!(read, expected(content));
        }
    }

    #[test]
    fn a_stream_written_under_cer_reads_back_field_by_field() {
        let content: Vec<u8> = (0..2500u32).map(|i| i as u8).collect();
        for content in [None, Some(&content[..])] {
            let read = read_back(&written(content), &mut ber()).unwrap();
            assert_eq!(read, expected(content));
        }
    }

    #[test]
    fn read_digest_skips_what_is_left_of_the_content() {
        let encoding = der_digested(Some(&[0xC3; 300]));
        for read_some in [false, true] {
            let mut context = der();
            let mut reader = started(&encoding);
            let mut digested = DigestedDataReader::new(&mut reader, &context);
            digested.init().unwrap();
            digested.read_version(&mut context).unwrap();
            digested.read_digest_algorithm(&mut context).unwrap();
            let info = digested.encap_content_info().unwrap();
            info.read_content_type(&mut context).unwrap();
            if read_some {
                let content = info.content().unwrap().unwrap();
                content.read_exact(&mut [0u8; 10]).unwrap();
            }
            let digest = digested.read_digest(&mut context).unwrap();
            assert_eq!(digest, Asn1OctetString::new(&[0x11; 32]));
            digested.finish().unwrap();
            assert_eq!(reader.read().unwrap(), None);
        }
    }

    #[test]
    fn read_digest_before_the_child_reads_its_content_type_keeps_the_reader() {
        let encoding = der_digested(Some(b"hello"));
        let mut context = der();
        let mut reader = started(&encoding);
        let mut digested = DigestedDataReader::new(&mut reader, &context);
        digested.init().unwrap();
        digested.read_version(&mut context).unwrap();
        digested.read_digest_algorithm(&mut context).unwrap();
        assert_eq!(
            digested.read_digest(&mut context).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        digested.encap_content_info().unwrap();
        assert_eq!(
            digested.read_digest(&mut context).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let info = digested.encap_content_info().unwrap();
        info.read_content_type(&mut context).unwrap();
        digested.read_digest(&mut context).unwrap();
        digested.finish().unwrap();
    }

    #[test]
    fn an_element_after_the_digest_is_invalid_data_and_an_early_end_unexpected_eof() {
        let encoding = der_digested(None);
        let mut longer = encoding.clone();
        longer[1] += 2;
        longer.extend_from_slice(&[0x05, 0x00]);
        assert_eq!(
            failure(read_back(&longer, &mut ber())),
            Err(Failure::Kind(io::ErrorKind::InvalidData))
        );
        // version and digestAlgorithm only
        let short = [0x30, 0x10, 0x02, 0x01, 0x00]
            .iter()
            .chain(&encoding[5..18])
            .copied()
            .collect::<Vec<u8>>();
        assert_eq!(
            failure(read_back(&short, &mut ber())),
            Err(Failure::Kind(io::ErrorKind::UnexpectedEof))
        );
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let encoding = der_digested(None);
        let mut context = der();
        let mut reader = started(&encoding);
        let mut digested = DigestedDataReader::new(&mut reader, &context);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        assert_eq!(
            kind(digested.read_version(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        digested.init().unwrap();
        assert_eq!(kind(digested.init()), io::ErrorKind::InvalidInput);
        assert_eq!(
            kind(digested.read_digest_algorithm(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(digested.encap_content_info().map(drop)),
            io::ErrorKind::InvalidInput
        );
        digested.read_version(&mut context).unwrap();
        assert_eq!(
            kind(digested.read_version(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(digested.finish().map(drop)),
            io::ErrorKind::InvalidInput
        );
    }
}
