use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;
use std::mem;

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1OctetReader;
use tc_asn1::{Asn1Error, Asn1Oid, Asn1Reader, DecodingContext, Kind, tag};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::support::{left_over, misuse, read_end, read_failed, read_field};

// encryptedContent [0] IMPLICIT OCTET STRING, constructed form; [0x80] is its primitive form
const CONTENT: &[u8] = &[0xA0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    ContentType,
    Algorithm,
    // encryptedContent is open in a child reader
    Content,
    // the SEQUENCE ended without encryptedContent; its end is read
    NoContent,
}

// The reader, or the child reading encryptedContent that holds it
enum Source<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    Reader(A),
    Content(Asn1OctetReader<R, A>),
    // a child that failed to open took the reader with it
    Gone,
}

/// Reads an `EncryptedContentInfo` field by field from the reader.
///
/// The encrypted content is read as a stream, whatever its size; DER, CER
/// and BER are all read.
///
/// ```text
/// EncryptedContentInfo ::= SEQUENCE {               -- init
///     contentType ContentType,                      -- read_content_type
///     contentEncryptionAlgorithm ContentEncryptionAlgorithmIdentifier,
///                                                   -- read_content_encryption_algorithm
///     encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL }
///                                                   -- encrypted_content
///                                                   -- finish
/// EncryptedContent ::= OCTET STRING
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Read};
/// use tc_asn1::{Asn1OctetString, Asn1Reader, DecodingContext, DecodingOptions};
/// use tc_asn1::{Encode, EncodingOptions};
/// use tc_asn1_cms::content::{ContentType, EncryptedContentInfo};
/// use tc_asn1_cms::io::EncryptedContentInfoReader;
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The input may be a file or a socket; DER from memory here
/// let encoded = EncryptedContentInfo::new(
///     ContentType::DATA.oid(),
///     AlgorithmIdentifier::new("2.16.840.1.101.3.4.1.42".parse()?),
/// )
/// .with_encrypted_content(Asn1OctetString::new(&[0xC3; 2500]))
/// .encode_to_vec(&EncodingOptions::DER)?;
///
/// let mut context = DecodingContext::new(DecodingOptions::default());
/// let mut reader = Asn1Reader::new(&encoded[..], DecodingOptions::default());
/// reader.read()?;
///
/// let mut info = EncryptedContentInfoReader::new(&mut reader, &context);
/// info.init()?;
/// let content_type = info.read_content_type(&mut context)?;
/// let algorithm = info.read_content_encryption_algorithm(&mut context)?;
///
/// // encryptedContent is OPTIONAL; when present, read it as it comes
/// if let Some(content) = info.encrypted_content()? {
///     let mut ciphertext = Vec::new();
///     content.read_to_end(&mut ciphertext)?;
/// }
///
/// // finish reads the end of the SEQUENCE and gives the reader back
/// info.finish()?;
/// # Ok::<(), io::Error>(())
/// ```
pub struct EncryptedContentInfoReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    source: Source<R, A>,
    // Whether DER applies, from the context new was given
    der: bool,
    step: Step,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> EncryptedContentInfoReader<R, A> {
    /// Takes the reader, and from `context` whether DER applies; the fields
    /// take the context again, as a child stream of a larger structure is
    /// given it by its parent. Nothing is read until [`init`](Self::init).
    /// Constant time: reads nothing.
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

    /// The `contentType` field, decoded under `context`, right after
    /// [`init`](Self::init). A SEQUENCE
    /// that ends first is `UnexpectedEof`. Variable time: branches only on the
    /// encoding structure.
    pub fn read_content_type(&mut self, context: &mut DecodingContext) -> io::Result<Asn1Oid> {
        if self.step != Step::Init {
            return Err(misuse("read_content_type right after init"));
        }
        let content_type = read_field(reader_of(&mut self.source)?, context);
        let content_type = self.guard(content_type)?;
        self.step = Step::ContentType;
        Ok(content_type)
    }

    /// The `contentEncryptionAlgorithm` field, decoded under `context`, right after
    /// [`read_content_type`](Self::read_content_type). A SEQUENCE that ends first is
    /// `UnexpectedEof`. Variable time: branches only on the encoding structure.
    pub fn read_content_encryption_algorithm(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<AlgorithmIdentifier> {
        if self.step != Step::ContentType {
            return Err(misuse(
                "read_content_encryption_algorithm right after read_content_type",
            ));
        }
        let algorithm = read_field(reader_of(&mut self.source)?, context);
        let algorithm = self.guard(algorithm)?;
        self.step = Step::Algorithm;
        Ok(algorithm)
    }

    /// The `encryptedContent` field as a stream, after
    /// [`read_content_encryption_algorithm`](Self::read_content_encryption_algorithm);
    /// `None` when it is absent. Every call gives the same stream. Both the
    /// primitive form `80` and the segmented form `A0` are read; under DER
    /// the segmented form, or a length not in the DER form, is `NotDer`. An
    /// element other than `[0]` is `InvalidData`. Variable time: branches only
    /// on the encoding structure.
    pub fn encrypted_content(&mut self) -> io::Result<Option<&mut Asn1OctetReader<R, A>>> {
        match self.step {
            Step::Algorithm => self.open_content()?,
            Step::Content | Step::NoContent => {}
            _ => {
                return Err(misuse(
                    "encrypted_content after read_content_encryption_algorithm",
                ));
            }
        }
        match &mut self.source {
            Source::Content(octets) => Ok(Some(octets)),
            _ => Ok(None),
        }
    }

    // Reads the element after contentEncryptionAlgorithm and opens it when it is encryptedContent
    fn open_content(&mut self) -> io::Result<()> {
        let opened = self.open_octets();
        self.guard(opened)
    }

    fn open_octets(&mut self) -> io::Result<()> {
        let reader = reader_of(&mut self.source)?;
        match reader.read()? {
            Some(Kind::End) => {
                self.step = Step::NoContent;
                return Ok(());
            }
            Some(kind) => {
                let found = reader.tag();
                if found != [0x80] && found != CONTENT {
                    return Err(left_over());
                }
                if self.der && (kind == Kind::Begin || !reader.is_der_length()) {
                    return Err(Asn1Error::NotDer.into());
                }
            }
            None => return Err(io::ErrorKind::UnexpectedEof.into()),
        }
        let Source::Reader(reader) = mem::replace(&mut self.source, Source::Gone) else {
            return Err(read_failed());
        };
        let mut octets = Asn1OctetReader::new(reader, CONTENT);
        octets.init()?;
        self.source = Source::Content(octets);
        self.step = Step::Content;
        Ok(())
    }

    // Whether finish can be called: a parent checks before taking the reader back
    pub(super) fn is_finishable(&self) -> bool {
        matches!(self.step, Step::Algorithm | Step::Content | Step::NoContent)
    }

    /// Reads the end of the SEQUENCE and gives back the reader, past this
    /// value. Called after
    /// [`read_content_encryption_algorithm`](Self::read_content_encryption_algorithm);
    /// what is left of `encryptedContent`, read or not, is skipped. An element
    /// after the last field is `InvalidData`. Variable time: branches only on
    /// the encoding structure.
    pub fn finish(mut self) -> io::Result<A> {
        match self.step {
            Step::Algorithm => self.open_content()?,
            Step::Content | Step::NoContent => {}
            _ => {
                return Err(misuse("finish after read_content_encryption_algorithm"));
            }
        }
        let mut reader = match self.source {
            Source::Reader(reader) => reader,
            Source::Content(octets) => octets.finish()?,
            Source::Gone => return Err(read_failed()),
        };
        if self.step == Step::Content {
            let ended = read_end(reader.borrow_mut());
            reader.borrow_mut().guard(ended)?;
        }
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
        Source::Content(_) => Err(misuse("the reader is lent to encryptedContent")),
        Source::Gone => Err(read_failed()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use tc_asn1::{
        Asn1Integer, Asn1OctetString, Asn1Writer, Decode, DecodingOptions, Encode, EncodingOptions,
    };

    use super::*;
    use crate::content::{ContentType, EncryptedContentInfo};
    use crate::fixtures::alg;
    use crate::io::EncryptedContentInfoWriter;
    use crate::test_util::{Failure, failure};

    // contentType id-data and contentEncryptionAlgorithm 1.2.3, the 17 octets every encoding below starts with
    const FIELDS: [u8; 17] = [
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, // id-data
        0x30, 0x04, 0x06, 0x02, 0x2A, 0x03, // 1.2.3
    ];

    fn info(content: Option<&[u8]>) -> EncryptedContentInfo {
        let info = EncryptedContentInfo::new(ContentType::DATA.oid(), alg("1.2.3"));
        match content {
            Some(content) => info.with_encrypted_content(Asn1OctetString::new(content)),
            None => info,
        }
    }

    // A definite SEQUENCE of FIELDS followed by `rest`
    fn sequence(rest: &[u8]) -> Vec<u8> {
        let mut encoding = vec![0x30, (FIELDS.len() + rest.len()) as u8];
        encoding.extend_from_slice(&FIELDS);
        encoding.extend_from_slice(rest);
        encoding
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

    // Every field through the reader, the content read to its end
    fn read_back(
        encoding: &[u8],
        context: &mut DecodingContext,
    ) -> io::Result<EncryptedContentInfo> {
        let mut reader = started(encoding);
        let mut fields = EncryptedContentInfoReader::new(&mut reader, context);
        fields.init()?;
        let mut value = EncryptedContentInfo::new(
            fields.read_content_type(context)?,
            fields.read_content_encryption_algorithm(context)?,
        );
        if let Some(content) = fields.encrypted_content()? {
            let mut octets = Vec::new();
            content.read_to_end(&mut octets)?;
            value = value.with_encrypted_content(Asn1OctetString::new(&octets));
        }
        fields.finish()?;
        Ok(value)
    }

    #[test]
    fn a_der_encoding_reads_back_field_by_field_with_or_without_content() {
        for content in [None, Some(&[][..]), Some(&[0xC3; 300][..])] {
            let expected = info(content);
            let encoding = expected.encode_to_vec(&EncodingOptions::DER).unwrap();
            assert_eq!(read_back(&encoding, &mut der()).unwrap(), expected);
        }
    }

    #[test]
    fn segmented_content_written_as_a_stream_reads_back_as_one_stream() {
        let content: Vec<u8> = (0..2500u32).map(|i| i as u8).collect();
        let mut writer = Asn1Writer::new(Vec::new());
        let mut fields = EncryptedContentInfoWriter::new(&mut writer, &EncodingOptions::BER);
        fields.init().unwrap();
        fields.write_content_type(&ContentType::DATA.oid()).unwrap();
        fields
            .write_content_encryption_algorithm(&alg("1.2.3"))
            .unwrap();
        fields
            .encrypted_content()
            .unwrap()
            .write_all(&content)
            .unwrap();
        fields.finish().unwrap();

        let encoding = writer.into_inner();
        assert_eq!(
            read_back(&encoding, &mut ber()).unwrap(),
            info(Some(&content))
        );
    }

    #[test]
    fn under_der_segmented_content_is_not_der() {
        let encoding = sequence(&[0xA0, 0x80, 0x04, 0x01, 0xAA, 0x00, 0x00]);
        assert_eq!(
            failure(read_back(&encoding, &mut der())),
            Err(Failure::Asn1(Asn1Error::NotDer))
        );
        assert_eq!(
            read_back(&encoding, &mut ber()).unwrap(),
            info(Some(&[0xAA]))
        );
    }

    #[test]
    fn every_call_of_encrypted_content_gives_the_same_stream() {
        let encoding = info(Some(b"abcd"))
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap();
        let mut context = der();
        let mut reader = started(&encoding);
        let mut fields = EncryptedContentInfoReader::new(&mut reader, &context);
        fields.init().unwrap();
        fields.read_content_type(&mut context).unwrap();
        fields
            .read_content_encryption_algorithm(&mut context)
            .unwrap();

        let mut first = [0u8; 1];
        let content = fields.encrypted_content().unwrap().unwrap();
        content.read_exact(&mut first).unwrap();
        let mut rest = Vec::new();
        let content = fields.encrypted_content().unwrap().unwrap();
        content.read_to_end(&mut rest).unwrap();
        assert_eq!((&first[..], &rest[..]), (&b"a"[..], &b"bcd"[..]));
        fields.finish().unwrap();
    }

    #[test]
    fn finish_skips_what_is_left_of_the_content_and_leaves_the_reader_past_the_value() {
        let mut encoding = info(Some(&[0xC3; 300]))
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap();
        encoding.extend_from_slice(&[0x02, 0x01, 0x05]);

        // encrypted_content never called
        let mut context = der();
        let mut reader = started(&encoding);
        let mut fields = EncryptedContentInfoReader::new(&mut reader, &context);
        fields.init().unwrap();
        fields.read_content_type(&mut context).unwrap();
        fields
            .read_content_encryption_algorithm(&mut context)
            .unwrap();
        let reader = fields.finish().unwrap();
        assert_eq!(
            Asn1Integer::decode_from_reader(reader).unwrap(),
            Asn1Integer::from(5)
        );

        // encrypted_content called and read in part
        let mut reader = started(&encoding);
        let mut fields = EncryptedContentInfoReader::new(&mut reader, &context);
        fields.init().unwrap();
        fields.read_content_type(&mut context).unwrap();
        fields
            .read_content_encryption_algorithm(&mut context)
            .unwrap();
        let content = fields.encrypted_content().unwrap().unwrap();
        content.read_exact(&mut [0u8; 10]).unwrap();
        let reader = fields.finish().unwrap();
        assert_eq!(
            Asn1Integer::decode_from_reader(reader).unwrap(),
            Asn1Integer::from(5)
        );
    }

    #[test]
    fn an_element_other_than_the_content_or_after_it_is_invalid_data() {
        let other = sequence(&[0x81, 0x01, 0xAA]);
        let after = sequence(&[0x80, 0x01, 0xAA, 0x05, 0x00]);
        for encoding in [other, after] {
            assert_eq!(
                failure(read_back(&encoding, &mut ber())),
                Err(Failure::Kind(io::ErrorKind::InvalidData))
            );
        }
    }

    #[test]
    fn another_tag_is_unexpected_tag_and_a_sequence_ending_early_is_unexpected_eof() {
        assert_eq!(
            failure(read_back(&[0x31, 0x00], &mut ber())),
            Err(Failure::Asn1(Asn1Error::UnexpectedTag))
        );
        let short = [&[0x30, 0x0B][..], &FIELDS[..11]].concat();
        assert_eq!(
            failure(read_back(&short, &mut ber())),
            Err(Failure::Kind(io::ErrorKind::UnexpectedEof))
        );
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let encoding = info(None).encode_to_vec(&EncodingOptions::DER).unwrap();
        let mut context = der();
        let mut reader = started(&encoding);
        let mut fields = EncryptedContentInfoReader::new(&mut reader, &context);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        assert_eq!(
            kind(fields.read_content_type(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        fields.init().unwrap();
        assert_eq!(kind(fields.init()), io::ErrorKind::InvalidInput);
        assert_eq!(
            kind(
                fields
                    .read_content_encryption_algorithm(&mut context)
                    .map(drop)
            ),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(fields.encrypted_content().map(drop)),
            io::ErrorKind::InvalidInput
        );
        fields.read_content_type(&mut context).unwrap();
        assert_eq!(
            kind(fields.read_content_type(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
    }
}
