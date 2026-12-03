use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;
use std::mem;

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1OctetReader;
use tc_asn1::{Asn1Error, Asn1Oid, Asn1Reader, DecodingContext, Kind, tag};

use super::support::{left_over, misuse, read_end, read_failed, read_field};

// eContent [0] EXPLICIT OCTET STRING
const CONTENT: &[u8] = &[0xA0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    ContentType,
    // eContent is open in a child reader
    Content,
    // the SEQUENCE ended without eContent; its end is read
    NoContent,
}

// The reader, or the child reading eContent that holds it
enum Source<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    Reader(A),
    Content(Asn1OctetReader<R, A>),
    // a child that failed to open took the reader with it
    Gone,
}

/// Reads an `EncapsulatedContentInfo` field by field from the reader: the
/// `encapContentInfo` of `SignedData`, `DigestedData` and `AuthenticatedData`.
///
/// The fields are named as on
/// [`ContentInfo`](crate::content::ContentInfo), the type it decodes to in
/// memory: `eContentType` is [`read_content_type`](Self::read_content_type),
/// `eContent` is [`content`](Self::content). The content is read as a stream,
/// whatever its size; DER, CER and BER are all read.
///
/// ```text
/// EncapsulatedContentInfo ::= SEQUENCE {            -- init
///     eContentType ContentType,                     -- read_content_type
///     eContent [0] EXPLICIT OCTET STRING OPTIONAL } -- content
///                                                   -- finish
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Read};
/// use tc_asn1::{Asn1Any, Asn1Reader, DecodingContext, DecodingOptions};
/// use tc_asn1::{Encode, EncodingOptions, tag};
/// use tc_asn1_cms::content::{ContentInfo, ContentType};
/// use tc_asn1_cms::io::EncapsulatedContentInfoReader;
///
/// // The input may be a file or a socket; DER from memory here
/// let encoded = ContentInfo::new(ContentType::DATA.oid())
///     .with_content(Asn1Any::primitive(tag::OCTET_STRING, b"hello"))
///     .encode_to_vec(&EncodingOptions::DER)?;
///
/// let mut context = DecodingContext::new(DecodingOptions::default());
/// let mut reader = Asn1Reader::new(&encoded[..], DecodingOptions::default());
/// reader.read()?;
///
/// let mut info = EncapsulatedContentInfoReader::new(&mut reader, &context);
/// info.init()?;
/// let content_type = info.read_content_type(&mut context)?;
///
/// // eContent is OPTIONAL; when present, read it as it comes
/// if let Some(content) = info.content()? {
///     let mut text = String::new();
///     content.read_to_string(&mut text)?;
/// }
///
/// // finish reads the end of the SEQUENCE and gives the reader back
/// info.finish()?;
/// # Ok::<(), io::Error>(())
/// ```
pub struct EncapsulatedContentInfoReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    source: Source<R, A>,
    // Whether DER applies, from the context new was given
    der: bool,
    step: Step,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> EncapsulatedContentInfoReader<R, A> {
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

    /// The `eContentType` field, decoded under `context`, right after
    /// [`init`](Self::init). A SEQUENCE that ends first is `UnexpectedEof`.
    /// Variable time: branches only on the encoding structure.
    pub fn read_content_type(&mut self, context: &mut DecodingContext) -> io::Result<Asn1Oid> {
        if self.step != Step::Init {
            return Err(misuse("read_content_type right after init"));
        }
        let content_type = read_field(reader_of(&mut self.source)?, context);
        let content_type = self.guard(content_type)?;
        self.step = Step::ContentType;
        Ok(content_type)
    }

    /// The `eContent` field as a stream, after
    /// [`read_content_type`](Self::read_content_type); `None` when it is
    /// absent. Every call gives the same stream. Inside its `[0]`, both the
    /// primitive OCTET STRING `04` and the segmented form `24` are read; under
    /// DER the segmented form, or a length not in the DER form, is `NotDer`.
    /// An element other than `[0]` is `InvalidData`, and content other than an
    /// OCTET STRING is `UnexpectedTag`. Variable time: branches only on the
    /// encoding structure.
    pub fn content(&mut self) -> io::Result<Option<&mut Asn1OctetReader<R, A>>> {
        match self.step {
            Step::ContentType => self.open_content()?,
            Step::Content | Step::NoContent => {}
            _ => return Err(misuse("content after read_content_type")),
        }
        match &mut self.source {
            Source::Content(octets) => Ok(Some(octets)),
            _ => Ok(None),
        }
    }

    // Reads the element after eContentType and, when it is eContent, opens the OCTET STRING inside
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
                if reader.tag() != CONTENT {
                    return Err(left_over());
                }
                if kind != Kind::Begin {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "primitive encoding of an EXPLICIT tag",
                    ));
                }
                if self.der && !reader.is_der_length() {
                    return Err(Asn1Error::NotDer.into());
                }
            }
            None => return Err(io::ErrorKind::UnexpectedEof.into()),
        }
        match reader.read()? {
            Some(Kind::Begin) if self.der => return Err(Asn1Error::NotDer.into()),
            Some(Kind::Primitive) if self.der && !reader.is_der_length() => {
                return Err(Asn1Error::NotDer.into());
            }
            Some(Kind::Begin | Kind::Primitive) => {}
            // an EXPLICIT tag with nothing inside
            Some(Kind::End) => return Err(Asn1Error::MalformedValue.into()),
            None => return Err(io::ErrorKind::UnexpectedEof.into()),
        }
        let Source::Reader(reader) = mem::replace(&mut self.source, Source::Gone) else {
            return Err(read_failed());
        };
        let mut octets = Asn1OctetReader::with_reader(reader);
        octets.init()?;
        self.source = Source::Content(octets);
        self.step = Step::Content;
        Ok(())
    }

    // Whether finish can be called: the parent checks before handing over the reader
    pub(super) fn is_finishable(&self) -> bool {
        matches!(
            self.step,
            Step::ContentType | Step::Content | Step::NoContent
        )
    }

    /// Reads the end of the SEQUENCE and gives back the reader, past this
    /// value. Called after [`read_content_type`](Self::read_content_type);
    /// what is left of `eContent`, read or not, is skipped. An element after
    /// the last field is `InvalidData`. Variable time: branches only on the
    /// encoding structure.
    pub fn finish(mut self) -> io::Result<A> {
        match self.step {
            Step::ContentType => self.open_content()?,
            Step::Content | Step::NoContent => {}
            _ => return Err(misuse("finish after read_content_type")),
        }
        let mut reader = match self.source {
            Source::Reader(reader) => reader,
            Source::Content(octets) => octets.finish()?,
            Source::Gone => return Err(read_failed()),
        };
        if self.step == Step::Content {
            // the end of [0], then of the SEQUENCE
            let ended = read_end(reader.borrow_mut()).and_then(|()| read_end(reader.borrow_mut()));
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
        Source::Content(_) => Err(misuse("the reader is lent to eContent")),
        Source::Gone => Err(read_failed()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use tc_asn1::{
        Asn1Any, Asn1Integer, Asn1Writer, Decode, DecodingOptions, Encode, EncodingOptions,
    };

    use super::*;
    use crate::content::{ContentInfo, ContentType};
    use crate::io::EncapsulatedContentInfoWriter;
    use crate::test_util::{Failure, failure};

    // eContentType id-data, the 11 octets every encoding below starts with
    const DATA: [u8; 11] = [
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
    ];

    // A definite SEQUENCE of DATA followed by `rest`
    fn sequence(rest: &[u8]) -> Vec<u8> {
        let mut encoding = vec![0x30, (DATA.len() + rest.len()) as u8];
        encoding.extend_from_slice(&DATA);
        encoding.extend_from_slice(rest);
        encoding
    }

    fn der_info(content: Option<&[u8]>) -> Vec<u8> {
        let info = ContentInfo::new(ContentType::DATA.oid());
        let info = match content {
            Some(content) => info.with_content(Asn1Any::primitive(tag::OCTET_STRING, content)),
            None => info,
        };
        info.encode_to_vec(&EncodingOptions::DER).unwrap()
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

    // The content type and the content, read to its end, through the reader
    fn read_back(
        encoding: &[u8],
        context: &mut DecodingContext,
    ) -> io::Result<(Asn1Oid, Option<Vec<u8>>)> {
        let mut reader = started(encoding);
        let mut info = EncapsulatedContentInfoReader::new(&mut reader, context);
        info.init()?;
        let content_type = info.read_content_type(context)?;
        let content = match info.content()? {
            Some(content) => {
                let mut octets = Vec::new();
                content.read_to_end(&mut octets)?;
                Some(octets)
            }
            None => None,
        };
        info.finish()?;
        Ok((content_type, content))
    }

    #[test]
    fn a_der_encoding_reads_back_with_or_without_content() {
        for content in [None, Some(&[][..]), Some(&b"hello"[..])] {
            let (content_type, read) = read_back(&der_info(content), &mut der()).unwrap();
            assert_eq!(content_type, ContentType::DATA.oid());
            assert_eq!(read.as_deref(), content);
        }
    }

    #[test]
    fn segmented_content_written_as_a_stream_reads_back_as_one_stream() {
        let content: Vec<u8> = (0..2500u32).map(|i| i as u8).collect();
        let mut writer = Asn1Writer::new(Vec::new());
        let mut info = EncapsulatedContentInfoWriter::new(&mut writer, &EncodingOptions::BER);
        info.init().unwrap();
        info.write_content_type(&ContentType::DATA.oid()).unwrap();
        info.content().unwrap().write_all(&content).unwrap();
        info.finish().unwrap();

        let (_, read) = read_back(&writer.into_inner(), &mut ber()).unwrap();
        assert_eq!(read, Some(content));
    }

    #[test]
    fn under_der_segmented_content_is_not_der() {
        let encoding = sequence(&[0xA0, 0x07, 0x24, 0x80, 0x04, 0x01, 0xAA, 0x00, 0x00]);
        assert_eq!(
            failure(read_back(&encoding, &mut der())),
            Err(Failure::Asn1(Asn1Error::NotDer))
        );
        let (_, read) = read_back(&encoding, &mut ber()).unwrap();
        assert_eq!(read, Some(vec![0xAA]));
    }

    #[test]
    fn content_other_than_an_octet_string_or_an_empty_tag_is_refused() {
        let integer = sequence(&[0xA0, 0x03, 0x02, 0x01, 0x05]);
        assert_eq!(
            failure(read_back(&integer, &mut ber())),
            Err(Failure::Asn1(Asn1Error::UnexpectedTag))
        );
        let empty = sequence(&[0xA0, 0x00]);
        assert_eq!(
            failure(read_back(&empty, &mut ber())),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        );
    }

    #[test]
    fn an_element_other_than_the_content_or_after_it_is_invalid_data() {
        let other = sequence(&[0x81, 0x01, 0xAA]);
        let after = sequence(&[0xA0, 0x03, 0x04, 0x01, 0xAA, 0x05, 0x00]);
        for encoding in [other, after] {
            assert_eq!(
                failure(read_back(&encoding, &mut ber())),
                Err(Failure::Kind(io::ErrorKind::InvalidData))
            );
        }
    }

    #[test]
    fn finish_skips_what_is_left_of_the_content_and_leaves_the_reader_past_the_value() {
        let mut encoding = der_info(Some(&[0xC3; 300]));
        encoding.extend_from_slice(&[0x02, 0x01, 0x05]);
        for read_some in [false, true] {
            let mut context = der();
            let mut reader = started(&encoding);
            let mut info = EncapsulatedContentInfoReader::new(&mut reader, &context);
            info.init().unwrap();
            info.read_content_type(&mut context).unwrap();
            if read_some {
                let content = info.content().unwrap().unwrap();
                content.read_exact(&mut [0u8; 10]).unwrap();
            }
            let reader = info.finish().unwrap();
            assert_eq!(
                Asn1Integer::decode_from_reader(reader).unwrap(),
                Asn1Integer::from(5)
            );
        }
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let encoding = der_info(None);
        let mut context = der();
        let mut reader = started(&encoding);
        let mut info = EncapsulatedContentInfoReader::new(&mut reader, &context);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        assert_eq!(
            kind(info.read_content_type(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        info.init().unwrap();
        assert_eq!(kind(info.init()), io::ErrorKind::InvalidInput);
        assert_eq!(kind(info.content().map(drop)), io::ErrorKind::InvalidInput);
        assert!(!info.is_finishable());
        info.read_content_type(&mut context).unwrap();
        assert!(info.is_finishable());
        assert_eq!(
            kind(info.read_content_type(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
    }
}
