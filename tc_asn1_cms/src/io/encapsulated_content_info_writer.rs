use std::borrow::BorrowMut;
use std::io::{self, Write};
use std::marker::PhantomData;
use std::mem;

use tc_asn1::io::Asn1OctetWriter;
use tc_asn1::{Asn1Length, Asn1Oid, Asn1Writer, Encode, EncodingOptions, EncodingType, tag};

use super::support::{misuse, write_failed};

// eContent [0] EXPLICIT OCTET STRING
const CONTENT: &[u8] = &[0xA0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    ContentType,
    // eContent is open in a child writer
    Content,
}

// The writer, or the child writing eContent that holds it
enum Sink<W: Write, A: BorrowMut<Asn1Writer<W>>> {
    Writer(A),
    Content(Asn1OctetWriter<W, A>),
    // a child that failed to open took the writer with it
    Gone,
}

/// Writes an `EncapsulatedContentInfo` field by field to the writer: the
/// `encapContentInfo` of `SignedData`, `DigestedData` and `AuthenticatedData`.
///
/// The fields are named as on
/// [`ContentInfo`](crate::content::ContentInfo), the type it encodes from in
/// memory: `eContentType` is [`write_content_type`](Self::write_content_type),
/// `eContent` is [`content`](Self::content). The content is written as it
/// comes, so the lengths are indefinite: BER or CER, not DER.
///
/// ```text
/// EncapsulatedContentInfo ::= SEQUENCE {            -- init
///     eContentType ContentType,                     -- write_content_type
///     eContent [0] EXPLICIT OCTET STRING OPTIONAL } -- content, or left out
///                                                   -- finish
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Write};
/// use tc_asn1::{Asn1Writer, EncodingOptions};
/// use tc_asn1_cms::content::ContentType;
/// use tc_asn1_cms::io::EncapsulatedContentInfoWriter;
///
/// // The output may be a file or a socket; a Vec here
/// let mut writer = Asn1Writer::new(Vec::new());
///
/// let mut info = EncapsulatedContentInfoWriter::new(&mut writer, &EncodingOptions::CER);
/// info.init()?;
/// info.write_content_type(&ContentType::DATA.oid())?;
///
/// // The content of unknown size, written as it comes
/// let mut source: &[u8] = b"contents of unknown size";
/// io::copy(&mut source, info.content()?)?;
///
/// // finish ends eContent and the SEQUENCE, and gives the writer back
/// info.finish()?;
/// let encoded = writer.into_inner();
/// # Ok::<(), io::Error>(())
/// ```
pub struct EncapsulatedContentInfoWriter<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> {
    sink: Sink<W, A>,
    rules: &'r EncodingOptions,
    step: Step,
    _write: PhantomData<W>,
}

impl<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> EncapsulatedContentInfoWriter<'r, W, A> {
    /// Takes the writer and the rules every field is encoded under; nothing
    /// is written until [`init`](Self::init). Constant time: writes nothing.
    pub fn new(writer: A, rules: &'r EncodingOptions) -> Self {
        Self {
            sink: Sink::Writer(writer),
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
        writer_of(&mut self.sink)?.begin(tag::SEQUENCE, Asn1Length::Indefinite)?;
        self.step = Step::Init;
        Ok(())
    }

    /// Writes the `eContentType` field, right after [`init`](Self::init).
    /// Variable time: branches only on the encoding structure.
    pub fn write_content_type(&mut self, content_type: &Asn1Oid) -> io::Result<()> {
        if self.step != Step::Init {
            return Err(misuse("write_content_type right after init"));
        }
        content_type.encode_to_writer(self.rules, writer_of(&mut self.sink)?)?;
        self.step = Step::ContentType;
        Ok(())
    }

    /// The `eContent` field as a stream, after
    /// [`write_content_type`](Self::write_content_type); the first call writes
    /// its `[0]` and the OCTET STRING inside, both with an indefinite length,
    /// and every call gives the same stream. It is cut into segments of 1000
    /// octets, the last one shorter, as both BER and CER allow. Not calling it
    /// leaves the field absent, as for detached content. Variable time:
    /// branches only on the encoding structure.
    pub fn content(&mut self) -> io::Result<&mut Asn1OctetWriter<W, A>> {
        match self.step {
            Step::ContentType => self.open_content()?,
            Step::Content => {}
            _ => return Err(misuse("content after write_content_type")),
        }
        match &mut self.sink {
            Sink::Content(octets) => Ok(octets),
            _ => Err(write_failed()),
        }
    }

    fn open_content(&mut self) -> io::Result<()> {
        let Sink::Writer(mut writer) = mem::replace(&mut self.sink, Sink::Gone) else {
            return Err(write_failed());
        };
        writer.borrow_mut().begin(CONTENT, Asn1Length::Indefinite)?;
        // Segments of 1000 octets, which CER requires
        let mut octets = Asn1OctetWriter::with_writer(writer);
        octets.init()?;
        self.sink = Sink::Content(octets);
        self.step = Step::Content;
        Ok(())
    }

    // Whether finish can be called: the parent checks before taking the writer back
    pub(super) fn is_finishable(&self) -> bool {
        matches!(self.step, Step::ContentType | Step::Content)
    }

    /// Ends `eContent` when it was opened, then the SEQUENCE, and gives back
    /// the writer, past this value. Called after
    /// [`write_content_type`](Self::write_content_type). Variable time:
    /// branches only on the encoding structure.
    pub fn finish(self) -> io::Result<A> {
        if !self.is_finishable() {
            return Err(misuse("finish after write_content_type"));
        }
        let mut writer = match self.sink {
            Sink::Writer(writer) => writer,
            Sink::Content(octets) => {
                let mut writer = octets.finish()?;
                // the end of [0]
                writer.borrow_mut().end()?;
                writer
            }
            Sink::Gone => return Err(write_failed()),
        };
        writer.borrow_mut().end()?;
        Ok(writer)
    }
}

fn writer_of<W: Write, A: BorrowMut<Asn1Writer<W>>>(
    sink: &mut Sink<W, A>,
) -> io::Result<&mut Asn1Writer<W>> {
    match sink {
        Sink::Writer(writer) => Ok(writer.borrow_mut()),
        Sink::Content(_) => Err(misuse("the writer is lent to eContent")),
        Sink::Gone => Err(write_failed()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use tc_asn1::{Asn1Reader, DecodingContext, DecodingOptions};

    use super::*;
    use crate::content::ContentType;
    use crate::io::EncapsulatedContentInfoReader;

    // Every field through the writer; the content, when given, in one write
    fn written(rules: &EncodingOptions, content: Option<&[u8]>) -> io::Result<Vec<u8>> {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut info = EncapsulatedContentInfoWriter::new(&mut writer, rules);
        info.init()?;
        info.write_content_type(&ContentType::DATA.oid())?;
        if let Some(content) = content {
            info.content()?.write_all(content)?;
        }
        info.finish()?;
        Ok(writer.into_inner())
    }

    // The content type and the content, through the reader
    fn read_back(encoding: &[u8]) -> (Asn1Oid, Option<Vec<u8>>) {
        let mut context = DecodingContext::new(DecodingOptions::default());
        let mut reader = Asn1Reader::new(encoding, DecodingOptions::default());
        reader.read().unwrap();
        let mut info = EncapsulatedContentInfoReader::new(&mut reader, &context);
        info.init().unwrap();
        let content_type = info.read_content_type(&mut context).unwrap();
        let content = info.content().unwrap().map(|content| {
            let mut octets = Vec::new();
            content.read_to_end(&mut octets).unwrap();
            octets
        });
        info.finish().unwrap();
        assert_eq!(reader.read().unwrap(), None);
        (content_type, content)
    }

    fn count(encoding: &[u8], pattern: &[u8]) -> usize {
        encoding
            .windows(pattern.len())
            .filter(|window| *window == pattern)
            .count()
    }

    #[test]
    fn the_fields_and_the_content_read_back_under_ber_and_cer() {
        let content: Vec<u8> = (0..2500u32).map(|i| i as u8).collect();
        for rules in [EncodingOptions::BER, EncodingOptions::CER] {
            for content in [None, Some(&[][..]), Some(&content[..])] {
                let encoding = written(&rules, content).unwrap();
                assert_eq!(&encoding[..2], [0x30, 0x80]);
                let (content_type, read) = read_back(&encoding);
                assert_eq!(content_type, ContentType::DATA.oid());
                assert_eq!(read.as_deref(), content);
            }
        }
    }

    #[test]
    fn the_content_is_an_explicit_tag_around_segments_of_1000_octets() {
        let encoding = written(&EncodingOptions::CER, Some(&[0xC3; 2500])).unwrap();
        assert_eq!(count(&encoding, &[0xA0, 0x80, 0x24, 0x80]), 1);
        assert_eq!(count(&encoding, &[0x04, 0x82, 0x03, 0xE8]), 2);
        assert_eq!(count(&encoding, &[0x04, 0x82, 0x01, 0xF4]), 1);
    }

    #[test]
    fn leaving_content_uncalled_leaves_the_field_absent() {
        let encoding = written(&EncodingOptions::CER, None).unwrap();
        assert_eq!(count(&encoding, &[0xA0]), 0);
        assert_eq!(read_back(&encoding).1, None);
    }

    #[test]
    fn der_is_refused_by_init_with_nothing_written() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut info = EncapsulatedContentInfoWriter::new(&mut writer, &EncodingOptions::DER);
        assert_eq!(info.init().unwrap_err().kind(), io::ErrorKind::InvalidInput);
        drop(info);
        assert!(writer.into_inner().is_empty());
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut info = EncapsulatedContentInfoWriter::new(&mut writer, &EncodingOptions::BER);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();
        let oid = ContentType::DATA.oid();

        assert_eq!(
            kind(info.write_content_type(&oid)),
            io::ErrorKind::InvalidInput
        );
        info.init().unwrap();
        assert_eq!(kind(info.init()), io::ErrorKind::InvalidInput);
        assert_eq!(kind(info.content().map(drop)), io::ErrorKind::InvalidInput);
        assert!(!info.is_finishable());
        info.write_content_type(&oid).unwrap();
        assert!(info.is_finishable());
        assert_eq!(
            kind(info.write_content_type(&oid)),
            io::ErrorKind::InvalidInput
        );
    }
}
