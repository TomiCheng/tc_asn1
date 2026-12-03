use std::borrow::BorrowMut;
use std::io::{self, Write};
use std::marker::PhantomData;
use std::mem;

use tc_asn1::io::Asn1OctetWriter;
use tc_asn1::{Asn1Length, Asn1Oid, Asn1Writer, Encode, EncodingOptions, EncodingType, tag};
use tc_asn1_x509::alg::AlgorithmIdentifier;

// encryptedContent [0] IMPLICIT OCTET STRING, written segmented
const CONTENT: &[u8] = &[0xA0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    ContentType,
    Algorithm,
    // encryptedContent is open in a child writer
    Content,
}

// The writer and the segment buffer, or the child writing encryptedContent that holds them
enum Sink<W: Write, A: BorrowMut<Asn1Writer<W>>, B: AsMut<[u8]>> {
    Writer(A, B),
    Content(Asn1OctetWriter<W, A, B>),
    // a child that failed to open took the writer with it
    Gone,
}

/// Writes an `EncryptedContentInfo` field by field to the writer.
pub struct EncryptedContentInfoWriter<
    'r,
    W: Write,
    A: BorrowMut<Asn1Writer<W>>,
    B: AsMut<[u8]> = Vec<u8>,
> {
    sink: Sink<W, A, B>,
    rules: &'r EncodingOptions,
    step: Step,
    _write: PhantomData<W>,
}

impl<'r, W: Write, A: BorrowMut<Asn1Writer<W>>, B: AsMut<[u8]>>
    EncryptedContentInfoWriter<'r, W, A, B>
{
    /// Takes the writer, the rules every field is encoded under and the
    /// buffer `encryptedContent` is cut into segments through; nothing is
    /// written until [`init`](Self::init). Constant time: writes nothing.
    pub fn new(writer: A, rules: &'r EncodingOptions, buffer: B) -> Self {
        Self {
            sink: Sink::Writer(writer, buffer),
            rules,
            step: Step::New,
            _write: PhantomData,
        }
    }

    /// Writes the SEQUENCE header with an indefinite length, as the length
    /// is not known while streaming. Called once, first. Under DER, which
    /// requires definite lengths, or with an empty buffer, it is
    /// `InvalidInput` with nothing written. Variable time: branches only on
    /// the encoding structure.
    pub fn init(&mut self) -> io::Result<()> {
        if self.step != Step::New {
            return Err(misuse("init once, first"));
        }
        if matches!(self.rules.encoding_type(), EncodingType::Der) {
            return Err(misuse(
                "DER needs definite lengths, which a stream cannot write",
            ));
        }
        let Sink::Writer(writer, buffer) = &mut self.sink else {
            return Err(failed());
        };
        if buffer.as_mut().is_empty() {
            return Err(misuse("segments of no octets"));
        }
        writer
            .borrow_mut()
            .begin(tag::SEQUENCE, Asn1Length::Indefinite)?;
        self.step = Step::Init;
        Ok(())
    }

    /// Writes the `contentType` field, right after [`init`](Self::init).
    /// Variable time: branches only on the encoding structure.
    pub fn write_content_type(&mut self, content_type: &Asn1Oid) -> io::Result<()> {
        if self.step != Step::Init {
            return Err(misuse("write_content_type right after init"));
        }
        content_type.encode_to_writer(self.rules, writer_of(&mut self.sink)?)?;
        self.step = Step::ContentType;
        Ok(())
    }

    /// Writes the `contentEncryptionAlgorithm` field, right after
    /// [`write_content_type`](Self::write_content_type). Variable time:
    /// branches only on the encoding structure.
    pub fn write_content_encryption_algorithm(
        &mut self,
        algorithm: &AlgorithmIdentifier,
    ) -> io::Result<()> {
        if self.step != Step::ContentType {
            return Err(misuse(
                "write_content_encryption_algorithm right after write_content_type",
            ));
        }
        algorithm.encode_to_writer(self.rules, writer_of(&mut self.sink)?)?;
        self.step = Step::Algorithm;
        Ok(())
    }

    /// The `encryptedContent` field as a stream, after
    /// [`write_content_encryption_algorithm`](Self::write_content_encryption_algorithm);
    /// the first call writes its `A0` header with an indefinite length, and
    /// every call gives the same stream. Not calling it leaves the field
    /// absent. Variable time: branches only on the encoding structure.
    pub fn content_octet(&mut self) -> io::Result<&mut Asn1OctetWriter<W, A, B>> {
        match self.step {
            Step::Algorithm => self.open_content()?,
            Step::Content => {}
            _ => {
                return Err(misuse(
                    "content_octet after write_content_encryption_algorithm",
                ));
            }
        }
        match &mut self.sink {
            Sink::Content(octets) => Ok(octets),
            _ => Err(failed()),
        }
    }

    fn open_content(&mut self) -> io::Result<()> {
        let Sink::Writer(writer, buffer) = mem::replace(&mut self.sink, Sink::Gone) else {
            return Err(failed());
        };
        let mut octets = Asn1OctetWriter::new(writer, CONTENT, buffer);
        octets.init()?;
        self.sink = Sink::Content(octets);
        self.step = Step::Content;
        Ok(())
    }

    /// Ends `encryptedContent` when it was opened, then the SEQUENCE, and
    /// gives back the writer, past this value. Called after
    /// [`write_content_encryption_algorithm`](Self::write_content_encryption_algorithm).
    /// Variable time: branches only on the encoding structure.
    pub fn finish(self) -> io::Result<A> {
        if !matches!(self.step, Step::Algorithm | Step::Content) {
            return Err(misuse("finish after write_content_encryption_algorithm"));
        }
        let mut writer = match self.sink {
            Sink::Writer(writer, _) => writer,
            Sink::Content(octets) => octets.finish()?,
            Sink::Gone => return Err(failed()),
        };
        writer.borrow_mut().end()?;
        Ok(writer)
    }
}

fn writer_of<W: Write, A: BorrowMut<Asn1Writer<W>>, B: AsMut<[u8]>>(
    sink: &mut Sink<W, A, B>,
) -> io::Result<&mut Asn1Writer<W>> {
    match sink {
        Sink::Writer(writer, _) => Ok(writer.borrow_mut()),
        Sink::Content(_) => Err(misuse("the writer is lent to encryptedContent")),
        Sink::Gone => Err(failed()),
    }
}

fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn failed() -> io::Error {
    io::Error::other("an earlier write failed")
}
