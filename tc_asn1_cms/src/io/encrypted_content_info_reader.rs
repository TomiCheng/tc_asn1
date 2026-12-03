use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;
use std::mem;

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1OctetReader;
use tc_asn1::{Asn1Error, Asn1Oid, Asn1Reader, DecodeInner, DecodingContext, Kind, tag};
use tc_asn1_x509::alg::AlgorithmIdentifier;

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
pub struct EncryptedContentInfoReader<'c, R: Read, A: BorrowMut<Asn1Reader<R>>> {
    source: Source<R, A>,
    context: &'c mut DecodingContext,
    step: Step,
    _read: PhantomData<R>,
}

impl<'c, R: Read, A: BorrowMut<Asn1Reader<R>>> EncryptedContentInfoReader<'c, R, A> {
    /// Takes the reader and the context every field is decoded under; nothing
    /// is read until [`init`](Self::init).
    /// Constant time: reads nothing.
    pub fn new(reader: A, context: &'c mut DecodingContext) -> Self {
        Self {
            source: Source::Reader(reader),
            context,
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
        if reader.tag() != tag::SEQUENCE {
            return Err(Asn1Error::UnexpectedTag.into());
        }
        if self.context.is_der() && !reader.is_der_length() {
            return Err(Asn1Error::NotDer.into());
        }
        self.step = Step::Init;
        Ok(())
    }

    /// The `contentType` field, right after [`init`](Self::init). A SEQUENCE
    /// that ends first is `UnexpectedEof`. Variable time: branches only on the
    /// encoding structure.
    pub fn read_content_type(&mut self) -> io::Result<Asn1Oid> {
        if self.step != Step::Init {
            return Err(misuse("read_content_type right after init"));
        }
        let content_type = read_field(reader_of(&mut self.source)?, self.context)?;
        self.step = Step::ContentType;
        Ok(content_type)
    }

    /// The `contentEncryptionAlgorithm` field, right after
    /// [`read_content_type`](Self::read_content_type). A SEQUENCE that ends first is
    /// `UnexpectedEof`. Variable time: branches only on the encoding structure.
    pub fn read_content_encryption_algorithm(&mut self) -> io::Result<AlgorithmIdentifier> {
        if self.step != Step::ContentType {
            return Err(misuse(
                "read_content_encryption_algorithm right after read_content_type",
            ));
        }
        let algorithm = read_field(reader_of(&mut self.source)?, self.context)?;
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
    pub fn content_octet(&mut self) -> io::Result<Option<&mut Asn1OctetReader<R, A>>> {
        match self.step {
            Step::Algorithm => self.open_content()?,
            Step::Content | Step::NoContent => {}
            _ => {
                return Err(misuse(
                    "content_octet after read_content_encryption_algorithm",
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
        let reader = reader_of(&mut self.source)?;
        match reader.read()? {
            Some(Kind::End) => {
                self.step = Step::NoContent;
                return Ok(());
            }
            Some(kind) => {
                let found = reader.tag();
                if found != [0x80] && found != CONTENT {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "elements left after the last field",
                    ));
                }
                if self.context.is_der() && (kind == Kind::Begin || !reader.is_der_length()) {
                    return Err(Asn1Error::NotDer.into());
                }
            }
            None => return Err(io::ErrorKind::UnexpectedEof.into()),
        }
        let Source::Reader(reader) = mem::replace(&mut self.source, Source::Gone) else {
            return Err(failed());
        };
        let mut octets = Asn1OctetReader::new(reader, CONTENT);
        octets.init()?;
        self.source = Source::Content(octets);
        self.step = Step::Content;
        Ok(())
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
            Source::Gone => return Err(failed()),
        };
        if self.step == Step::Content {
            match reader.borrow_mut().read()? {
                Some(Kind::End) => {}
                Some(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "elements left after the last field",
                    ));
                }
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
        Ok(reader)
    }
}

fn reader_of<R: Read, A: BorrowMut<Asn1Reader<R>>>(
    source: &mut Source<R, A>,
) -> io::Result<&mut Asn1Reader<R>> {
    match source {
        Source::Reader(reader) => Ok(reader.borrow_mut()),
        Source::Content(_) => Err(misuse("the reader is lent to encryptedContent")),
        Source::Gone => Err(failed()),
    }
}

// The next element of the SEQUENCE, decoded as a T
fn read_field<R: Read, T: DecodeInner>(
    reader: &mut Asn1Reader<R>,
    context: &mut DecodingContext,
) -> io::Result<T> {
    match reader.read()? {
        Some(Kind::Begin | Kind::Primitive) => T::decode_inner_from_reader(reader, context),
        _ => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}

fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn failed() -> io::Error {
    io::Error::other("an earlier read failed")
}
