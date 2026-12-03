use std::borrow::BorrowMut;
use std::io::{self, Read, Write};
use std::mem;

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::{Asn1OctetReader, Asn1OctetWriter};
use tc_asn1::{
    Asn1Error, Asn1Reader, Asn1Writer, DecodeContent, DecodeInner, DecodingContext, Kind, Tagged,
    tag,
};

// The next element of the SEQUENCE, decoded as a T
pub(super) fn read_field<R: Read, T: DecodeInner>(
    reader: &mut Asn1Reader<R>,
    context: &mut DecodingContext,
) -> io::Result<T> {
    match reader.read()? {
        Some(Kind::Begin | Kind::Primitive) => T::decode_inner_from_reader(reader, context),
        _ => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}

// The end of the value the reader is in, with nothing before it
pub(super) fn read_end<R: Read>(reader: &mut Asn1Reader<R>) -> io::Result<()> {
    match reader.read()? {
        Some(Kind::End) => Ok(()),
        Some(_) => Err(left_over()),
        None => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}

// The SEQUENCE the reader is at, as the init of a stream checks it
pub(super) fn check_sequence<R: Read>(reader: &Asn1Reader<R>, der: bool) -> io::Result<()> {
    if reader.kind() != Some(Kind::Begin) {
        return Err(misuse("init only after read gives Begin"));
    }
    if reader.tag() != tag::SEQUENCE {
        return Err(Asn1Error::UnexpectedTag.into());
    }
    if der && !reader.is_der_length() {
        return Err(Asn1Error::NotDer.into());
    }
    Ok(())
}

pub(super) fn left_over() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "elements left after the last field",
    )
}

pub(super) fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(super) fn read_failed() -> io::Error {
    io::Error::other("an earlier read failed")
}

pub(super) fn write_failed() -> io::Error {
    io::Error::other("an earlier write failed")
}

// Gives `result` back; an error other than a call out of order leaves the reader
// underneath failed, and the stream failed with it
pub(super) fn guard_read<R: Read, A: BorrowMut<Asn1Reader<R>>, C, T>(
    slot: &mut Slot<A, C>,
    result: io::Result<T>,
) -> io::Result<T> {
    match result {
        Err(error) if error.kind() != io::ErrorKind::InvalidInput => {
            let result = match slot {
                Slot::Here(held) => held.borrow_mut().guard(Err(error)),
                _ => Err(error),
            };
            *slot = Slot::Gone;
            result
        }
        result => result,
    }
}

// Where a reader stands between the fields of a SEQUENCE: one element is
// read ahead to tell whether an OPTIONAL field is there
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ahead {
    // The next element has not been read yet
    Unread,
    // An element has been read and an optional field left it for the next
    Pending,
    // The end of the SEQUENCE has been read
    Ended,
}

impl Ahead {
    // Reads the next element unless one is pending; true when there is one
    pub(super) fn advance<R: Read>(&mut self, reader: &mut Asn1Reader<R>) -> io::Result<bool> {
        if *self == Ahead::Unread {
            *self = match reader.read()? {
                Some(Kind::End) => Ahead::Ended,
                Some(_) => Ahead::Pending,
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            };
        }
        Ok(*self == Ahead::Pending)
    }

    pub(super) fn next_is<R: Read>(
        &mut self,
        reader: &mut Asn1Reader<R>,
        tag: &[u8],
    ) -> io::Result<bool> {
        Ok(self.advance(reader)? && reader.tag() == tag)
    }

    // Takes the next element, which the reader is then at; a SEQUENCE that ended is UnexpectedEof
    pub(super) fn take<R: Read>(&mut self, reader: &mut Asn1Reader<R>) -> io::Result<()> {
        if !self.advance(reader)? {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        *self = Ahead::Unread;
        Ok(())
    }

    pub(super) fn field<R: Read, T: DecodeInner>(
        &mut self,
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<T> {
        self.take(reader)?;
        T::decode_inner_from_reader(reader, context)
    }

    pub(super) fn field_opt<R: Read, T: DecodeInner + Tagged>(
        &mut self,
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Option<T>> {
        if !self.next_is(reader, T::TAG)? {
            return Ok(None);
        }
        self.field(reader, context).map(Some)
    }

    // A [n] IMPLICIT T OPTIONAL field
    pub(super) fn field_implicit_opt<R: Read, T: DecodeContent>(
        &mut self,
        reader: &mut Asn1Reader<R>,
        tag: &[u8],
        context: &mut DecodingContext,
    ) -> io::Result<Option<T>> {
        if !self.next_is(reader, tag)? {
            return Ok(None);
        }
        self.take(reader)?;
        if context.is_der() && !reader.is_der_length() {
            return Err(Asn1Error::NotDer.into());
        }
        T::decode_content_from_reader(reader, context).map(Some)
    }

    // The end of the SEQUENCE, with no element left
    pub(super) fn end<R: Read>(&mut self, reader: &mut Asn1Reader<R>) -> io::Result<()> {
        if self.advance(reader)? {
            return Err(left_over());
        }
        Ok(())
    }
}

// A child stream, which holds the reader or writer `A` of its parent until it finishes
pub(super) trait Child<A>: Sized {
    // Whether the child has read or written its required fields, so finish can be called
    fn is_finishable(&self) -> bool;

    fn finish(self) -> io::Result<A>;
}

// The reader or writer of a stream, or the child stream holding it
pub(super) enum Slot<A, C> {
    Here(A),
    Child(C),
    // a child that failed to open or finish took it along
    Gone,
}

impl<A, C: Child<A>> Slot<A, C> {
    // The reader or writer itself, when no child holds it
    pub(super) fn here(&mut self, failed: fn() -> io::Error) -> io::Result<&mut A> {
        match self {
            Slot::Here(held) => Ok(held),
            Slot::Child(_) => Err(misuse("lent to a child stream until the next field")),
            Slot::Gone => Err(failed()),
        }
    }

    pub(super) fn child(&mut self, failed: fn() -> io::Error) -> io::Result<&mut C> {
        match self {
            Slot::Child(child) => Ok(child),
            _ => Err(failed()),
        }
    }

    // Whether the child, if any, can finish
    pub(super) fn is_done(&self) -> bool {
        match self {
            Slot::Here(_) => true,
            Slot::Child(child) => child.is_finishable(),
            Slot::Gone => false,
        }
    }

    // Hands the reader or writer to the child `open` makes of it
    pub(super) fn open(
        &mut self,
        failed: fn() -> io::Error,
        open: impl FnOnce(A) -> io::Result<C>,
    ) -> io::Result<()> {
        let Slot::Here(held) = mem::replace(self, Slot::Gone) else {
            return Err(failed());
        };
        *self = Slot::Child(open(held)?);
        Ok(())
    }

    // Finishes the child and takes the reader or writer back; a child not done is
    // `message` with nothing changed
    pub(super) fn close(
        &mut self,
        failed: fn() -> io::Error,
        message: &'static str,
    ) -> io::Result<()> {
        match self {
            Slot::Here(_) => return Ok(()),
            Slot::Child(child) if !child.is_finishable() => return Err(misuse(message)),
            Slot::Child(_) => {}
            Slot::Gone => return Err(failed()),
        }
        let Slot::Child(child) = mem::replace(self, Slot::Gone) else {
            return Err(failed());
        };
        *self = Slot::Here(child.finish()?);
        Ok(())
    }

    // The reader or writer back, the child finished first
    pub(super) fn into_held(
        mut self,
        failed: fn() -> io::Error,
        message: &'static str,
    ) -> io::Result<A> {
        self.close(failed, message)?;
        match self {
            Slot::Here(held) => Ok(held),
            _ => Err(failed()),
        }
    }
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Child<A> for Asn1OctetReader<R, A> {
    fn is_finishable(&self) -> bool {
        true
    }

    fn finish(self) -> io::Result<A> {
        Asn1OctetReader::finish(self)
    }
}

impl<W: Write, A: BorrowMut<Asn1Writer<W>>> Child<A> for Asn1OctetWriter<W, A> {
    fn is_finishable(&self) -> bool {
        true
    }

    fn finish(self) -> io::Result<A> {
        Asn1OctetWriter::finish(self)
    }
}

// The streams that can be children, their finish checked by is_finishable
macro_rules! children {
    (readers: $($reader:ident),*; writers: $($writer:ident),*) => {
        $(
            impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Child<A> for super::$reader<R, A> {
                fn is_finishable(&self) -> bool {
                    super::$reader::is_finishable(self)
                }

                fn finish(self) -> io::Result<A> {
                    super::$reader::finish(self)
                }
            }
        )*
        $(
            impl<W: Write, A: BorrowMut<Asn1Writer<W>>> Child<A> for super::$writer<'_, W, A> {
                fn is_finishable(&self) -> bool {
                    super::$writer::is_finishable(self)
                }

                fn finish(self) -> io::Result<A> {
                    super::$writer::finish(self)
                }
            }
        )*
    };
}

children! {
    readers: EncryptedContentInfoReader, EncapsulatedContentInfoReader, DigestedDataReader, EncryptedDataReader, CompressedDataReader, EnvelopedDataReader, AuthEnvelopedDataReader, AuthenticatedDataReader, SignedDataReader, TimeStampedDataReader;
    writers: EncryptedContentInfoWriter, EncapsulatedContentInfoWriter, DigestedDataWriter, EncryptedDataWriter, CompressedDataWriter, EnvelopedDataWriter, AuthEnvelopedDataWriter, AuthenticatedDataWriter, SignedDataWriter, TimeStampedDataWriter
}
