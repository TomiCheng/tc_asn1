use std::io::{self, Read};

use tc_asn1::{Asn1Reader, DecodeInner, DecodingContext, Kind};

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
