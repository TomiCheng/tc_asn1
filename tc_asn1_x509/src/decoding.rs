//! Reads shared by the types: a value whose contents a `DecodeContent`
//! reads, the alternative of a CHOICE and an EXPLICIT wrapper.

use std::io::{self, Read};

use tc_asn1::{Asn1Error, Asn1Reader, DecodeContent, DecodeInner, DecodingContext, Kind};

/// The identifier of the node the reader is at when it is one octet, as
/// every context tag in these structures is; `None` otherwise.
pub(crate) fn single_tag<R: Read>(reader: &Asn1Reader<R>) -> Option<u8> {
    match reader.header().first() {
        Some(first) if first & 0x1F != 0x1F => Some(*first),
        _ => None,
    }
}

/// The value the reader is at, under identifier `tag`: under DER the length
/// must be in the DER form, then the contents are read as a `T`.
pub(crate) fn decode_tagged<R: Read, T: DecodeContent>(
    reader: &mut Asn1Reader<R>,
    tag: &[u8],
    context: &mut DecodingContext,
) -> io::Result<T> {
    if !reader.header().starts_with(tag) {
        return Err(Asn1Error::UnexpectedTag.into());
    }
    decode_contents(reader, context)
}

/// The contents of the value the reader is at, read as a `T` once the
/// caller has checked the identifier; under DER the length must be in the
/// DER form.
pub(crate) fn decode_contents<R: Read, T: DecodeContent>(
    reader: &mut Asn1Reader<R>,
    context: &mut DecodingContext,
) -> io::Result<T> {
    if context.is_der() && !reader.is_der_length() {
        return Err(Asn1Error::NotDer.into());
    }
    T::decode_content_from_reader(reader, context)
}

/// The one value inside the EXPLICIT wrapper the reader is at, once the
/// caller has checked the identifier.
pub(crate) fn decode_explicit<R: Read, T: DecodeInner>(
    reader: &mut Asn1Reader<R>,
    context: &mut DecodingContext,
) -> io::Result<T> {
    if context.is_der() && !reader.is_der_length() {
        return Err(Asn1Error::NotDer.into());
    }
    let value = match reader.read()? {
        Some(Kind::Begin | Kind::Primitive) => T::decode_inner_from_reader(reader, context)?,
        _ => return Err(io::ErrorKind::UnexpectedEof.into()),
    };
    match reader.read()? {
        Some(Kind::End) => Ok(value),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "elements left after the value in an EXPLICIT tag",
        )),
        None => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}
