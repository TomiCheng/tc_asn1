//! Reading the fields of a SEQUENCE one after another from the reader.

use std::io::{self, Read};

use tc_asn1::{Asn1Error, Asn1Reader, DecodingContext, Kind};

/// Checks the node the reader is at: identifier `tag`, and under DER a
/// length in the DER form.
pub(crate) fn begin<R: Read>(
    reader: &Asn1Reader<R>,
    tag: &[u8],
    context: &DecodingContext,
) -> io::Result<()> {
    if !reader.header().starts_with(tag) {
        return Err(Asn1Error::UnexpectedTag.into());
    }
    if context.is_der() && !reader.is_der_length() {
        return Err(Asn1Error::NotDer.into());
    }
    Ok(())
}

/// Moves to the next field; a SEQUENCE that ends first is
/// `io::ErrorKind::UnexpectedEof`.
pub(crate) fn next<R: Read>(reader: &mut Asn1Reader<R>) -> io::Result<()> {
    match reader.read()? {
        Some(Kind::Begin | Kind::Primitive) => Ok(()),
        _ => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}

/// Reads the end of the SEQUENCE; a field after the last one is
/// `io::ErrorKind::InvalidData`.
pub(crate) fn end<R: Read>(reader: &mut Asn1Reader<R>) -> io::Result<()> {
    match reader.read()? {
        Some(Kind::End) => Ok(()),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "elements left after the last field",
        )),
        None => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}
