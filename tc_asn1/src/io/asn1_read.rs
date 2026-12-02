//! The steps of reading encoded values one after another.

use std::io;

use alloc::vec::Vec;

use super::{Asn1Length, Asn1Tag};
use crate::traits::encode::write_len;
use crate::{Asn1Any, Asn1Error, Decode, DecodingOptions};

/// The steps of reading encoded values, a cursor that moves through the
/// input one value at a time and keeps the nesting itself: there is no
/// separate object for the contents of a constructed value.
///
/// A value is read in steps, [`read_header`](Self::read_header) for its
/// identifier octets, [`read_len`](Self::read_len) for its length and then
/// its contents: [`read_body`](Self::read_body) for the octets of a
/// primitive value, or, for a constructed one, the next
/// [`read_header`](Self::read_header), which reads the first value inside
/// it. At the end of the values inside, `read_header` gives `None` and the
/// cursor is back at the level around them, so the next call reads the value
/// after the constructed one. [`read_value`](Self::read_value) reads a value
/// whole.
///
/// Available with the `std` feature.
pub trait Asn1Read {
    /// The limits every value is read under. Constant time.
    fn options(&self) -> &DecodingOptions;

    /// Reads the identifier octets of the next value at the current level,
    /// or `None` at the end of the level, after which the cursor is at the
    /// level around it. A value before it that was not read to its end is
    /// skipped. Variable time, for public values only.
    fn read_header(&mut self) -> io::Result<Option<Asn1Tag>>;

    /// Reads the length octets of the value whose header was just read. For
    /// a constructed value, the cursor is inside it from then on. Variable
    /// time, for public values only.
    fn read_len(&mut self) -> io::Result<Asn1Length>;

    /// Reads the contents of the primitive value whose length was just read
    /// into `buf`, as much as fits and is left, and gives the count read: 0
    /// once the contents are read to their end. Called again, it goes on
    /// where the last call stopped. Variable time, for public values only.
    fn read_body(&mut self, buf: &mut [u8]) -> io::Result<usize>;

    /// Reads the next value at the current level whole and decodes it as
    /// `T`; `None` at the end of the level. Variable time, for public values
    /// only.
    fn read_value<T: Decode>(&mut self) -> io::Result<Option<T>>;

    /// Reads the rest of the value whose header was just read as `tag`, its
    /// length and contents, and decodes the whole of it as `T`, so that a
    /// field is told apart by its tag before it is decoded, as an OPTIONAL
    /// one is. `tag` is what [`read_header`](Self::read_header) gave.
    ///
    /// The provided method reads the contents through
    /// [`read_body`](Self::read_body), or as values through
    /// [`read_value`](Self::read_value) for a constructed one, and puts the
    /// value back together under a definite length in its shortest form:
    /// what it decodes means the same, but its octets may differ from those
    /// read, a long-form or indefinite length among them, so a type that
    /// keeps the octets it was read with, such as [`Asn1Any`], keeps those.
    /// [`Asn1Reader`](super::Asn1Reader) overrides it to decode the octets as
    /// read. A value that does not decode as `T` is
    /// `io::ErrorKind::InvalidData`; other errors are those of the steps.
    /// Variable time, for public values only.
    fn read_value_with_header<T: Decode>(&mut self, tag: &Asn1Tag) -> io::Result<T> {
        let invalid = |error| io::Error::new(io::ErrorKind::InvalidData, error);
        self.read_len()?;
        let mut contents = Vec::new();
        if tag.is_constructed() {
            while let Some(child) = self.read_value::<Asn1Any>()? {
                contents.extend_from_slice(child.raw());
            }
        } else {
            let mut buffer = [0u8; 1024];
            loop {
                let read = self.read_body(&mut buffer)?;
                if read == 0 {
                    break;
                }
                contents.extend_from_slice(&buffer[..read]);
            }
        }
        let mut length = [0u8; 1 + core::mem::size_of::<usize>()];
        let count = write_len(contents.len(), &mut length);
        let mut encoding = tag.as_bytes().to_vec();
        encoding.extend_from_slice(&length[..count]);
        encoding.extend_from_slice(&contents);
        let (used, value) = T::decode(&encoding, self.options()).map_err(invalid)?;
        if used != encoding.len() {
            return Err(invalid(Asn1Error::TrailingData));
        }
        Ok(value)
    }
}
