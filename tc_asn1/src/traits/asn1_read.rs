//! The steps of reading encoded values one after another.

use std::io;

use crate::io::{Asn1Length, Asn1Tag};
use crate::{Decode, DecodingOptions};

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
}
