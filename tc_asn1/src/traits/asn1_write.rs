//! The steps of writing encoded values one after another.

use std::io;

use crate::io::Asn1Length;
use crate::{Encode, EncodingOptions};

/// The steps of writing encoded values, a cursor that moves through the
/// output one value at a time and keeps the nesting itself: there is no
/// separate object for the contents of a constructed value.
///
/// A value is written in steps, [`write_header`](Self::write_header) for its
/// identifier octets, [`write_len`](Self::write_len) for its length and then
/// its contents: [`write_body`](Self::write_body) for the octets of a
/// primitive value, or, for a constructed one, the values inside it, written
/// with the same steps. A definite length closes its value once its contents
/// are written; an indefinite one is closed with
/// [`write_foot`](Self::write_foot). Either way the cursor is back at the
/// level around the value. [`write_value`](Self::write_value) writes a value
/// whole.
///
/// Available with the `std` feature.
pub trait Asn1Write {
    /// The rules every value is written under. Constant time.
    fn options(&self) -> &EncodingOptions;

    /// Writes the identifier octets `tag` of the next value at the current
    /// level. Variable time, for public values only.
    fn write_header(&mut self, tag: &[u8]) -> io::Result<()>;

    /// Writes the length octets of the value whose header was just written.
    /// For a constructed value, the cursor is inside it from then on.
    /// Variable time, for public values only.
    fn write_len(&mut self, length: Asn1Length) -> io::Result<()>;

    /// Writes `buf` whole as contents of the primitive value whose length was
    /// just written, or fails with nothing of it written. Called again, it
    /// goes on where the last call stopped. Variable time, for public values
    /// only.
    fn write_body(&mut self, buf: &[u8]) -> io::Result<()>;

    /// Writes the end-of-contents octets `00 00`, closing the constructed
    /// value of indefinite length the cursor is inside, so the cursor is at
    /// the level of that value again. Variable time, for public values only.
    fn write_foot(&mut self) -> io::Result<()>;

    /// Encodes `value` and writes its whole TLV as the next value at the
    /// current level. Variable time, for public values only.
    fn write_value<T: Encode + ?Sized>(&mut self, value: &T) -> io::Result<()>;

    /// Flushes the writer underneath, pushing out what is written so far,
    /// also while a value is still open, as for contents streamed to a peer.
    /// It checks nothing about the values. Variable time, for public values
    /// only.
    fn flush(&mut self) -> io::Result<()>;
}
