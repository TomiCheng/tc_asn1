//! A BIT STRING written in segments as its contents arrive.

use alloc::vec;
use alloc::vec::Vec;
use std::io::{self, Write};

#[cfg(doc)]
use super::Asn1Writer;
use super::{Asn1Length, Asn1Write};

/// Writes one BIT STRING whose size is not known in advance, in the
/// segmented form BER allows: [`new`](Self::new) writes the identifier
/// octets and an indefinite length, the octets of the bits taken through
/// `std::io::Write` are cut into segments the size of the buffer `B`, each a
/// primitive BIT STRING whose first contents octet is its count of unused
/// bits, and [`finish`](Self::finish) writes the last segment with the count
/// of unused bits in its last octet and the end-of-contents octets `00 00`.
///
/// Every segment but the last counts no unused bits, as BER requires. A full
/// buffer is written only once more octets come, so the last segment is
/// never empty when there are octets, and carries the count `finish` is
/// given. The buffer is anything that gives `&mut [u8]`: a `Vec<u8>` it owns,
/// the default, made by [`with_writer`](Self::with_writer) and
/// [`with_tag`](Self::with_tag), or a buffer the caller lends to
/// [`new`](Self::new).
///
/// It writes to any [`Asn1Write`], such as an [`Asn1Writer`], at the level
/// its cursor is at. DER and CER are refused: DER needs the length first, and
/// CER makes contents of 1000 octets or fewer primitive, which a stream
/// cannot know in advance. A value left without [`finish`](Self::finish)
/// stays open, the cursor inside it. Writing is variable time, for public
/// values only.
///
/// Available with the `std` feature.
///
/// ```
/// use std::io::Write;
///
/// use tc_asn1::EncodingOptions;
/// use tc_asn1::io::{Asn1BitStringWriter, Asn1Writer};
///
/// let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let mut buffer = [0u8; 2];
/// let mut bits = Asn1BitStringWriter::new(&mut writer, &[0x23], &mut buffer)?;
/// bits.write_all(&[0xAB, 0xCD, 0xE0])?;
/// bits.finish(5)?; // the last octet holds 3 bits
///
/// assert_eq!(
///     writer.into_inner(),
///     [
///         0x23, 0x80, // BIT STRING, segmented
///         0x03, 0x03, 0x00, 0xAB, 0xCD, // no unused bits
///         0x03, 0x02, 0x05, 0xE0, // the last segment: 5 unused bits
///         0x00, 0x00,
///     ]
/// );
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Asn1BitStringWriter<'a, T: Asn1Write, B: AsMut<[u8]> = Vec<u8>> {
    writer: &'a mut T,
    buffer: B,
    // The octets at the start of `buffer` not yet written
    filled: usize,
}

impl<'a, T: Asn1Write> Asn1BitStringWriter<'a, T> {
    /// The size of the buffer [`with_writer`](Self::with_writer) and
    /// [`with_tag`](Self::with_tag) allocate, 1000 octets.
    pub const DEFAULT_BUFFER_SIZE: usize = 1000;

    /// [`new`](Self::new) for a BIT STRING, `23`, with a buffer of
    /// [`DEFAULT_BUFFER_SIZE`](Self::DEFAULT_BUFFER_SIZE) octets it
    /// allocates. Variable time, for public values only.
    pub fn with_writer(writer: &'a mut T) -> io::Result<Self> {
        Self::with_tag(writer, &[0x23])
    }

    /// [`new`](Self::new) under the constructed identifier octets `tag`, with
    /// a buffer of [`DEFAULT_BUFFER_SIZE`](Self::DEFAULT_BUFFER_SIZE) octets
    /// it allocates. Variable time, for public values only.
    pub fn with_tag(writer: &'a mut T, tag: &[u8]) -> io::Result<Self> {
        Self::new(writer, tag, vec![0u8; Self::DEFAULT_BUFFER_SIZE])
    }
}

impl<'a, T: Asn1Write, B: AsMut<[u8]>> Asn1BitStringWriter<'a, T, B> {
    /// Writes the constructed identifier octets `tag` and an indefinite
    /// length as the next value of `writer`: `23` for a BIT STRING, or a
    /// context tag such as `A1` for an IMPLICIT one. Segments of up to the
    /// size of `buffer` follow, universal BIT STRINGs whatever `tag` is.
    ///
    /// Under DER or CER, with a `tag` that is not constructed, or with an
    /// empty `buffer`, it is `io::ErrorKind::InvalidInput` and nothing is
    /// written; other refusals are those of [`Asn1Write::write_header`] and
    /// [`Asn1Write::write_len`]. Variable time, for public values only.
    pub fn new(writer: &'a mut T, tag: &[u8], mut buffer: B) -> io::Result<Self> {
        if writer.options().is_canonical() {
            return Err(refused("a segmented BIT STRING under DER or CER"));
        }
        if tag.first().is_none_or(|first| first & 0x20 == 0) {
            return Err(refused(
                "identifier octets not constructed for a segmented BIT STRING",
            ));
        }
        if buffer.as_mut().is_empty() {
            return Err(refused("segments of no octets"));
        }
        writer.write_header(tag)?;
        writer.write_len(Asn1Length::Indefinite)?;
        Ok(Self {
            writer,
            buffer,
            filled: 0,
        })
    }

    /// Writes the octets still held as the last segment, with `unused` bits
    /// of its last octet unused, and the end-of-contents octets `00 00`,
    /// closing the BIT STRING. A count over 7, or a count other than 0 with
    /// no octets at all, is `io::ErrorKind::InvalidInput` with nothing
    /// written. Other refusals as [`Asn1Write::write_body`] and
    /// [`Asn1Write::write_foot`]. The octets are copied without branching on
    /// them; the rest is variable time, for public values only.
    pub fn finish(mut self, unused: u8) -> io::Result<()> {
        if unused > 7 || (self.filled == 0 && unused != 0) {
            return Err(refused("a count of unused bits over 7, or with no octets"));
        }
        if self.filled > 0 {
            write_segment(self.writer, unused, &self.buffer.as_mut()[..self.filled])?;
        }
        self.writer.write_foot()
    }
}

/// Takes the octets of the bits into the contents, writing a full buffer as
/// a segment with no unused bits once more octets come, and takes them all or
/// fails. Refusals as [`Asn1Write::write_body`]. `flush` flushes the writer
/// underneath without writing the octets held. The octets are copied without
/// branching on them; the rest is variable time, for public values only.
impl<T: Asn1Write, B: AsMut<[u8]>> Write for Asn1BitStringWriter<'_, T, B> {
    fn write(&mut self, octets: &[u8]) -> io::Result<usize> {
        let buffer = self.buffer.as_mut();
        let size = buffer.len();
        let mut rest = octets;
        while !rest.is_empty() {
            if self.filled == size {
                write_segment(self.writer, 0, buffer)?;
                self.filled = 0;
            }
            // More than a buffer left: a segment straight from the octets, so
            // that some are left over for the last segment
            if self.filled == 0 && rest.len() > size {
                let (segment, after) = rest.split_at(size);
                write_segment(self.writer, 0, segment)?;
                rest = after;
                continue;
            }
            let taken = rest.len().min(size - self.filled);
            buffer[self.filled..self.filled + taken].copy_from_slice(&rest[..taken]);
            self.filled += taken;
            rest = &rest[taken..];
        }
        Ok(octets.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// Wipes the buffer, owned or lent, which held the contents a segment at a
/// time, so they do not stay in it. With the `zeroize` feature. Constant time
/// in the octets: it wipes the whole buffer.
#[cfg(feature = "zeroize")]
impl<T: Asn1Write, B: AsMut<[u8]>> Drop for Asn1BitStringWriter<'_, T, B> {
    fn drop(&mut self) {
        tc_zeroize::Zeroize::zeroize(self.buffer.as_mut());
    }
}

// One primitive BIT STRING in the body of the segmented one
fn write_segment<T: Asn1Write>(writer: &mut T, unused: u8, octets: &[u8]) -> io::Result<()> {
    writer.write_header(&[0x03])?;
    writer.write_len(Asn1Length::Definite(octets.len() + 1))?;
    writer.write_body(&[unused])?;
    writer.write_body(octets)
}

fn refused(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
