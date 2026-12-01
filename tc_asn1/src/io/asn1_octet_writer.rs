//! An OCTET STRING written in segments as its contents arrive.

use alloc::vec;
use alloc::vec::Vec;
use std::io::{self, Write};

use super::Asn1Length;
#[cfg(doc)]
use super::Asn1Writer;
use crate::Asn1Write;

/// Writes one OCTET STRING whose size is not known in advance, in the
/// segmented form BER allows, as Bouncy Castle's `BerOctetStringGenerator`
/// does: [`new`](Self::new) writes the identifier octets and an indefinite
/// length, the contents taken through `std::io::Write` are cut into segments
/// the size of the buffer `B`, each a primitive OCTET STRING, and
/// [`finish`](Self::finish) writes the last, shorter segment and the
/// end-of-contents octets `00 00`.
///
/// The buffer is anything that gives `&mut [u8]`: a `Vec<u8>` it owns, the
/// default, made by [`with_writer`](Self::with_writer) and
/// [`with_tag`](Self::with_tag), or a buffer the caller lends, which may live
/// on the stack, given to [`new`](Self::new).
///
/// It writes to any [`Asn1Write`], such as an [`Asn1Writer`], at the level
/// its cursor is at, at the top or inside another value, as the content of a
/// CMS message sits inside its `ContentInfo`. It takes the steps
/// of that writer for the value and nothing else, so while it is held the
/// writer cannot be used, and a value left without [`finish`](Self::finish)
/// stays open, the cursor inside it. The canonical rules are refused: DER
/// needs the length first, where the steps of [`Asn1Write`] write a
/// primitive OCTET STRING of known length, and CER makes contents of 1000
/// octets or fewer primitive, which a stream cannot know in advance. Writing
/// is variable time, for public values only.
///
/// Available with the `std` feature.
///
/// ```
/// use std::io::Write;
///
/// use tc_asn1::io::{Asn1OctetWriter, Asn1Writer};
/// use tc_asn1::{Asn1Write, EncodingOptions};
///
/// let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let mut buffer = [0u8; 4]; // on the stack
/// let mut octets = Asn1OctetWriter::new(&mut writer, &[0x24], &mut buffer)?;
/// octets.write_all(b"hello, ")?;
/// octets.write_all(b"world")?;
/// octets.finish()?;
/// writer.flush()?;
///
/// assert_eq!(
///     writer.into_inner(),
///     [
///         0x24, 0x80, // OCTET STRING, segmented
///         0x04, 0x04, b'h', b'e', b'l', b'l',
///         0x04, 0x04, b'o', b',', b' ', b'w',
///         0x04, 0x04, b'o', b'r', b'l', b'd',
///         0x00, 0x00,
///     ]
/// );
/// # Ok::<(), std::io::Error>(())
/// ```
///
/// Inside a `ContentInfo { id-data, [0] { OCTET STRING } }`, in segments of
/// 1000 octets:
///
/// ```
/// use std::io;
///
/// use tc_asn1::io::{Asn1Length, Asn1OctetWriter, Asn1Writer};
/// use tc_asn1::{Asn1Oid, Asn1Write, EncodingOptions};
///
/// let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// writer.write_header(&[0x30])?; // ContentInfo
/// writer.write_len(Asn1Length::Indefinite)?;
/// writer.write_value(&"1.2.840.113549.1.7.1".parse::<Asn1Oid>().unwrap())?;
/// writer.write_header(&[0xA0])?; // [0]
/// writer.write_len(Asn1Length::Indefinite)?;
/// let mut octets = Asn1OctetWriter::with_writer(&mut writer)?;
/// io::copy(&mut &b"hello, world"[..], &mut octets)?; // a file in practice
/// octets.finish()?;
/// writer.write_foot()?; // [0]
/// writer.write_foot()?; // ContentInfo
/// writer.flush()?;
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Asn1OctetWriter<'a, T: Asn1Write, B: AsMut<[u8]> = Vec<u8>> {
    writer: &'a mut T,
    buffer: B,
    // The octets at the start of `buffer` not yet written
    filled: usize,
}

impl<'a, T: Asn1Write> Asn1OctetWriter<'a, T> {
    /// The size of the segments [`with_writer`](Self::with_writer) and
    /// [`with_tag`](Self::with_tag) cut, 1000 octets, the default of Bouncy
    /// Castle's `BerOctetStringGenerator`.
    pub const DEFAULT_BUFFER_SIZE: usize = 1000;

    /// [`new`](Self::new) for an OCTET STRING, `24`, with a buffer of
    /// [`DEFAULT_BUFFER_SIZE`](Self::DEFAULT_BUFFER_SIZE) octets it
    /// allocates. Variable time, for public values only.
    pub fn with_writer(writer: &'a mut T) -> io::Result<Self> {
        Self::with_tag(writer, &[0x24])
    }

    /// [`new`](Self::new) under the constructed identifier octets `tag`, with
    /// a buffer of [`DEFAULT_BUFFER_SIZE`](Self::DEFAULT_BUFFER_SIZE) octets
    /// it allocates. Variable time, for public values only.
    pub fn with_tag(writer: &'a mut T, tag: &[u8]) -> io::Result<Self> {
        Self::new(writer, tag, vec![0u8; Self::DEFAULT_BUFFER_SIZE])
    }
}

impl<'a, T: Asn1Write, B: AsMut<[u8]>> Asn1OctetWriter<'a, T, B> {
    /// Writes the constructed identifier octets `tag` and an indefinite
    /// length as the next value of `writer`: `24` for an OCTET STRING, or
    /// `A0` for the `[0] IMPLICIT OCTET STRING` that CMS gives encrypted
    /// content. Segments the size of `buffer` follow, universal OCTET STRINGs
    /// whatever `tag` is.
    ///
    /// Under DER or CER, with a `tag` that is not constructed, or with an
    /// empty `buffer`, it is `io::ErrorKind::InvalidInput` and nothing is
    /// written; other refusals are those of [`Asn1Write::write_header`] and
    /// [`Asn1Write::write_len`]. Variable time, for public values only.
    pub fn new(writer: &'a mut T, tag: &[u8], mut buffer: B) -> io::Result<Self> {
        let refused = |message| Err(io::Error::new(io::ErrorKind::InvalidInput, message));
        if writer.options().is_canonical() {
            return refused("a segmented OCTET STRING under DER or CER");
        }
        if tag.first().is_none_or(|first| first & 0x20 == 0) {
            return refused("identifier octets not constructed for a segmented OCTET STRING");
        }
        if buffer.as_mut().is_empty() {
            return refused("segments of no octets");
        }
        writer.write_header(tag)?;
        writer.write_len(Asn1Length::Indefinite)?;
        Ok(Self {
            writer,
            buffer,
            filled: 0,
        })
    }

    /// Writes the octets still held as the last segment and the
    /// end-of-contents octets `00 00`, closing the OCTET STRING. Refusals as
    /// [`Asn1Write::write_body`] and [`Asn1Write::write_foot`]. The octets
    /// are copied without branching on them; the rest is variable time, for
    /// public values only.
    pub fn finish(mut self) -> io::Result<()> {
        if self.filled > 0 {
            write_segment(self.writer, &self.buffer.as_mut()[..self.filled])?;
        }
        self.writer.write_foot()
    }
}

/// Takes the octets into the contents, writing a segment each time the
/// buffer is full, and takes them all or fails. Refusals as
/// [`Asn1Write::write_body`]. `flush` flushes the writer underneath without
/// writing the octets held, so that every segment but the last keeps the
/// size. The octets are copied without branching on them; the rest is
/// variable time, for public values only.
impl<T: Asn1Write, B: AsMut<[u8]>> Write for Asn1OctetWriter<'_, T, B> {
    fn write(&mut self, octets: &[u8]) -> io::Result<usize> {
        let buffer = self.buffer.as_mut();
        let size = buffer.len();
        let mut rest = octets;
        while !rest.is_empty() {
            if self.filled == 0 && rest.len() >= size {
                let (segment, after) = rest.split_at(size);
                write_segment(self.writer, segment)?;
                rest = after;
                continue;
            }
            let taken = rest.len().min(size - self.filled);
            buffer[self.filled..self.filled + taken].copy_from_slice(&rest[..taken]);
            self.filled += taken;
            rest = &rest[taken..];
            if self.filled == size {
                write_segment(self.writer, buffer)?;
                self.filled = 0;
            }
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
impl<T: Asn1Write, B: AsMut<[u8]>> Drop for Asn1OctetWriter<'_, T, B> {
    fn drop(&mut self) {
        tc_zeroize::Zeroize::zeroize(self.buffer.as_mut());
    }
}

// One primitive OCTET STRING in the body of the segmented one
fn write_segment<T: Asn1Write>(writer: &mut T, octets: &[u8]) -> io::Result<()> {
    writer.write_header(&[0x04])?;
    writer.write_len(Asn1Length::Definite(octets.len()))?;
    writer.write_body(octets)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use std::io::{self, Write};

    use super::Asn1OctetWriter;
    use crate::io::{Asn1Length, Asn1Writer};
    use crate::{
        Asn1Constructed, Asn1OctetString, Asn1Write, Decode, DecodingOptions, EncodingOptions,
    };

    // The lengths of the segments and the contents they carry
    fn segments(encoding: &[u8]) -> (Vec<usize>, Vec<u8>) {
        let (read, value) =
            Asn1Constructed::<Asn1OctetString>::decode(encoding, &DecodingOptions::default())
                .unwrap();
        assert_eq!(read, encoding.len());
        let lengths = value.items().iter().map(|s| s.as_bytes().len()).collect();
        let contents = value
            .items()
            .iter()
            .flat_map(|s| s.as_bytes().to_vec())
            .collect();
        (lengths, contents)
    }

    #[test]
    fn a_reader_is_cut_into_segments_of_the_buffer_size_whatever_it_reads() {
        // A reader that gives 7 octets at a time
        struct Trickle<'a>(&'a [u8]);
        impl io::Read for Trickle<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = buf.len().min(7).min(self.0.len());
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        let content: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        let mut octets = Asn1OctetWriter::new(&mut writer, &[0x24], vec![0u8; 4096]).unwrap();
        let read = io::copy(&mut Trickle(&content), &mut octets).unwrap();
        octets.finish().unwrap();
        writer.flush().unwrap();

        assert_eq!(read, 10_000);
        let (lengths, contents) = segments(&writer.into_inner());
        assert_eq!(lengths, [4096, 4096, 1808]);
        assert_eq!(contents, content);
    }

    #[test]
    fn writes_of_any_size_give_segments_of_the_buffer_size() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        let mut buffer = [0u8; 3];
        let mut octets = Asn1OctetWriter::new(&mut writer, &[0x24], &mut buffer).unwrap();
        octets.write_all(b"a").unwrap();
        octets.write_all(b"bcdefgh").unwrap();
        octets.write_all(b"").unwrap();
        octets.write_all(b"ij").unwrap();
        octets.finish().unwrap();
        writer.flush().unwrap();

        let (lengths, contents) = segments(&writer.into_inner());
        assert_eq!(lengths, [3, 3, 3, 1]);
        assert_eq!(contents, b"abcdefghij");
    }

    #[test]
    fn an_implicit_tag_marks_the_outside_and_the_segments_stay_octet_strings() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        let mut buffer = [0u8; 2];
        let mut octets = Asn1OctetWriter::new(&mut writer, &[0xA0], &mut buffer).unwrap();
        octets.write_all(b"abc").unwrap();
        octets.finish().unwrap();
        writer.flush().unwrap();
        assert_eq!(
            writer.into_inner(),
            [
                0xA0, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c', 0x00, 0x00
            ]
        );
    }

    #[test]
    fn with_writer_and_with_tag_allocate_segments_of_1000_octets() {
        let content = [7u8; 2500];
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        let mut octets = Asn1OctetWriter::with_writer(&mut writer).unwrap();
        octets.write_all(&content).unwrap();
        octets.finish().unwrap();
        writer.flush().unwrap();
        let (lengths, contents) = segments(&writer.into_inner());
        assert_eq!(lengths, [1000, 1000, 500]);
        assert_eq!(contents, content);

        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        let mut octets = Asn1OctetWriter::with_tag(&mut writer, &[0xA0]).unwrap();
        octets.write_all(b"abc").unwrap();
        octets.finish().unwrap();
        writer.flush().unwrap();
        assert_eq!(
            writer.into_inner(),
            [0xA0, 0x80, 0x04, 0x03, b'a', b'b', b'c', 0x00, 0x00]
        );
    }

    #[test]
    fn no_contents_give_an_empty_segmented_octet_string() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        Asn1OctetWriter::with_writer(&mut writer)
            .unwrap()
            .finish()
            .unwrap();
        writer.flush().unwrap();
        assert_eq!(writer.into_inner(), [0x24, 0x80, 0x00, 0x00]);
    }

    #[test]
    fn canonical_rules_a_primitive_tag_and_an_empty_buffer_are_refused_with_nothing_written() {
        let refused = |options: EncodingOptions, tag: &[u8], buffer: &mut [u8]| {
            let mut writer = Asn1Writer::new(Vec::new(), options);
            let error = Asn1OctetWriter::new(&mut writer, tag, buffer).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            writer.flush().unwrap();
            assert!(writer.into_inner().is_empty());
        };
        refused(EncodingOptions::DER, &[0x24], &mut [0u8; 16]);
        refused(EncodingOptions::CER, &[0x24], &mut [0u8; 1000]);
        refused(EncodingOptions::BER, &[0x04], &mut [0u8; 16]);
        refused(EncodingOptions::BER, &[0x24], &mut []);
    }

    #[test]
    fn a_writer_left_without_finish_leaves_its_value_open() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        {
            let mut octets = Asn1OctetWriter::with_writer(&mut writer).unwrap();
            octets.write_all(b"abc").unwrap();
        }
        // The cursor is still inside the OCTET STRING, and the octets held are lost
        writer.write_foot().unwrap();
        assert_eq!(writer.into_inner(), [0x24, 0x80, 0x00, 0x00]);
    }

    #[test]
    fn a_body_writer_puts_the_segments_inside_the_value_around_them() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        let mut buffer = [0u8; 2];
        writer.write_header(&[0x30]).unwrap();
        writer.write_len(Asn1Length::Indefinite).unwrap();
        let mut octets = Asn1OctetWriter::new(&mut writer, &[0x24], &mut buffer).unwrap();
        octets.write_all(b"abc").unwrap();
        octets.finish().unwrap();
        writer.write_foot().unwrap();
        writer.flush().unwrap();
        assert_eq!(
            writer.into_inner(),
            [
                0x30, 0x80, // SEQUENCE
                0x24, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c', 0x00, 0x00, // contents
                0x00, 0x00,
            ]
        );
    }

    #[test]
    fn a_body_under_der_is_refused_with_nothing_written() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::DER);
        writer.write_header(&[0x30]).unwrap();
        writer.write_len(Asn1Length::Definite(2)).unwrap();
        let error = Asn1OctetWriter::with_writer(&mut writer).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        writer.write_value(&crate::Asn1Null).unwrap();
        assert_eq!(writer.into_inner(), [0x30, 0x02, 0x05, 0x00]);
    }

    #[cfg(feature = "zeroize")]
    #[test]
    fn a_buffer_lent_is_wiped_on_drop() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        let mut buffer = [0u8; 8];
        {
            let mut octets = Asn1OctetWriter::new(&mut writer, &[0x24], &mut buffer).unwrap();
            octets.write_all(b"secret").unwrap();
            octets.finish().unwrap();
        }
        assert_eq!(buffer, [0u8; 8]);
    }
}
