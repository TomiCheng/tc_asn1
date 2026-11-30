//! An OCTET STRING written in segments as its contents arrive.

use alloc::vec::Vec;
use std::io::{self, Write};

use super::Asn1Length;
#[cfg(doc)]
use super::{Asn1BodyWriter, Asn1Writer};
use crate::Asn1Write;

/// Writes one OCTET STRING whose size is not known in advance, in the
/// segmented form BER allows, as Bouncy Castle's `BerOctetStringGenerator`
/// does: [`new`](Self::new) writes the identifier octets and an indefinite
/// length, the contents taken through `std::io::Write` are cut into segments
/// of `buffer_size` octets, each a primitive OCTET STRING, and
/// [`finish`](Self::finish) writes the last, shorter segment and the
/// end-of-contents octets `00 00`.
///
/// It writes to any [`Asn1Write`]: an [`Asn1Writer`] for an OCTET STRING at
/// the top, or an [`Asn1BodyWriter`] for one inside another value, as the
/// content of a CMS message sits inside its `ContentInfo`. It takes the steps
/// of that writer for the value and nothing else, so while it is held the
/// writer cannot be used, and a value left without [`finish`](Self::finish)
/// is caught by the writer's next call. The canonical rules are refused: DER
/// needs the length first, where [`Asn1Writer::write_octet`] writes a
/// primitive OCTET STRING of known length, and CER makes contents of 1000
/// octets or fewer primitive, which a stream cannot know in advance. Writing
/// is variable time, for public values only.
///
/// Available with the `std` feature.
///
/// ```
/// use std::io::Write;
///
/// use tc_asn1::EncodingOptions;
/// use tc_asn1::io::{Asn1OctetWriter, Asn1Writer};
///
/// let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// let mut octets = Asn1OctetWriter::new(&mut writer, &[0x24], 4)?;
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
/// Inside a `ContentInfo { id-data, [0] { OCTET STRING } }`:
///
/// ```
/// use std::io;
///
/// use tc_asn1::io::{Asn1Length, Asn1OctetWriter, Asn1Writer};
/// use tc_asn1::{Asn1Oid, EncodingOptions};
///
/// let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// {
///     let mut info = writer.write_sequence(Asn1Length::Indefinite)?;
///     info.write_value(&"1.2.840.113549.1.7.1".parse::<Asn1Oid>().unwrap())?;
///     {
///         let mut content = info.write_constructed(&[0xA0], Asn1Length::Indefinite)?;
///         let mut octets = Asn1OctetWriter::with_writer(&mut content)?;
///         io::copy(&mut &b"hello, world"[..], &mut octets)?; // a file in practice
///         octets.finish()?;
///     }
///     info.write_foot()?;
/// }
/// writer.write_foot()?;
/// writer.flush()?;
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Asn1OctetWriter<'a, T: Asn1Write> {
    writer: &'a mut T,
    // The octets of the segment not yet written
    buffer: Vec<u8>,
    size: usize,
}

impl<'a, T: Asn1Write> Asn1OctetWriter<'a, T> {
    /// The size of the segments [`with_writer`](Self::with_writer) and
    /// [`with_tag`](Self::with_tag) cut, 1000 octets, the default of Bouncy
    /// Castle's `BerOctetStringGenerator`.
    pub const DEFAULT_BUFFER_SIZE: usize = 1000;

    /// [`new`](Self::new) for an OCTET STRING, `24`, in segments of
    /// [`DEFAULT_BUFFER_SIZE`](Self::DEFAULT_BUFFER_SIZE) octets. Variable
    /// time, for public values only.
    pub fn with_writer(writer: &'a mut T) -> io::Result<Self> {
        Self::new(writer, &[0x24], Self::DEFAULT_BUFFER_SIZE)
    }

    /// [`new`](Self::new) under the constructed identifier octets `tag`, in
    /// segments of [`DEFAULT_BUFFER_SIZE`](Self::DEFAULT_BUFFER_SIZE)
    /// octets. Variable time, for public values only.
    pub fn with_tag(writer: &'a mut T, tag: &[u8]) -> io::Result<Self> {
        Self::new(writer, tag, Self::DEFAULT_BUFFER_SIZE)
    }

    /// Writes the constructed identifier octets `tag` and an indefinite
    /// length as the next value of `writer`: `24` for an OCTET STRING, or
    /// `A0` for the `[0] IMPLICIT OCTET STRING` that CMS gives encrypted
    /// content. Segments of `buffer_size` octets follow, universal OCTET
    /// STRINGs whatever `tag` is.
    ///
    /// Under DER or CER, with a `tag` that is not constructed, or with a
    /// `buffer_size` of 0, it is `io::ErrorKind::InvalidInput` and nothing is
    /// written; other refusals are those of [`Asn1Writer::write_header`] and
    /// [`Asn1Writer::write_len`]. Variable time, for public values only.
    pub fn new(writer: &'a mut T, tag: &[u8], buffer_size: usize) -> io::Result<Self> {
        let refused = |message| Err(io::Error::new(io::ErrorKind::InvalidInput, message));
        if writer.options().is_canonical() {
            return refused("a segmented OCTET STRING under DER or CER");
        }
        if tag.first().is_none_or(|first| first & 0x20 == 0) {
            return refused("identifier octets not constructed for a segmented OCTET STRING");
        }
        if buffer_size == 0 {
            return refused("segments of no octets");
        }
        writer.write_header(tag)?;
        writer.write_len(Asn1Length::Indefinite)?;
        Ok(Self {
            writer,
            buffer: Vec::with_capacity(buffer_size),
            size: buffer_size,
        })
    }

    /// Writes the octets still held as the last segment and the
    /// end-of-contents octets `00 00`, closing the OCTET STRING. Refusals as
    /// [`Asn1Writer::write_octet`] and [`Asn1Writer::write_foot`]. The octets_
    /// are copied without branching on them; the rest is variable time, for
    /// public values only.
    pub fn finish(self) -> io::Result<()> {
        if !self.buffer.is_empty() {
            write_segment(self.writer, &self.buffer)?;
        }
        self.writer.write_foot()
    }
}

/// Takes the octets into the contents, writing a segment each time
/// `buffer_size` octets are held, and takes them all or fails. Refusals as
/// [`Asn1Writer::write_octet`]. `flush` flushes the writer underneath without
/// writing the octets held, so that every segment but the last keeps the
/// size. The octets are copied without branching on them; the rest is
/// variable time, for public values only.
impl<T: Asn1Write> Write for Asn1OctetWriter<'_, T> {
    fn write(&mut self, octets: &[u8]) -> io::Result<usize> {
        let mut rest = octets;
        while !rest.is_empty() {
            if self.buffer.is_empty() && rest.len() >= self.size {
                let (segment, after) = rest.split_at(self.size);
                write_segment(self.writer, segment)?;
                rest = after;
                continue;
            }
            let taken = rest.len().min(self.size - self.buffer.len());
            self.buffer.extend_from_slice(&rest[..taken]);
            rest = &rest[taken..];
            if self.buffer.len() == self.size {
                write_segment(self.writer, &self.buffer)?;
                self.buffer.clear();
            }
        }
        Ok(octets.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.write_body()?.flush()
    }
}

/// Wipes the octets still held, which [`finish`](Asn1OctetWriter::finish)
/// would have written, and every segment the buffer held before, so contents
/// left without `finish` do not stay in memory. With the `zeroize` feature.
/// Constant time in the octets: it wipes the whole buffer.
#[cfg(feature = "zeroize")]
impl<T: Asn1Write> Drop for Asn1OctetWriter<'_, T> {
    fn drop(&mut self) {
        tc_zeroize::Zeroize::zeroize(&mut self.buffer);
    }
}

// One primitive OCTET STRING in the body of the segmented one
fn write_segment<T: Asn1Write>(writer: &mut T, octets: &[u8]) -> io::Result<()> {
    let mut body = writer.write_body()?;
    body.write_header(&[0x04])?;
    body.write_len(Asn1Length::Definite(octets.len()))?;
    body.write_body()?.write_all(octets)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use std::io::{self, Write};

    use super::Asn1OctetWriter;
    use crate::io::{Asn1Length, Asn1Writer};
    use crate::{Asn1Constructed, Asn1OctetString, Decode, DecodingOptions, EncodingOptions};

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
        let mut octets = Asn1OctetWriter::new(&mut writer, &[0x24], 4096).unwrap();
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
        let mut octets = Asn1OctetWriter::new(&mut writer, &[0x24], 3).unwrap();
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
        let mut octets = Asn1OctetWriter::new(&mut writer, &[0xA0], 2).unwrap();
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
    fn with_writer_and_with_tag_cut_segments_of_1000_octets() {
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
        Asn1OctetWriter::new(&mut writer, &[0x24], 16)
            .unwrap()
            .finish()
            .unwrap();
        writer.flush().unwrap();
        assert_eq!(writer.into_inner(), [0x24, 0x80, 0x00, 0x00]);
    }

    #[test]
    fn canonical_rules_a_primitive_tag_and_no_buffer_are_refused_with_nothing_written() {
        let refused = |options: EncodingOptions, tag: &[u8], size: usize| {
            let mut writer = Asn1Writer::new(Vec::new(), options);
            let error = Asn1OctetWriter::new(&mut writer, tag, size).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            writer.flush().unwrap();
            assert!(writer.into_inner().is_empty());
        };
        refused(EncodingOptions::DER, &[0x24], 16);
        refused(EncodingOptions::CER, &[0x24], 1000);
        refused(EncodingOptions::BER, &[0x04], 16);
        refused(EncodingOptions::BER, &[0x24], 0);
    }

    #[test]
    fn a_writer_left_without_finish_refuses_to_flush() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        {
            let mut octets = Asn1OctetWriter::new(&mut writer, &[0x24], 2).unwrap();
            octets.write_all(b"abc").unwrap();
        }
        assert_eq!(
            writer.flush().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn a_body_writer_puts_the_segments_inside_the_value_around_them() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        {
            let mut sequence = writer.write_sequence(Asn1Length::Indefinite).unwrap();
            let mut octets = Asn1OctetWriter::new(&mut sequence, &[0x24], 2).unwrap();
            octets.write_all(b"abc").unwrap();
            octets.finish().unwrap();
        }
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
        {
            let mut sequence = writer.write_sequence(Asn1Length::Definite(0)).unwrap();
            let error = Asn1OctetWriter::with_writer(&mut sequence).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        writer.flush().unwrap();
        assert_eq!(writer.into_inner(), [0x30, 0x00]);
    }
}
