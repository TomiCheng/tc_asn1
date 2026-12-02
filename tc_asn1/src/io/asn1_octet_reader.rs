//! An OCTET STRING read as one stream, whether primitive or segmented.

use std::io::{self, Read};

#[cfg(doc)]
use super::Asn1Reader;
use super::{Asn1Read, Asn1Tag};
use crate::Asn1Error;

/// Reads the contents of one OCTET STRING as a single stream through
/// `std::io::Read`, whether it is primitive or in the segmented form BER
/// allows, with segments inside segments: the identifier, length and
/// end-of-contents octets of the segments are taken out, and the octets of
/// their contents go straight into the caller's buffer.
///
/// It reads through the steps of any [`Asn1Read`], such as an
/// [`Asn1Reader`], at the level its cursor is at, at the top or inside
/// another value, so the reader keeps its place: once
/// [`read`](Read::read) gives 0, the value has been read to its end and the
/// cursor is at its level again. Each segment is held to the reader's limits
/// like any value. Reading is variable time, for public values only.
///
/// Available with the `std` feature.
///
/// ```
/// use std::io;
///
/// use tc_asn1::DecodingOptions;
/// use tc_asn1::io::{Asn1OctetReader, Asn1Reader};
///
/// // OCTET STRING, segmented: "hello, " and "world"
/// let encoding = [
///     0x24, 0x80,
///     0x04, 0x07, b'h', b'e', b'l', b'l', b'o', b',', b' ',
///     0x04, 0x05, b'w', b'o', b'r', b'l', b'd',
///     0x00, 0x00,
/// ];
/// let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
/// let mut octets = Asn1OctetReader::new(&mut reader, &[0x24])?;
/// let mut contents = Vec::new();
/// io::copy(&mut octets, &mut contents)?;
/// assert_eq!(contents, b"hello, world");
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Asn1OctetReader<'a, T: Asn1Read> {
    reader: &'a mut T,
    // Whether the cursor is in the contents of a primitive value to read
    in_octets: bool,
    // The segmented values the cursor is inside: 0 once the value is read
    depth: usize,
}

impl<'a, T: Asn1Read> Asn1OctetReader<'a, T> {
    /// [`new`](Self::new) for an OCTET STRING, `04` or `24`. Variable time,
    /// for public values only.
    pub fn with_reader(reader: &'a mut T) -> io::Result<Self> {
        Self::new(reader, &[0x24])
    }

    /// Reads the identifier and length octets of the next value of
    /// `reader`, which must be `tag`, constructed, for a segmented value, or
    /// `tag` without its constructed bit for a primitive one: `24` takes an
    /// OCTET STRING, `04` or `24`, and `A0` the `[0] IMPLICIT OCTET STRING`
    /// that CMS gives encrypted content, `80` or `A0`. The segments inside
    /// are universal OCTET STRINGs, `04` or `24`, whatever `tag` is.
    ///
    /// A `tag` that is not constructed is `io::ErrorKind::InvalidInput`,
    /// with nothing read. No value left is `io::ErrorKind::UnexpectedEof`;
    /// another tag is [`Asn1Error::UnexpectedTag`], as
    /// `io::ErrorKind::InvalidData`. Other errors are those of
    /// [`Asn1Read::read_header`] and [`Asn1Read::read_len`]. Variable time,
    /// for public values only.
    pub fn new(reader: &'a mut T, tag: &[u8]) -> io::Result<Self> {
        constructed(tag)?;
        let read = reader
            .read_header()?
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        Self::with_header(reader, &read, tag)
    }

    /// [`new`](Self::new) after [`read_header`](Asn1Read::read_header) has
    /// read the identifier octets `read`, so that a field is told apart by its
    /// tag first: reads the length octets and goes on as `new` does. A `tag`
    /// that is not constructed is `io::ErrorKind::InvalidInput`; a `read` that
    /// is neither `tag` nor its primitive form is
    /// [`Asn1Error::UnexpectedTag`], as `io::ErrorKind::InvalidData`.
    /// Variable time, for public values only.
    pub fn with_header(reader: &'a mut T, read: &Asn1Tag, tag: &[u8]) -> io::Result<Self> {
        let (first, rest) = constructed(tag)?;
        let read = read.as_bytes();
        let constructed = if read == tag {
            true
        } else if read.split_first() == Some((&(first & !0x20), rest)) {
            false
        } else {
            return Err(unexpected_tag());
        };
        reader.read_len()?;
        Ok(Self {
            reader,
            in_octets: !constructed,
            depth: usize::from(constructed),
        })
    }

    /// Reads what is left of the contents, discarding it, and gives the
    /// reader back with its cursor at the level of the OCTET STRING again, so
    /// a value need not be read to its end. Errors of the input, such as an
    /// end cut short, are those of [`read`](Read::read). Dropped without
    /// `finish` before its end, it leaves the cursor inside the OCTET STRING.
    /// Variable time, for public values only.
    pub fn finish(mut self) -> io::Result<&'a mut T> {
        let mut buffer = [0u8; 1024];
        while self.read(&mut buffer)? > 0 {}
        Ok(self.reader)
    }
}

// The first identifier octet of `tag` and the rest, refusing a primitive one
fn constructed(tag: &[u8]) -> io::Result<(u8, &[u8])> {
    tag.split_first()
        .filter(|(first, _)| *first & 0x20 != 0)
        .map(|(first, rest)| (*first, rest))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "identifier octets not constructed for an OCTET STRING",
            )
        })
}

/// Gives the octets of the contents, the octets of each segment in turn,
/// and 0 once the value has been read to its end. A segment that is not an
/// OCTET STRING is [`Asn1Error::UnexpectedTag`], as
/// `io::ErrorKind::InvalidData`; other errors are those of the reader.
/// Variable time, for public values only.
impl<T: Asn1Read> Read for Asn1OctetReader<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.in_octets {
                let read = self.reader.read_body(buf)?;
                if read > 0 {
                    return Ok(read);
                }
                self.in_octets = false;
            }
            if self.depth == 0 {
                return Ok(0);
            }
            match self.reader.read_header()? {
                None => self.depth -= 1,
                Some(tag) => {
                    let constructed = match tag.as_bytes() {
                        [0x04] => false,
                        [0x24] => true,
                        _ => return Err(unexpected_tag()),
                    };
                    self.reader.read_len()?;
                    if constructed {
                        self.depth += 1;
                    } else {
                        self.in_octets = true;
                    }
                }
            }
        }
    }
}

fn unexpected_tag() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, Asn1Error::UnexpectedTag)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use std::io::{self, Read, Write};

    use super::Asn1OctetReader;
    use crate::io::{Asn1Length, Asn1OctetWriter, Asn1Reader, Asn1Writer};
    use crate::io::{Asn1Read, Asn1Write};
    use crate::{Asn1Integer, DecodingOptions, EncodingOptions};

    // Reads to the end, `chunk` octets at a time
    fn read_all<T: Asn1Read>(octets: &mut Asn1OctetReader<'_, T>, chunk: usize) -> Vec<u8> {
        let mut contents = Vec::new();
        let mut buffer = vec![0u8; chunk];
        loop {
            let read = octets.read(&mut buffer).unwrap();
            if read == 0 {
                return contents;
            }
            contents.extend_from_slice(&buffer[..read]);
        }
    }

    #[test]
    fn a_primitive_value_is_read_whole_and_the_reader_goes_on() {
        let encoding = [0x04, 0x03, b'a', b'b', b'c', 0x02, 0x01, 0x05];
        let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let mut octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
        assert_eq!(read_all(&mut octets, 2), b"abc");
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(5))
        );
    }

    #[test]
    fn segments_inside_segments_read_as_one_stream_and_the_reader_goes_on() {
        let encoding = [
            0x24, 0x80, // segmented
            0x04, 0x02, b'a', b'b', //
            0x24, 0x06, 0x04, 0x01, b'c', 0x04, 0x01, b'd', // segments inside, definite
            0x04, 0x00, // an empty segment
            0x24, 0x80, 0x04, 0x01, b'e', 0x00, 0x00, // segments inside, indefinite
            0x00, 0x00, //
            0x02, 0x01, 0x05, // the next value
        ];
        let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let mut octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
        assert_eq!(read_all(&mut octets, 1), b"abcde");
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(5))
        );
    }

    #[test]
    fn what_the_writer_segments_inside_a_value_the_reader_puts_back_together() {
        let content: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        writer.write_header(&[0x30]).unwrap();
        writer.write_len(Asn1Length::Indefinite).unwrap();
        let mut octets = Asn1OctetWriter::new(&mut writer, &[0xA0], vec![0u8; 333]).unwrap();
        octets.write_all(&content).unwrap();
        octets.finish().unwrap();
        writer.write_value(&Asn1Integer::from(9)).unwrap();
        writer.write_foot().unwrap();
        let encoding = writer.into_inner();

        let mut reader = Asn1Reader::new(encoding.as_slice(), DecodingOptions::default());
        reader.read_header().unwrap();
        reader.read_len().unwrap();
        let mut octets = Asn1OctetReader::new(&mut reader, &[0xA0]).unwrap();
        assert_eq!(read_all(&mut octets, 4096), content);
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(9))
        );
        assert!(reader.read_header().unwrap().is_none());
    }

    #[test]
    fn an_implicit_tag_takes_its_primitive_form_and_refuses_the_universal_one() {
        let encoding = [0x80, 0x02, b'h', b'i'];
        let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let mut octets = Asn1OctetReader::new(&mut reader, &[0xA0]).unwrap();
        assert_eq!(read_all(&mut octets, 8), b"hi");

        let encoding = [0x04, 0x02, b'h', b'i'];
        let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let error = Asn1OctetReader::new(&mut reader, &[0xA0]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_segment_that_is_not_an_octet_string_is_refused() {
        let encoding = [0x24, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00];
        let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let mut octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
        let error = octets.read(&mut [0u8; 8]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_primitive_tag_is_refused_with_nothing_read() {
        let encoding = [0x04, 0x00];
        let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let error = Asn1OctetReader::new(&mut reader, &[0x04]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(reader.read_header().unwrap().is_some());
    }

    #[test]
    fn contents_cut_short_are_an_unexpected_end() {
        let encoding = [0x24, 0x80, 0x04, 0x05, b'a', b'b'];
        let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let mut octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
        let mut contents = Vec::new();
        let error = io::copy(&mut octets, &mut contents).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn with_header_goes_on_from_a_tag_read_to_tell_an_optional_field_apart() {
        // [0] IMPLICIT OCTET STRING, segmented, then INTEGER 5
        let encoding = [
            0xA0, 0x80, 0x04, 0x01, b'a', 0x04, 0x01, b'b', 0x00, 0x00, 0x02, 0x01, 0x05,
        ];
        let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let tag = reader.read_header().unwrap().unwrap();
        assert_eq!(tag.as_bytes(), [0xA0]);
        let mut octets = Asn1OctetReader::with_header(&mut reader, &tag, &[0xA0]).unwrap();
        assert_eq!(read_all(&mut octets, 8), b"ab");
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(5))
        );
    }

    #[test]
    fn finish_skips_what_is_left_and_gives_the_reader_back_at_its_level() {
        let encoding = [
            0x24, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c', 0x00, 0x00, 0x02, 0x01, 0x05,
        ];
        let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let mut octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
        let mut first = [0u8; 1];
        assert_eq!(octets.read(&mut first).unwrap(), 1);
        let reader = octets.finish().unwrap();
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(5))
        );
    }

    #[test]
    fn finish_reports_contents_cut_short() {
        let encoding = [0x24, 0x80, 0x04, 0x05, b'a', b'b'];
        let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
        assert_eq!(
            octets.finish().unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
