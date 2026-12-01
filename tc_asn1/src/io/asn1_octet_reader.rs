//! An OCTET STRING read as one stream, whether primitive or segmented.

use alloc::vec;
use alloc::vec::Vec;
use std::io::{self, Read};

use super::Asn1Reader;
use crate::Asn1Error;

/// Reads the contents of one OCTET STRING as a single stream through
/// `std::io::Read`, whether it is primitive or in the segmented form BER
/// allows, with segments inside segments: the identifier, length and
/// end-of-contents octets of the segments are taken out, and the octets of
/// their contents go straight into the caller's buffer.
///
/// It reads through the steps of the [`Asn1Reader`] it is given, so the
/// reader keeps its place: once [`read`](Read::read) gives 0, the value has
/// been read to its end, and the next read of the reader goes on after it.
/// Left before its end, the value is skipped by that next read. Each segment
/// is held to the reader's limits like any value. Reading is variable time,
/// for public values only.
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
pub struct Asn1OctetReader<'a, R: Read> {
    reader: &'a mut Asn1Reader<R>,
    // The level whose octets are read next: the contents of the primitive
    // value or of the segment in progress
    octets: Option<usize>,
    // The levels of the segmented values around those octets, innermost last
    segmented: Vec<usize>,
}

impl<'a, R: Read> Asn1OctetReader<'a, R> {
    /// [`new`](Self::new) for an OCTET STRING, `04` or `24`. Variable time,
    /// for public values only.
    pub fn with_reader(reader: &'a mut Asn1Reader<R>) -> io::Result<Self> {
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
    /// `io::ErrorKind::InvalidData`, read by then, so the next read of the
    /// reader skips the value. Other errors are those of
    /// [`Asn1Reader::read_header`] and [`Asn1Reader::read_len`]. Variable
    /// time, for public values only.
    pub fn new(reader: &'a mut Asn1Reader<R>, tag: &[u8]) -> io::Result<Self> {
        let Some((&first, rest)) = tag.split_first().filter(|(first, _)| *first & 0x20 != 0)
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "identifier octets not constructed for an OCTET STRING",
            ));
        };
        let read = reader
            .header_at(0)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        let read = read.as_bytes();
        let constructed = if read == tag {
            true
        } else if read.split_first() == Some((&(first & !0x20), rest)) {
            false
        } else {
            return Err(unexpected_tag());
        };
        reader.len_at(0)?;
        reader.body_at(0)?;
        Ok(if constructed {
            Self {
                reader,
                octets: None,
                segmented: vec![1],
            }
        } else {
            Self {
                reader,
                octets: Some(1),
                segmented: Vec::new(),
            }
        })
    }
}

/// Gives the octets of the contents, the octets of each segment in turn,
/// and 0 once the value has been read to its end. A segment that is not an
/// OCTET STRING is [`Asn1Error::UnexpectedTag`], as
/// `io::ErrorKind::InvalidData`; other errors are those of the reader, after
/// which it fails. Variable time, for public values only.
impl<R: Read> Read for Asn1OctetReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(level) = self.octets {
                let read = self.reader.raw_at(level, buf)?;
                if read > 0 {
                    return Ok(read);
                }
                self.octets = None;
            }
            let Some(&level) = self.segmented.last() else {
                return Ok(0);
            };
            match self.reader.header_at(level)? {
                None => {
                    self.segmented.pop();
                }
                Some(tag) => {
                    let constructed = match tag.as_bytes() {
                        [0x04] => false,
                        [0x24] => true,
                        _ => return Err(unexpected_tag()),
                    };
                    self.reader.len_at(level)?;
                    self.reader.body_at(level)?;
                    if constructed {
                        self.segmented.push(level + 1);
                    } else {
                        self.octets = Some(level + 1);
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
    use crate::io::{Asn1OctetWriter, Asn1Reader, Asn1Writer};
    use crate::{Asn1Integer, DecodingOptions, EncodingOptions};

    // Reads to the end, `chunk` octets at a time
    fn read_all(octets: &mut Asn1OctetReader<'_, &[u8]>, chunk: usize) -> Vec<u8> {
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
    fn a_primitive_value_is_read_whole() {
        let encoding = [0x04, 0x03, b'a', b'b', b'c'];
        let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let mut octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
        assert_eq!(read_all(&mut octets, 2), b"abc");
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
    fn what_the_writer_segments_the_reader_puts_back_together() {
        let content: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        let mut octets = Asn1OctetWriter::new(&mut writer, &[0xA0], vec![0u8; 333]).unwrap();
        octets.write_all(&content).unwrap();
        octets.finish().unwrap();
        let encoding = writer.into_inner();

        let mut reader = Asn1Reader::new(encoding.as_slice(), DecodingOptions::default());
        let mut octets = Asn1OctetReader::new(&mut reader, &[0xA0]).unwrap();
        assert_eq!(read_all(&mut octets, 4096), content);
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
}
