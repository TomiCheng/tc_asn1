//! A BIT STRING read as one stream, whether primitive or segmented.

use std::io::{self, Read};

#[cfg(doc)]
use super::Asn1Reader;
use super::{Asn1Length, Asn1Read, Asn1Tag};
use crate::Asn1Error;

/// Reads the octets of the bits of one BIT STRING as a single stream through
/// `std::io::Read`, whether it is primitive or in the segmented form BER
/// allows, with segments inside segments, as Bouncy Castle's
/// `ConstructedBitStream` does: the identifier, length and end-of-contents
/// octets of the segments are taken out, and so is the count of unused bits
/// that starts each segment. [`unused_bits`](Self::unused_bits) gives the
/// count of the last octet once the value is read to its end.
///
/// Every segment but the last must count no unused bits, a count is at most
/// 7, and a segment of no octets counts none; otherwise it is
/// [`Asn1Error::MalformedValue`], as `io::ErrorKind::InvalidData`.
///
/// It reads through the steps of any [`Asn1Read`], such as an
/// [`Asn1Reader`], at the level its cursor is at; once
/// [`read`](Read::read) gives 0, the cursor is at the level of the BIT STRING
/// again. Reading is variable time, for public values only.
///
/// Available with the `std` feature.
///
/// ```
/// use std::io::Read;
///
/// use tc_asn1::DecodingOptions;
/// use tc_asn1::io::{Asn1BitStringReader, Asn1Reader};
///
/// // BIT STRING, segmented: AB CD, then E0 with 5 unused bits
/// let encoding = [
///     0x23, 0x80,
///     0x03, 0x03, 0x00, 0xAB, 0xCD,
///     0x03, 0x02, 0x05, 0xE0,
///     0x00, 0x00,
/// ];
/// let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
/// let mut bits = Asn1BitStringReader::with_reader(&mut reader)?;
/// let mut octets = Vec::new();
/// bits.read_to_end(&mut octets)?;
/// assert_eq!(octets, [0xAB, 0xCD, 0xE0]);
/// assert_eq!(bits.unused_bits(), Some(5));
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Asn1BitStringReader<'a, T: Asn1Read> {
    reader: &'a mut T,
    // Whether the cursor is in the octets of a primitive value to read
    in_octets: bool,
    // The segmented values the cursor is inside: 0 once the value is read
    depth: usize,
    // The count of unused bits of the last segment begun
    unused: u8,
    // Whether the value has been read to its end
    done: bool,
}

impl<'a, T: Asn1Read> Asn1BitStringReader<'a, T> {
    /// [`new`](Self::new) for a BIT STRING, `03` or `23`. Variable time, for
    /// public values only.
    pub fn with_reader(reader: &'a mut T) -> io::Result<Self> {
        Self::new(reader, &[0x23])
    }

    /// Reads the identifier and length octets of the next value of
    /// `reader`, which must be `tag`, constructed, for a segmented value, or
    /// `tag` without its constructed bit for a primitive one: `23` takes a
    /// BIT STRING, `03` or `23`. For a primitive value, its count of unused
    /// bits is read too. The segments inside are universal BIT STRINGs, `03`
    /// or `23`, whatever `tag` is.
    ///
    /// A `tag` that is not constructed is `io::ErrorKind::InvalidInput`,
    /// with nothing read. No value left is `io::ErrorKind::UnexpectedEof`;
    /// another tag is [`Asn1Error::UnexpectedTag`] and a malformed count
    /// [`Asn1Error::MalformedValue`], as `io::ErrorKind::InvalidData`. Other
    /// errors are those of [`Asn1Read::read_header`] and
    /// [`Asn1Read::read_len`]. Variable time, for public values only.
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
            return Err(invalid(Asn1Error::UnexpectedTag));
        };
        let length = reader.read_len()?;
        let mut bits = Self {
            reader,
            in_octets: false,
            depth: usize::from(constructed),
            unused: 0,
            done: false,
        };
        if !constructed {
            bits.begin_segment(length)?;
        }
        Ok(bits)
    }

    /// The count of unused bits in the last octet, once
    /// [`read`](Read::read) has given 0; `None` before. Constant time.
    pub fn unused_bits(&self) -> Option<u8> {
        self.done.then_some(self.unused)
    }

    /// Reads what is left of the bits, discarding them, and gives the reader
    /// back with its cursor at the level of the BIT STRING again, with the
    /// count of unused bits of the last octet. Errors of the input are those
    /// of [`read`](Read::read). Dropped without `finish` before its end, it
    /// leaves the cursor inside the BIT STRING. Variable time, for public
    /// values only.
    pub fn finish(mut self) -> io::Result<(&'a mut T, u8)> {
        let mut buffer = [0u8; 1024];
        while self.read(&mut buffer)? > 0 {}
        Ok((self.reader, self.unused))
    }

    // Reads the count of unused bits that starts a segment of `length`
    fn begin_segment(&mut self, length: Asn1Length) -> io::Result<()> {
        // Only the last segment may count unused bits
        if self.unused != 0 {
            return Err(invalid(Asn1Error::MalformedValue));
        }
        let Asn1Length::Definite(length) = length else {
            return Err(invalid(Asn1Error::MalformedValue));
        };
        let mut count = [0u8; 1];
        if length == 0 || self.reader.read_body(&mut count)? == 0 {
            return Err(invalid(Asn1Error::MalformedValue));
        }
        if count[0] > 7 || (length == 1 && count[0] != 0) {
            return Err(invalid(Asn1Error::MalformedValue));
        }
        self.unused = count[0];
        self.in_octets = true;
        Ok(())
    }
}

/// Gives the octets of the bits, those of each segment in turn, and 0 once
/// the value has been read to its end. A segment that is not a BIT STRING is
/// [`Asn1Error::UnexpectedTag`], and a malformed count of unused bits
/// [`Asn1Error::MalformedValue`], as `io::ErrorKind::InvalidData`; other
/// errors are those of the reader. Variable time, for public values only.
impl<T: Asn1Read> Read for Asn1BitStringReader<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.done {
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
                self.done = true;
                return Ok(0);
            }
            match self.reader.read_header()? {
                None => self.depth -= 1,
                Some(tag) => {
                    let constructed = match tag.as_bytes() {
                        [0x03] => false,
                        [0x23] => true,
                        _ => return Err(invalid(Asn1Error::UnexpectedTag)),
                    };
                    let length = self.reader.read_len()?;
                    if constructed {
                        self.depth += 1;
                    } else {
                        self.begin_segment(length)?;
                    }
                }
            }
        }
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
                "identifier octets not constructed for a BIT STRING",
            )
        })
}

fn invalid(error: Asn1Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use std::io::{self, Read, Write};

    use super::Asn1BitStringReader;
    use crate::io::{Asn1BitStringWriter, Asn1Length, Asn1Read, Asn1Reader, Asn1Write, Asn1Writer};
    use crate::{Asn1Error, Asn1Integer, DecodingOptions, EncodingOptions};

    // Writes `octets` with `unused` bits through a buffer of `size` octets
    fn written(octets: &[u8], unused: u8, size: usize) -> Vec<u8> {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        let mut bits = Asn1BitStringWriter::new(&mut writer, &[0x23], vec![0u8; size]).unwrap();
        bits.write_all(octets).unwrap();
        bits.finish(unused).unwrap();
        writer.into_inner()
    }

    // Reads a BIT STRING back, `chunk` octets at a time
    fn read_back(encoding: &[u8], chunk: usize) -> io::Result<(Vec<u8>, Option<u8>)> {
        let mut reader = Asn1Reader::new(encoding, DecodingOptions::default());
        let mut bits = Asn1BitStringReader::with_reader(&mut reader)?;
        let mut octets = Vec::new();
        let mut buffer = vec![0u8; chunk];
        loop {
            let read = bits.read(&mut buffer)?;
            if read == 0 {
                return Ok((octets, bits.unused_bits()));
            }
            octets.extend_from_slice(&buffer[..read]);
        }
    }

    fn malformed(result: io::Result<(Vec<u8>, Option<u8>)>) {
        let error = result.unwrap_err();
        assert_eq!(
            error.get_ref().and_then(|e| e.downcast_ref::<Asn1Error>()),
            Some(&Asn1Error::MalformedValue)
        );
    }

    #[test]
    fn what_the_writer_segments_the_reader_puts_back_with_its_unused_bits() {
        let octets: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        for (size, unused) in [(1, 0), (7, 3), (1000, 7), (4999, 1), (5000, 2), (6000, 0)] {
            let encoding = written(&octets, unused, size);
            for chunk in [1, 13, 4096] {
                assert_eq!(
                    read_back(&encoding, chunk).unwrap(),
                    (octets.clone(), Some(unused)),
                    "buffer {size}, chunk {chunk}"
                );
            }
        }
    }

    #[test]
    fn the_last_segment_carries_the_count_and_is_never_empty() {
        assert_eq!(
            written(&[0xAB, 0xCD], 4, 2),
            [0x23, 0x80, 0x03, 0x03, 0x04, 0xAB, 0xCD, 0x00, 0x00]
        );
        assert_eq!(
            written(&[0xAB, 0xCD, 0xEF], 1, 2),
            [
                0x23, 0x80, 0x03, 0x03, 0x00, 0xAB, 0xCD, 0x03, 0x02, 0x01, 0xEF, 0x00, 0x00
            ]
        );
        assert_eq!(written(&[], 0, 2), [0x23, 0x80, 0x00, 0x00]);
        assert_eq!(
            read_back(&written(&[], 0, 2), 8).unwrap(),
            (vec![], Some(0))
        );
    }

    #[test]
    fn a_primitive_value_is_read_whole_and_the_reader_goes_on() {
        let encoding = [0x03, 0x03, 0x06, 0xFF, 0xC0, 0x02, 0x01, 0x05];
        let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let mut bits = Asn1BitStringReader::with_reader(&mut reader).unwrap();
        assert_eq!(bits.unused_bits(), None);
        let mut octets = Vec::new();
        bits.read_to_end(&mut octets).unwrap();
        assert_eq!((octets, bits.unused_bits()), (vec![0xFF, 0xC0], Some(6)));
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(5))
        );
    }

    #[test]
    fn inside_a_value_with_segments_inside_segments() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        writer.write_header(&[0x30]).unwrap();
        writer.write_len(Asn1Length::Indefinite).unwrap();
        writer.write_header(&[0x23]).unwrap();
        writer.write_len(Asn1Length::Indefinite).unwrap();
        writer
            .write_value(&crate::Asn1BitString::from_bytes(&[0x11]))
            .unwrap();
        writer.write_header(&[0x23]).unwrap();
        writer.write_len(Asn1Length::Indefinite).unwrap();
        writer
            .write_value(&crate::Asn1BitString::from_bits(&[0x22, 0x30], 12))
            .unwrap();
        writer.write_foot().unwrap();
        writer.write_foot().unwrap();
        writer.write_value(&Asn1Integer::from(9)).unwrap();
        writer.write_foot().unwrap();
        let encoding = writer.into_inner();

        let mut reader = Asn1Reader::new(encoding.as_slice(), DecodingOptions::default());
        reader.read_header().unwrap();
        reader.read_len().unwrap();
        let mut bits = Asn1BitStringReader::with_reader(&mut reader).unwrap();
        let mut octets = Vec::new();
        bits.read_to_end(&mut octets).unwrap();
        assert_eq!(
            (octets, bits.unused_bits()),
            (vec![0x11, 0x22, 0x30], Some(4))
        );
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(9))
        );
        assert!(reader.read_header().unwrap().is_none());
    }

    #[test]
    fn unused_bits_before_the_last_segment_over_7_or_without_octets_are_malformed() {
        // A segment before the last counts unused bits
        malformed(read_back(
            &[
                0x23, 0x80, 0x03, 0x02, 0x01, 0xAA, 0x03, 0x02, 0x00, 0xBB, 0x00, 0x00,
            ],
            8,
        ));
        // A count over 7
        malformed(read_back(&[0x03, 0x02, 0x08, 0xAA], 8));
        // A count with no octets
        malformed(read_back(&[0x03, 0x01, 0x03], 8));
        // No count at all
        malformed(read_back(&[0x23, 0x80, 0x03, 0x00, 0x00, 0x00], 8));
    }

    #[test]
    fn the_writer_refuses_the_canonical_rules_and_a_count_it_cannot_carry() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::DER);
        let error = Asn1BitStringWriter::with_writer(&mut writer).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        let bits = Asn1BitStringWriter::with_writer(&mut writer).unwrap();
        assert_eq!(
            bits.finish(1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        let mut bits = Asn1BitStringWriter::with_writer(&mut writer).unwrap();
        bits.write_all(&[0xFF]).unwrap();
        assert_eq!(
            bits.finish(8).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn with_header_and_finish_give_the_count_and_the_reader_back() {
        // BIT STRING, segmented, then INTEGER 5
        let encoding = [
            0x23, 0x80, 0x03, 0x02, 0x00, 0xAA, 0x03, 0x02, 0x04, 0xB0, 0x00, 0x00, 0x02, 0x01,
            0x05,
        ];
        let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let tag = reader.read_header().unwrap().unwrap();
        let mut bits = Asn1BitStringReader::with_header(&mut reader, &tag, &[0x23]).unwrap();
        let mut first = [0u8; 1];
        assert_eq!(bits.read(&mut first).unwrap(), 1);
        let (reader, unused) = bits.finish().unwrap();
        assert_eq!(unused, 4);
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(5))
        );
    }
}
