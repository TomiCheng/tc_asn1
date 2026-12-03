use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;

use crate::asn1_error::Asn1Error;
use crate::extensions::Asn1ReaderDecode;
use crate::{Asn1Length, Asn1Reader, Kind};

/// The contents of a BIT STRING, without the unused-bit counts, as one
/// [`Read`]; segments are joined into one run of octets.
///
/// `A` is the [`Asn1Reader`] itself or `&mut Asn1Reader`; `finish` gives it
/// back with the count of unused bits.
pub struct Asn1BitStringReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    reader: A,
    // The constructed form expected; its primitive form is accepted too
    tag: Vec<u8>,
    // Whether init has checked the node
    started: bool,
    // Whether the cursor is inside the contents of a segment
    in_octets: bool,
    // How many levels of segments are still open; 0 means done
    depth: usize,
    // The unused-bit count of the latest segment
    unused: u8,
    // Whether the end has been read
    done: bool,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Asn1BitStringReader<R, A> {
    /// A BIT STRING under its universal tag: [`new`](Self::new) with `23`.
    /// Constant time: reads nothing.
    pub fn with_reader(reader: A) -> Self {
        Self::new(reader, &[0x23])
    }

    /// `tag` is the constructed form; its primitive form is accepted too (an
    /// IMPLICIT tag). Nothing is checked or read until [`init`](Self::init).
    /// Constant time: reads nothing.
    pub fn new(reader: A, tag: &[u8]) -> Self {
        Self {
            reader,
            tag: tag.to_vec(),
            started: false,
            in_octets: false,
            depth: 0,
            unused: 0,
            done: false,
            _read: PhantomData,
        }
    }

    /// Checks the node the reader is at, once `read` has given its `Begin` or
    /// `Primitive`, and reads the count of unused bits of a primitive one.
    /// Called once, before reading. A `tag` that is not constructed, or no
    /// node, is `InvalidInput`; another identifier is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    pub fn init(&mut self) -> io::Result<()> {
        if self.started {
            return Err(misuse("init once, before reading"));
        }
        let (first, rest) = constructed(&self.tag)?;
        let reader = self.reader.borrow_mut();
        reader.usable()?;
        if reader.header().is_empty() {
            return Err(misuse("init only after read gives Begin or Primitive"));
        }
        let read = reader.tag();
        let constructed = if read == self.tag {
            true
        } else if read.split_first() == Some((&(first & !0x20), rest)) {
            false
        } else {
            return reader.guard(Err(Asn1Error::UnexpectedTag.into()));
        };
        self.depth = usize::from(constructed);
        if !constructed {
            let result = self.begin_segment();
            self.reader.borrow_mut().guard(result)?;
        }
        self.started = true;
        Ok(())
    }

    /// The count of unused bits of the last octet, once the end has been read.
    pub fn unused_bits(&self) -> Option<u8> {
        self.done.then_some(self.unused)
    }

    /// Skips what is left of the contents and gives back the reader with the
    /// count of unused bits; the reader is past this value. Before
    /// [`init`](Self::init) it is `InvalidInput`.
    pub fn finish(mut self) -> io::Result<(A, u8)> {
        let mut buffer = [0u8; 1024];
        while self.read(&mut buffer)? > 0 {}
        Ok((self.reader, self.unused))
    }

    // Reads the unused-bit count at the start of a segment
    fn begin_segment(&mut self) -> io::Result<()> {
        // Only the last segment may have unused bits
        if self.unused != 0 {
            return Err(Asn1Error::MalformedValue.into());
        }
        let reader = self.reader.borrow_mut();
        let Some(Asn1Length::Definite(length)) = reader.length() else {
            return Err(Asn1Error::MalformedValue.into());
        };
        let mut count = [0u8; 1];
        if length == 0 || reader.value(&mut count)? == 0 {
            return Err(Asn1Error::MalformedValue.into());
        }
        if count[0] > 7 || (length == 1 && count[0] != 0) {
            return Err(Asn1Error::MalformedValue.into());
        }
        self.unused = count[0];
        self.in_octets = true;
        Ok(())
    }
}

fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Read for Asn1BitStringReader<R, A> {
    /// Before [`init`](Asn1BitStringReader::init) it is `InvalidInput`.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.started {
            return Err(misuse("read after init"));
        }
        if buf.is_empty() || self.done {
            return Ok(0);
        }
        let result = self.read_segments(buf);
        self.reader.borrow_mut().guard(result)
    }
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Asn1BitStringReader<R, A> {
    // The next octets, from the segment the reader is in or the next one
    fn read_segments(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader.borrow().usable()?;
        loop {
            if self.in_octets {
                let read = self.reader.borrow_mut().value(buf)?;
                if read > 0 {
                    return Ok(read);
                }
                self.in_octets = false;
            }
            if self.depth == 0 {
                self.done = true;
                return Ok(0);
            }
            let reader = self.reader.borrow_mut();
            match reader.read()? {
                Some(Kind::End) => self.depth -= 1,
                Some(kind) => match (kind, reader.header().first()) {
                    (Kind::Begin, Some(0x23)) => self.depth += 1,
                    (Kind::Primitive, Some(0x03)) => self.begin_segment()?,
                    _ => return Err(Asn1Error::UnexpectedTag.into()),
                },
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
    }
}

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

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::asn1_error::asn1_result;
    use crate::io::Asn1BitStringWriter;
    use crate::{
        Asn1BitString, Asn1Integer, Asn1Writer, Decode, DecodingOptions, Encode, EncodingOptions,
    };

    fn written(octets: &[u8], unused: u8, size: usize) -> Vec<u8> {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut bits = Asn1BitStringWriter::new(&mut writer, &[0x23], vec![0u8; size]);
        bits.init().unwrap();
        bits.write_all(octets).unwrap();
        bits.finish(unused).unwrap();
        writer.into_inner()
    }

    fn started(encoding: &[u8]) -> Asn1Reader<&[u8]> {
        let mut reader = Asn1Reader::new(encoding, DecodingOptions::default());
        reader.read().unwrap();
        reader
    }

    fn read_back(encoding: &[u8], chunk: usize) -> io::Result<(Vec<u8>, Option<u8>)> {
        let mut reader = started(encoding);
        let mut bits = Asn1BitStringReader::with_reader(&mut reader);
        bits.init()?;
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
        assert!(matches!(
            asn1_result(result),
            Err(Asn1Error::MalformedValue)
        ));
    }

    fn next_integer(reader: &mut Asn1Reader<&[u8]>) -> Asn1Integer {
        Asn1Integer::decode_from_reader(reader).unwrap()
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
        let mut reader = started(&encoding);
        let mut bits = Asn1BitStringReader::with_reader(&mut reader);
        bits.init().unwrap();
        assert_eq!(bits.unused_bits(), None);
        let mut octets = Vec::new();
        bits.read_to_end(&mut octets).unwrap();
        assert_eq!((octets, bits.unused_bits()), (vec![0xFF, 0xC0], Some(6)));
        assert_eq!(next_integer(&mut reader), Asn1Integer::from(5));
    }

    #[test]
    fn inside_a_value_with_segments_inside_segments() {
        let rules = EncodingOptions::BER;
        let mut writer = Asn1Writer::new(Vec::new());
        writer.begin(&[0x30], Asn1Length::Indefinite).unwrap();
        writer.begin(&[0x23], Asn1Length::Indefinite).unwrap();
        Asn1BitString::from_bytes(&[0x11])
            .encode_to_writer(&rules, &mut writer)
            .unwrap();
        writer.begin(&[0x23], Asn1Length::Indefinite).unwrap();
        Asn1BitString::from_bits(&[0x22, 0x30], 12)
            .encode_to_writer(&rules, &mut writer)
            .unwrap();
        writer.end().unwrap();
        writer.end().unwrap();
        Asn1Integer::from(9)
            .encode_to_writer(&rules, &mut writer)
            .unwrap();
        writer.end().unwrap();
        let encoding = writer.into_inner();

        let mut reader = started(&encoding);
        reader.read().unwrap();
        let mut bits = Asn1BitStringReader::with_reader(&mut reader);
        bits.init().unwrap();
        let mut octets = Vec::new();
        bits.read_to_end(&mut octets).unwrap();
        assert_eq!(
            (octets, bits.unused_bits()),
            (vec![0x11, 0x22, 0x30], Some(4))
        );
        assert_eq!(next_integer(&mut reader), Asn1Integer::from(9));
        assert_eq!(reader.read().unwrap(), Some(Kind::End));
        assert_eq!(reader.read().unwrap(), None);
    }

    #[test]
    fn unused_bits_before_the_last_segment_over_7_or_without_octets_are_malformed() {
        // Unused bits in a segment that is not the last
        malformed(read_back(
            &[
                0x23, 0x80, 0x03, 0x02, 0x01, 0xAA, 0x03, 0x02, 0x00, 0xBB, 0x00, 0x00,
            ],
            8,
        ));
        // Over 7
        malformed(read_back(&[0x03, 0x02, 0x08, 0xAA], 8));
        // Unused bits without octets
        malformed(read_back(&[0x03, 0x01, 0x03], 8));
        // Not even the unused-bit count
        malformed(read_back(&[0x23, 0x80, 0x03, 0x00, 0x00, 0x00], 8));
    }

    #[test]
    fn finish_gives_the_count_and_the_reader_back() {
        // A segmented BIT STRING, then INTEGER 5
        let encoding = [
            0x23, 0x80, 0x03, 0x02, 0x00, 0xAA, 0x03, 0x02, 0x04, 0xB0, 0x00, 0x00, 0x02, 0x01,
            0x05,
        ];
        let mut reader = started(&encoding);
        let mut bits = Asn1BitStringReader::with_reader(&mut reader);
        bits.init().unwrap();
        let mut first = [0u8; 1];
        assert_eq!(bits.read(&mut first).unwrap(), 1);
        let (back, unused) = bits.finish().unwrap();
        assert_eq!(unused, 4);
        assert_eq!(next_integer(back), Asn1Integer::from(5));
    }

    #[test]
    fn an_owned_reader_comes_back_from_finish() {
        let encoding = [0x03, 0x02, 0x00, 0xAA, 0x02, 0x01, 0x05];
        let mut bits = Asn1BitStringReader::with_reader(started(&encoding));
        bits.init().unwrap();
        let (mut reader, unused) = bits.finish().unwrap();
        assert_eq!(unused, 0);
        assert_eq!(next_integer(&mut reader), Asn1Integer::from(5));
    }

    #[test]
    fn an_implicit_tag_takes_its_primitive_form_and_refuses_the_universal_one() {
        let mut reader = started(&[0x80, 0x02, 0x00, 0xAA]);
        let mut stream = Asn1BitStringReader::new(&mut reader, &[0xA0]);
        stream.init().unwrap();
        let mut octets = Vec::new();
        stream.read_to_end(&mut octets).unwrap();
        assert_eq!(octets, [0xAA]);

        let mut reader = started(&[0x03, 0x02, 0x00, 0xAA]);
        let error = Asn1BitStringReader::new(&mut reader, &[0xA0])
            .init()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn new_reads_nothing_and_reading_waits_for_init() {
        let encoding = written(&[0xAA], 0, 4);
        let mut reader = started(&encoding);
        let mut bits = Asn1BitStringReader::with_reader(&mut reader);
        let error = bits.read(&mut [0u8; 1]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        bits.init().unwrap();
        let error = bits.init().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let (_, unused) = bits.finish().unwrap();
        assert_eq!(unused, 0);

        let mut reader = started(&encoding);
        let error = Asn1BitStringReader::with_reader(&mut reader)
            .finish()
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
