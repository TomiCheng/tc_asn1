use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;

use crate::asn1_error::Asn1Error;
use crate::extensions::Asn1ReaderDecode;
use crate::{Asn1Reader, Kind, tag};

/// The contents of an OCTET STRING as one [`Read`]: segments (the
/// constructed form) are joined into one run of octets.
///
/// `new` only takes its arguments; [`init`](Self::init) checks the node the
/// reader is at, and reading starts after it. `A` is the [`Asn1Reader`]
/// itself or `&mut Asn1Reader`; `finish` gives it back.
pub struct Asn1OctetReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    reader: A,
    // The constructed form expected; its primitive form is accepted too
    tag: Vec<u8>,
    // Whether init has checked the node
    started: bool,
    // Whether the cursor is inside the contents of a primitive segment
    in_octets: bool,
    // How many levels of segments are still open; 0 means done
    depth: usize,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Asn1OctetReader<R, A> {
    /// An OCTET STRING under its universal tag: [`new`](Self::new) with
    /// `24`. Constant time: reads nothing.
    pub fn with_reader(reader: A) -> Self {
        Self::new(reader, tag::CONSTRUCTED_OCTET_STRING)
    }

    /// `tag` is the constructed form; its primitive form is accepted too (an
    /// IMPLICIT tag). Nothing is checked or read until
    /// [`init`](Self::init). Constant time: reads nothing.
    pub fn new(reader: A, tag: &[u8]) -> Self {
        Self {
            reader,
            tag: tag.to_vec(),
            started: false,
            in_octets: false,
            depth: 0,
            _read: PhantomData,
        }
    }

    /// Checks the node the reader is at, once `read` has given its `Begin` or
    /// `Primitive`. Called once, before reading. A `tag` that is not
    /// constructed, or no node, is `InvalidInput`; another identifier is
    /// `UnexpectedTag`. Variable time: branches only on the encoding
    /// structure.
    pub fn init(&mut self) -> io::Result<()> {
        if self.started {
            return Err(misuse("init once, before reading"));
        }
        let Some((&first, rest)) = self
            .tag
            .split_first()
            .filter(|(first, _)| *first & 0x20 != 0)
        else {
            return Err(misuse(
                "identifier octets not constructed for an OCTET STRING",
            ));
        };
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
        self.started = true;
        self.in_octets = !constructed;
        self.depth = usize::from(constructed);
        Ok(())
    }

    /// Skips what is left of the contents and gives back the reader; the reader
    /// is past this value. Before [`init`](Self::init) it is `InvalidInput`.
    pub fn finish(mut self) -> io::Result<A> {
        let mut buffer = [0u8; 1024];
        while self.read(&mut buffer)? > 0 {}
        Ok(self.reader)
    }
}

fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Read for Asn1OctetReader<R, A> {
    /// Before [`init`](Asn1OctetReader::init) it is `InvalidInput`.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.started {
            return Err(misuse("read after init"));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let result = self.read_segments(buf);
        self.reader.borrow_mut().guard(result)
    }
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Asn1OctetReader<R, A> {
    // The next octets, from the segment the reader is in or the next one
    fn read_segments(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let reader = self.reader.borrow_mut();
        reader.usable()?;
        loop {
            if self.in_octets {
                let read = reader.value(buf)?;
                if read > 0 {
                    return Ok(read);
                }
                self.in_octets = false;
            }
            if self.depth == 0 {
                return Ok(0);
            }
            match reader.read()? {
                Some(Kind::End) => self.depth -= 1,
                Some(kind) => match (kind, reader.header().first()) {
                    (Kind::Begin, Some(0x24)) => self.depth += 1,
                    (Kind::Primitive, Some(0x04)) => self.in_octets = true,
                    _ => return Err(Asn1Error::UnexpectedTag.into()),
                },
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Asn1Constructed, Asn1Integer, Asn1OctetString, Decode, DecodingOptions, Encode,
        EncodingOptions,
    };

    fn started(encoding: &[u8]) -> Asn1Reader<&[u8]> {
        let mut reader = Asn1Reader::new(encoding, DecodingOptions::default());
        reader.read().unwrap();
        reader
    }

    fn read_all<R: Read>(octets: &mut R, chunk: usize) -> Vec<u8> {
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

    fn next_integer(reader: &mut Asn1Reader<&[u8]>) -> Asn1Integer {
        Asn1Integer::decode_from_reader(reader).unwrap()
    }

    #[test]
    fn a_primitive_value_is_read_whole_and_the_reader_goes_on() {
        let encoding = [0x04, 0x03, b'a', b'b', b'c', 0x02, 0x01, 0x05];
        let mut reader = started(&encoding);
        let mut octets = Asn1OctetReader::with_reader(&mut reader);
        octets.init().unwrap();
        assert_eq!(read_all(&mut octets, 2), b"abc");
        assert_eq!(next_integer(&mut reader), Asn1Integer::from(5));
    }

    #[test]
    fn segments_inside_segments_read_as_one_stream_and_the_reader_goes_on() {
        let encoding = [
            0x24, 0x80, // segmented
            0x04, 0x02, b'a', b'b', //
            0x24, 0x06, 0x04, 0x01, b'c', 0x04, 0x01, b'd', // inner segments, definite
            0x04, 0x00, // an empty segment
            0x24, 0x80, 0x04, 0x01, b'e', 0x00, 0x00, // inner segments, indefinite
            0x00, 0x00, //
            0x02, 0x01, 0x05, // the next value
        ];
        let mut reader = started(&encoding);
        let mut octets = Asn1OctetReader::with_reader(&mut reader);
        octets.init().unwrap();
        assert_eq!(read_all(&mut octets, 1), b"abcde");
        assert_eq!(next_integer(&mut reader), Asn1Integer::from(5));
    }

    #[test]
    fn a_cer_segmented_string_is_put_back_together() {
        let content: Vec<u8> = (0..2500u32).map(|i| i as u8).collect();
        let segments = content
            .chunks(1000)
            .map(Asn1OctetString::new)
            .collect::<Vec<_>>();
        let encoding = Asn1Constructed::new(&[0xA0], segments)
            .encode_to_vec(&EncodingOptions::CER)
            .unwrap();
        let mut reader = started(&encoding);
        let mut octets = Asn1OctetReader::new(&mut reader, &[0xA0]);
        octets.init().unwrap();
        assert_eq!(read_all(&mut octets, 4096), content);
        assert_eq!(reader.read().unwrap(), None);
    }

    #[test]
    fn an_implicit_tag_takes_its_primitive_form_and_refuses_the_universal_one() {
        let encoding = [0x80, 0x02, b'h', b'i'];
        let mut reader = started(&encoding);
        let mut octets = Asn1OctetReader::new(&mut reader, &[0xA0]);
        octets.init().unwrap();
        assert_eq!(read_all(&mut octets, 8), b"hi");

        let encoding = [0x04, 0x02, b'h', b'i'];
        let mut reader = started(&encoding);
        let error = Asn1OctetReader::new(&mut reader, &[0xA0])
            .init()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_segment_that_is_not_an_octet_string_is_refused() {
        let encoding = [0x24, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00];
        let mut reader = started(&encoding);
        let mut octets = Asn1OctetReader::with_reader(&mut reader);
        octets.init().unwrap();
        let error = octets.read(&mut [0u8; 8]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn after_a_refused_segment_the_octets_and_the_reader_underneath_fail() {
        let encoding = [0x24, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00];
        let mut reader = started(&encoding);
        let mut octets = Asn1OctetReader::with_reader(&mut reader);
        octets.init().unwrap();
        assert!(octets.read(&mut [0u8; 8]).is_err());
        let error = octets.read(&mut [0u8; 8]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(octets.finish().err().unwrap().kind(), io::ErrorKind::Other);
        assert_eq!(reader.read().unwrap_err().kind(), io::ErrorKind::Other);
    }

    #[test]
    fn a_primitive_tag_or_no_node_is_misuse() {
        let encoding = [0x04, 0x00];
        let mut reader = started(&encoding);
        let error = Asn1OctetReader::new(&mut reader, &[0x04])
            .init()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        let mut fresh = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let error = Asn1OctetReader::with_reader(&mut fresh).init().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn contents_cut_short_are_an_unexpected_end() {
        let encoding = [0x24, 0x80, 0x04, 0x05, b'a', b'b'];
        let mut reader = started(&encoding);
        let mut octets = Asn1OctetReader::with_reader(&mut reader);
        octets.init().unwrap();
        let mut contents = Vec::new();
        let error = io::copy(&mut octets, &mut contents).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn finish_skips_what_is_left_and_gives_the_borrowed_reader_back() {
        let encoding = [
            0x24, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c', 0x00, 0x00, 0x02, 0x01, 0x05,
        ];
        let mut reader = started(&encoding);
        let mut octets = Asn1OctetReader::with_reader(&mut reader);
        octets.init().unwrap();
        let mut first = [0u8; 1];
        assert_eq!(octets.read(&mut first).unwrap(), 1);
        let back = octets.finish().unwrap();
        assert_eq!(next_integer(back), Asn1Integer::from(5));
    }

    #[test]
    fn an_owned_reader_comes_back_from_finish() {
        let encoding = [0x04, 0x02, b'h', b'i', 0x02, 0x01, 0x05];
        let mut octets = Asn1OctetReader::with_reader(started(&encoding));
        octets.init().unwrap();
        assert_eq!(read_all(&mut octets, 8), b"hi");
        let mut reader = octets.finish().unwrap();
        assert_eq!(next_integer(&mut reader), Asn1Integer::from(5));
    }

    #[test]
    fn finish_reports_contents_cut_short() {
        let encoding = [0x24, 0x80, 0x04, 0x05, b'a', b'b'];
        let mut reader = started(&encoding);
        let mut octets = Asn1OctetReader::with_reader(&mut reader);
        octets.init().unwrap();
        let error = octets.finish().err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn new_reads_nothing_and_reading_waits_for_init() {
        let encoding = [0x04, 0x02, b'h', b'i'];
        let mut reader = started(&encoding);
        let mut octets = Asn1OctetReader::with_reader(&mut reader);
        let error = octets.read(&mut [0u8; 8]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        octets.init().unwrap();
        assert_eq!(
            octets.init().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(read_all(&mut octets, 8), b"hi");
    }
}
