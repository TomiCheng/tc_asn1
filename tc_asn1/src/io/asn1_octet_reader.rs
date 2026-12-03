use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;

use crate::asn1_error::Asn1Error;
use crate::decoding::tag_len;
use crate::{Asn1Reader, Kind};

/// The contents of an OCTET STRING as one [`Read`]: segments (the
/// constructed form) are joined into one run of octets.
///
/// `A` is the [`Asn1Reader`] itself or `&mut Asn1Reader`; `finish` gives it back.
pub struct Asn1OctetReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    reader: A,
    // Whether the cursor is inside the contents of a primitive segment
    in_octets: bool,
    // How many levels of segments are still open; 0 means done
    depth: usize,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Asn1OctetReader<R, A> {
    /// Called once `read` has given `Begin` or `Primitive`, tagged OCTET STRING.
    pub fn with_reader(reader: A) -> io::Result<Self> {
        Self::new(reader, &[0x24])
    }

    /// `tag` is the constructed form; its primitive form is accepted too (an
    /// IMPLICIT tag).
    pub fn new(mut reader: A, tag: &[u8]) -> io::Result<Self> {
        let (first, rest) = constructed(tag)?;
        let current = reader.borrow_mut();
        let header = current.header();
        if header.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "new only after read gives Begin or Primitive",
            ));
        }
        let read = &header[..tag_len(header)];
        let constructed = if read == tag {
            true
        } else if read.split_first() == Some((&(first & !0x20), rest)) {
            false
        } else {
            return Err(Asn1Error::UnexpectedTag.into());
        };
        Ok(Self {
            reader,
            in_octets: !constructed,
            depth: usize::from(constructed),
            _read: PhantomData,
        })
    }

    /// Skips what is left of the contents and gives back the reader; the reader
    /// is past this value.
    pub fn finish(mut self) -> io::Result<A> {
        let mut buffer = [0u8; 1024];
        while self.read(&mut buffer)? > 0 {}
        Ok(self.reader)
    }
}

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

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Read for Asn1OctetReader<R, A> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let reader = self.reader.borrow_mut();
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
        let mut octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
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
        let mut octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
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
        let mut octets = Asn1OctetReader::new(&mut reader, &[0xA0]).unwrap();
        assert_eq!(read_all(&mut octets, 4096), content);
        assert_eq!(reader.read().unwrap(), None);
    }

    #[test]
    fn an_implicit_tag_takes_its_primitive_form_and_refuses_the_universal_one() {
        let encoding = [0x80, 0x02, b'h', b'i'];
        let mut reader = started(&encoding);
        let mut octets = Asn1OctetReader::new(&mut reader, &[0xA0]).unwrap();
        assert_eq!(read_all(&mut octets, 8), b"hi");

        let encoding = [0x04, 0x02, b'h', b'i'];
        let mut reader = started(&encoding);
        let error = Asn1OctetReader::new(&mut reader, &[0xA0]).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_segment_that_is_not_an_octet_string_is_refused() {
        let encoding = [0x24, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00];
        let mut reader = started(&encoding);
        let mut octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
        let error = octets.read(&mut [0u8; 8]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_primitive_tag_or_no_node_is_misuse() {
        let encoding = [0x04, 0x00];
        let mut reader = started(&encoding);
        let error = Asn1OctetReader::new(&mut reader, &[0x04]).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        let mut fresh = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let error = Asn1OctetReader::with_reader(&mut fresh).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn contents_cut_short_are_an_unexpected_end() {
        let encoding = [0x24, 0x80, 0x04, 0x05, b'a', b'b'];
        let mut reader = started(&encoding);
        let mut octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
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
        let mut octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
        let mut first = [0u8; 1];
        assert_eq!(octets.read(&mut first).unwrap(), 1);
        let back = octets.finish().unwrap();
        assert_eq!(next_integer(back), Asn1Integer::from(5));
    }

    #[test]
    fn an_owned_reader_comes_back_from_finish() {
        let encoding = [0x04, 0x02, b'h', b'i', 0x02, 0x01, 0x05];
        let mut octets = Asn1OctetReader::with_reader(started(&encoding)).unwrap();
        assert_eq!(read_all(&mut octets, 8), b"hi");
        let mut reader = octets.finish().unwrap();
        assert_eq!(next_integer(&mut reader), Asn1Integer::from(5));
    }

    #[test]
    fn finish_reports_contents_cut_short() {
        let encoding = [0x24, 0x80, 0x04, 0x05, b'a', b'b'];
        let mut reader = started(&encoding);
        let octets = Asn1OctetReader::with_reader(&mut reader).unwrap();
        let error = octets.finish().err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
