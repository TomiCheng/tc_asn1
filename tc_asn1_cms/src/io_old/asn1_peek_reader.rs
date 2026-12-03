use std::io;

use tc_asn1::io::{Asn1Length, Asn1Read, Asn1Tag};
use tc_asn1::{Decode, DecodingOptions};

use super::Asn1PeekRead;

pub struct Asn1PeekReader<T: Asn1Read> {
    reader: T,
    peeked: Option<Option<Asn1Tag>>,
}

impl<T: Asn1Read> Asn1PeekReader<T> {
    pub fn new(reader: T) -> Self {
        Self {
            reader,
            peeked: None,
        }
    }

    pub fn into_inner(self) -> T {
        self.reader
    }

    fn no_peek(&self, message: &'static str) -> io::Result<()> {
        if self.peeked.is_some() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, message));
        }
        Ok(())
    }
}

impl<T: Asn1Read> Asn1PeekRead for Asn1PeekReader<T> {
    fn peek_header(&mut self) -> io::Result<Option<&Asn1Tag>> {
        if self.peeked.is_none() {
            self.peeked = Some(self.reader.read_header()?);
        }
        Ok(self.peeked.as_ref().and_then(Option::as_ref))
    }
}

impl<T: Asn1Read> Asn1Read for Asn1PeekReader<T> {
    fn options(&self) -> &DecodingOptions {
        self.reader.options()
    }

    fn read_header(&mut self) -> io::Result<Option<Asn1Tag>> {
        match self.peeked.take() {
            Some(peeked) => Ok(peeked),
            None => self.reader.read_header(),
        }
    }

    fn read_len(&mut self) -> io::Result<Asn1Length> {
        self.no_peek("read_len right after read_header, not after peek_header")?;
        self.reader.read_len()
    }

    fn read_body(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.no_peek("read_body with a header peeked")?;
        self.reader.read_body(buf)
    }

    fn read_value<V: Decode>(&mut self) -> io::Result<Option<V>> {
        match self.peeked.take() {
            Some(Some(tag)) => self.reader.read_value_with_header(&tag).map(Some),
            Some(None) => Ok(None),
            None => self.reader.read_value(),
        }
    }

    fn read_value_with_header<V: Decode>(&mut self, tag: &Asn1Tag) -> io::Result<V> {
        self.no_peek("read_value_with_header right after read_header, not after peek_header")?;
        self.reader.read_value_with_header(tag)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read};
    use std::vec::Vec;

    use tc_asn1::io::{Asn1OctetReader, Asn1Read, Asn1Reader};
    use tc_asn1::{Asn1Integer, DecodingOptions};

    use super::{Asn1PeekRead, Asn1PeekReader};

    fn open(input: &[u8]) -> Asn1PeekReader<Asn1Reader<&[u8]>> {
        Asn1PeekReader::new(Asn1Reader::new(input, DecodingOptions::default()))
    }

    fn integer_in_sequence(reader: &mut impl Asn1Read) -> io::Result<Asn1Integer> {
        let tag = reader.read_header()?.ok_or(io::ErrorKind::UnexpectedEof)?;
        assert_eq!(tag.as_bytes(), [0x30]);
        reader.read_len()?;
        let value = reader.read_value()?.ok_or(io::ErrorKind::UnexpectedEof)?;
        assert_eq!(reader.read_header()?, None);
        Ok(value)
    }

    #[test]
    fn a_path_chosen_by_a_peeked_header_reads_the_whole_value_from_its_header() {
        let mut reader = open(&[0x30, 0x03, 0x02, 0x01, 0x05]);
        assert_eq!(reader.peek_header().unwrap().unwrap().as_bytes(), [0x30]);
        assert_eq!(
            integer_in_sequence(&mut reader).unwrap(),
            Asn1Integer::from(5)
        );
        assert_eq!(reader.read_header().unwrap(), None);
    }

    #[test]
    fn peeking_again_gives_the_same_header_without_reading_on() {
        let mut reader = open(&[0x02, 0x01, 0x05, 0x02, 0x01, 0x06]);
        assert_eq!(reader.peek_header().unwrap().unwrap().as_bytes(), [0x02]);
        assert_eq!(reader.peek_header().unwrap().unwrap().as_bytes(), [0x02]);
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(5))
        );
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(6))
        );
    }

    #[test]
    fn a_peeked_end_of_level_is_given_by_the_next_read() {
        let mut reader = open(&[0x30, 0x03, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06]);
        reader.read_header().unwrap();
        reader.read_len().unwrap();
        reader.read_value::<Asn1Integer>().unwrap();
        assert_eq!(reader.peek_header().unwrap(), None);
        assert_eq!(reader.read_value::<Asn1Integer>().unwrap(), None);
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(6))
        );
    }

    #[test]
    fn a_stream_reader_goes_on_from_a_peeked_header() {
        let mut reader = open(&[0x24, 0x80, 0x04, 0x01, b'a', 0x04, 0x01, b'b', 0x00, 0x00]);
        assert_eq!(reader.peek_header().unwrap().unwrap().as_bytes(), [0x24]);
        let mut octets = Asn1OctetReader::new(&mut reader, &[0x24]).unwrap();
        let mut read = Vec::new();
        octets.read_to_end(&mut read).unwrap();
        assert_eq!(read, b"ab");
    }

    #[test]
    fn a_length_read_over_a_peeked_header_is_refused() {
        let mut reader = open(&[0x30, 0x03, 0x02, 0x01, 0x05]);
        reader.peek_header().unwrap();
        assert_eq!(
            reader.read_len().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            integer_in_sequence(&mut reader).unwrap(),
            Asn1Integer::from(5)
        );
    }
}
