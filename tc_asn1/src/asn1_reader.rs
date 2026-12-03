use std::io::{self, Read};

use crate::{Asn1Class, Asn1Length, DecodingOptions, Kind};

const MAX_TAG_LEN: usize = 6;

#[derive(Clone, Copy)]
struct Level {
    end: Option<u64>,
    limit: u64,
    children: usize,
}

pub struct Asn1Reader<R: Read> {
    inner: R,
    options: DecodingOptions,
    header: Vec<u8>,
    length: Option<Asn1Length>,
    levels: Vec<Level>,
    position: u64,
    pending: u64,
}

impl<R: Read> Asn1Reader<R> {
    pub fn new(inner: R, options: DecodingOptions) -> Self {
        Self {
            inner,
            options,
            header: Vec::new(),
            length: None,
            levels: Vec::new(),
            position: 0,
            pending: 0,
        }
    }

    pub fn into_inner(self) -> R {
        self.inner
    }

    pub(crate) fn options(&self) -> &DecodingOptions {
        &self.options
    }

    pub fn header(&self) -> &[u8] {
        &self.header
    }

    pub fn kind(&self) -> Option<Kind> {
        self.header.first().map(|&first| {
            if first & 0x20 != 0 {
                Kind::Begin
            } else {
                Kind::Primitive
            }
        })
    }

    pub fn class(&self) -> Option<Asn1Class> {
        self.header.first().map(|&first| Asn1Class::of(first))
    }

    pub fn length(&self) -> Option<Asn1Length> {
        self.length
    }

    pub fn value(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.header.first().is_some_and(|first| first & 0x20 == 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "value only after read gives Primitive",
            ));
        }
        let max = buf
            .len()
            .min(usize::try_from(self.pending).unwrap_or(usize::MAX));
        if max == 0 {
            return Ok(0);
        }
        let count = loop {
            match self.inner.read(&mut buf[..max]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(count) => break count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        };
        self.pending -= count as u64;
        self.position += count as u64;
        Ok(count)
    }

    pub fn read(&mut self) -> io::Result<Option<Kind>> {
        let result = self.read_node();
        if result.is_err() {
            self.header.clear();
            self.length = None;
        }
        result
    }

    pub fn skip(&mut self) -> io::Result<()> {
        let result = self.skip_node();
        self.header.clear();
        self.length = None;
        result
    }

    fn skip_node(&mut self) -> io::Result<()> {
        match self.kind() {
            None => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "skip only after read gives Begin or Primitive",
            )),
            Some(Kind::Primitive) => self.skip_pending(),
            Some(_) => {
                let target = self.levels.len() - 1;
                while self.levels.len() > target {
                    if let Some(Level { end: Some(end), .. }) = self.levels.last().copied() {
                        self.pending = end - self.position;
                        self.skip_pending()?;
                        self.levels.pop();
                    } else {
                        self.read_node()?;
                    }
                }
                Ok(())
            }
        }
    }

    fn read_node(&mut self) -> io::Result<Option<Kind>> {
        self.header.clear();
        self.length = None;
        self.skip_pending()?;
        if let Some(Level { end: Some(end), .. }) = self.levels.last().copied() {
            if self.position == end {
                self.levels.pop();
                return Ok(Some(Kind::End));
            }
        }
        let first = if self.levels.is_empty() {
            match self.read_first()? {
                Some(first) => first,
                None => return Ok(None),
            }
        } else {
            self.read_byte()?
        };
        self.read_tag(first)?;
        let len = self.read_len()?;

        if self.header == [0x00, 0x00] {
            if self.levels.last().is_none_or(|level| level.end.is_some()) {
                return Err(invalid("end-of-contents outside an indefinite length"));
            }
            self.header.clear();
            self.levels.pop();
            return Ok(Some(Kind::End));
        }
        let max = self.options.max_content_len() as u64;
        let end = match len {
            Some(len) if len > max => return Err(invalid("content length exceeds the limit")),
            Some(len) => self.position.checked_add(len),
            None => Some(self.position),
        };
        for level in &self.levels {
            if end.is_none_or(|end| end > level.limit) {
                return Err(invalid(match level.end {
                    Some(_) => "value runs past its enclosing value",
                    None => "content length exceeds the limit",
                }));
            }
        }

        if let Some(level) = self.levels.last_mut() {
            level.children += 1;
            if level.children > self.options.max_children() {
                return Err(invalid("too many children"));
            }
        }

        self.length = Some(len.map_or(Asn1Length::Indefinite, Asn1Length::Definite));
        if self.header[0] & 0x20 != 0 {
            if self.levels.len() >= self.options.depth() as usize {
                return Err(invalid("nesting exceeds the depth limit"));
            }
            let end = len.map(|len| self.position + len);
            let limit = end.unwrap_or(self.position.saturating_add(max));
            self.levels.push(Level {
                end,
                limit,
                children: 0,
            });
            Ok(Some(Kind::Begin))
        } else {
            self.pending = len.ok_or_else(|| invalid("primitive value with indefinite length"))?;
            Ok(Some(Kind::Primitive))
        }
    }

    fn read_tag(&mut self, first: u8) -> io::Result<()> {
        if first & 0x1F != 0x1F {
            return Ok(());
        }
        loop {
            let byte = self.read_byte()?;
            let index = self.header.len() - 2;
            if index == 0 && (byte == 0x80 || byte <= 30) {
                return Err(invalid("non-minimal tag"));
            }
            if byte & 0x80 == 0 {
                return Ok(());
            }
            if self.header.len() == MAX_TAG_LEN {
                return Err(invalid("tag too long"));
            }
        }
    }

    fn read_len(&mut self) -> io::Result<Option<u64>> {
        let first = self.read_byte()?;
        match first {
            0x00..=0x7F => Ok(Some(u64::from(first))),
            0x80 => Ok(None),
            0xFF => Err(invalid("reserved length octet")),
            _ => {
                let count = first & 0x7F;
                if count > 8 {
                    return Err(invalid("length too large"));
                }
                let mut len = 0u64;
                for _ in 0..count {
                    len = len << 8 | u64::from(self.read_byte()?);
                }
                Ok(Some(len))
            }
        }
    }

    fn read_first(&mut self) -> io::Result<Option<u8>> {
        let mut octet = [0u8; 1];
        loop {
            match self.inner.read(&mut octet) {
                Ok(0) => return Ok(None),
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        self.position += 1;
        self.header.push(octet[0]);
        Ok(Some(octet[0]))
    }

    fn read_byte(&mut self) -> io::Result<u8> {
        let mut octet = [0u8; 1];
        self.inner.read_exact(&mut octet)?;
        self.position += 1;
        self.header.push(octet[0]);
        Ok(octet[0])
    }

    fn skip_pending(&mut self) -> io::Result<()> {
        let count = std::mem::take(&mut self.pending);
        let skipped = io::copy(&mut (&mut self.inner).take(count), &mut io::sink())?;
        self.position += skipped;
        if skipped != count {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(input: &[u8]) -> io::Result<Vec<Kind>> {
        let mut reader = Asn1Reader::new(input, DecodingOptions::default());
        let mut kinds = Vec::new();
        while let Some(kind) = reader.read()? {
            kinds.push(kind);
        }
        Ok(kinds)
    }

    #[test]
    fn definite_and_indefinite_constructed_values_both_end_with_end() {
        use Kind::*;
        let definite = [0x30, 0x07, 0x02, 0x01, 0x01, 0x30, 0x02, 0x05, 0x00];
        let indefinite = [
            0x30, 0x80, 0x02, 0x01, 0x01, 0x30, 0x80, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            kinds(&definite).unwrap(),
            [Begin, Primitive, Begin, Primitive, End, End]
        );
        assert_eq!(
            kinds(&indefinite).unwrap(),
            [Begin, Primitive, Begin, Primitive, End, End]
        );
    }

    #[test]
    fn header_is_the_tag_and_length_just_read_and_empty_after_end() {
        let input = [0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00];
        let mut reader = Asn1Reader::new(&input[..], DecodingOptions::default());
        let mut headers = Vec::new();
        while reader.read().unwrap().is_some() {
            headers.push(reader.header().to_vec());
        }
        assert_eq!(headers, [vec![0x30, 0x80], vec![0x02, 0x01], vec![]]);
        assert!(reader.header().is_empty());
    }

    #[test]
    fn value_reads_the_primitive_contents_in_pieces_and_refuses_after_begin() {
        let input = [0x30, 0x05, 0x04, 0x03, 0x0A, 0x0B, 0x0C];
        let mut reader = Asn1Reader::new(&input[..], DecodingOptions::default());
        let mut buf = [0u8; 2];

        assert_eq!(reader.kind(), None);
        assert_eq!(reader.read().unwrap(), Some(Kind::Begin));
        assert_eq!(reader.kind(), Some(Kind::Begin));
        let error = reader.value(&mut buf).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        assert_eq!(reader.read().unwrap(), Some(Kind::Primitive));
        assert_eq!(reader.kind(), Some(Kind::Primitive));
        assert_eq!(reader.value(&mut buf).unwrap(), 2);
        assert_eq!(buf, [0x0A, 0x0B]);
        assert_eq!(reader.value(&mut buf).unwrap(), 1);
        assert_eq!(buf[0], 0x0C);
        assert_eq!(reader.value(&mut buf).unwrap(), 0);

        assert_eq!(reader.read().unwrap(), Some(Kind::End));
        assert_eq!(reader.kind(), None);
        assert_eq!(reader.read().unwrap(), None);
    }

    #[test]
    fn skip_after_begin_passes_the_whole_subtree_whatever_its_lengths() {
        // SEQUENCE { [0] indefinite { SEQUENCE { INTEGER 1 }, OCTET STRING AA }, INTEGER 2 }
        let input = [
            0x30, 0x0F, 0xA0, 0x80, 0x30, 0x03, 0x02, 0x01, 0x01, 0x04, 0x01, 0xAA, 0x00, 0x00,
            0x02, 0x01, 0x02,
        ];
        let mut reader = Asn1Reader::new(&input[..], DecodingOptions::default());
        let mut buf = [0u8; 1];

        assert_eq!(reader.read().unwrap(), Some(Kind::Begin));
        assert_eq!(reader.read().unwrap(), Some(Kind::Begin));
        reader.skip().unwrap();
        assert_eq!(reader.kind(), None);

        assert_eq!(reader.read().unwrap(), Some(Kind::Primitive));
        assert_eq!(reader.value(&mut buf).unwrap(), 1);
        assert_eq!(buf, [0x02]);
        assert_eq!(reader.read().unwrap(), Some(Kind::End));
        assert_eq!(reader.read().unwrap(), None);
        assert_eq!(
            reader.skip().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn an_indefinite_value_whose_children_add_up_past_the_limit_is_rejected() {
        let options = DecodingOptions::new(32, 4, 65_536);
        let fits = [0x30, 0x80, 0x05, 0x00, 0x05, 0x00, 0x00, 0x00];
        let over = [0x30, 0x80, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x00, 0x00];

        let mut reader = Asn1Reader::new(&fits[..], options.clone());
        while reader.read().unwrap().is_some() {}

        let mut reader = Asn1Reader::new(&over[..], options);
        let error = loop {
            match reader.read() {
                Ok(Some(_)) => {}
                Ok(None) => panic!("read past the limit"),
                Err(error) => break error,
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_constructed_value_with_more_children_than_the_limit_is_rejected() {
        let options = DecodingOptions::new(32, 1024, 2);
        let two = [0x30, 0x04, 0x05, 0x00, 0x05, 0x00];
        let three = [0x30, 0x80, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x00, 0x00];

        let mut reader = Asn1Reader::new(&two[..], options.clone());
        while reader.read().unwrap().is_some() {}

        let mut reader = Asn1Reader::new(&three[..], options);
        let error = loop {
            match reader.read() {
                Ok(Some(_)) => {}
                Ok(None) => panic!("read past the limit"),
                Err(error) => break error,
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn length_is_definite_or_indefinite_and_none_after_end() {
        let input = [0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00];
        let mut reader = Asn1Reader::new(&input[..], DecodingOptions::default());
        let mut lengths = Vec::new();
        while reader.read().unwrap().is_some() {
            lengths.push(reader.length());
        }
        assert_eq!(
            lengths,
            [
                Some(Asn1Length::Indefinite),
                Some(Asn1Length::Definite(1)),
                None
            ]
        );
    }

    #[test]
    fn header_is_empty_after_an_error() {
        let input = [0x30, 0x82, 0x01];
        let mut reader = Asn1Reader::new(&input[..], DecodingOptions::default());
        assert!(reader.read().is_err());
        assert!(reader.header().is_empty());
    }
}
