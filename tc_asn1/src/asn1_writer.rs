use std::io::{self, Write};

use crate::Asn1Length;

const MAX_TAG_LEN: usize = 6;

pub struct Asn1Writer<W: Write> {
    inner: W,
    levels: Vec<Option<u64>>,
    position: u64,
    pending: u64,
}

impl<W: Write> Asn1Writer<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            levels: Vec::new(),
            position: 0,
            pending: 0,
        }
    }

    pub fn into_inner(self) -> W {
        self.inner
    }

    pub fn begin(&mut self, tag: &[u8], len: Asn1Length) -> io::Result<()> {
        self.header(tag, true, len)?;
        self.levels.push(match len {
            Asn1Length::Definite(len) => Some(self.position + len),
            Asn1Length::Indefinite => None,
        });
        Ok(())
    }

    pub fn primitive(&mut self, tag: &[u8], len: Asn1Length) -> io::Result<()> {
        self.header(tag, false, len)?;
        if let Asn1Length::Definite(len) = len {
            self.pending = len;
        }
        Ok(())
    }

    pub fn value(&mut self, buf: &[u8]) -> io::Result<()> {
        if buf.len() as u64 > self.pending {
            return Err(misuse("value longer than its length"));
        }
        self.put(buf)?;
        self.pending -= buf.len() as u64;
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }

    // Writes complete TLVs already encoded (one or more); the contents are not checked, the caller keeps them valid
    pub(crate) fn raw(&mut self, encoded: &[u8]) -> io::Result<()> {
        self.check_pending()?;
        self.put(encoded)
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.check_pending()?;
        match self.levels.pop() {
            None => Err(misuse("end without begin")),
            Some(Some(end)) if self.position != end => {
                self.levels.push(Some(end));
                Err(misuse("value shorter than its length"))
            }
            Some(Some(_)) => Ok(()),
            Some(None) => self.put(&[0x00, 0x00]),
        }
    }

    fn header(&mut self, tag: &[u8], constructed: bool, len: Asn1Length) -> io::Result<()> {
        self.check_pending()?;
        check_tag(tag)?;
        if (tag[0] & 0x20 != 0) != constructed {
            return Err(misuse(if constructed {
                "begin needs a constructed tag"
            } else {
                "primitive needs a primitive tag"
            }));
        }
        if !constructed && len == Asn1Length::Indefinite {
            return Err(misuse("primitive value with indefinite length"));
        }

        let mut header = tag.to_vec();
        match len {
            Asn1Length::Definite(len) if len < 0x80 => header.push(len as u8),
            Asn1Length::Definite(len) => {
                let octets = len.to_be_bytes();
                let skip = octets.iter().take_while(|&&octet| octet == 0).count();
                header.push(0x80 | (octets.len() - skip) as u8);
                header.extend_from_slice(&octets[skip..]);
            }
            Asn1Length::Indefinite => header.push(0x80),
        }
        if let Asn1Length::Definite(len) = len {
            self.check_room((header.len() as u64).checked_add(len))?;
        }
        self.put(&header)
    }

    fn put(&mut self, buf: &[u8]) -> io::Result<()> {
        self.check_room(Some(buf.len() as u64))?;
        self.inner.write_all(buf)?;
        self.position += buf.len() as u64;
        Ok(())
    }

    fn check_room(&self, count: Option<u64>) -> io::Result<()> {
        let end = count.and_then(|count| self.position.checked_add(count));
        let outer = self.levels.iter().rev().find_map(|level| *level);
        if outer.is_some_and(|outer| end.is_none_or(|end| end > outer)) {
            return Err(misuse("value runs past its enclosing value"));
        }
        Ok(())
    }

    fn check_pending(&self) -> io::Result<()> {
        if self.pending != 0 {
            return Err(misuse("value shorter than its length"));
        }
        Ok(())
    }
}

fn check_tag(tag: &[u8]) -> io::Result<()> {
    let Some((&first, rest)) = tag.split_first() else {
        return Err(misuse("empty tag"));
    };
    if first & 0x1F != 0x1F {
        return match rest {
            [] => Ok(()),
            _ => Err(misuse("malformed tag")),
        };
    }
    let Some((&last, middle)) = rest.split_last() else {
        return Err(misuse("malformed tag"));
    };
    if tag.len() > MAX_TAG_LEN
        || last & 0x80 != 0
        || middle.iter().any(|&octet| octet & 0x80 == 0)
        || rest[0] == 0x80
        || (rest.len() == 1 && last <= 30)
    {
        return Err(misuse("malformed tag"));
    }
    Ok(())
}

fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nodes_written_in_order_come_out_as_their_encoding() {
        let mut writer = Asn1Writer::new(Vec::new());
        writer.begin(&[0x30], Asn1Length::Definite(9)).unwrap();
        writer.primitive(&[0x02], Asn1Length::Definite(1)).unwrap();
        writer.value(&[0x05]).unwrap();
        writer.begin(&[0xA0], Asn1Length::Indefinite).unwrap();
        writer.primitive(&[0x04], Asn1Length::Definite(0)).unwrap();
        writer.end().unwrap();
        writer.end().unwrap();
        assert_eq!(
            writer.into_inner(),
            [
                0x30, 0x09, 0x02, 0x01, 0x05, 0xA0, 0x80, 0x04, 0x00, 0x00, 0x00
            ]
        );
    }

    #[test]
    fn writes_that_disagree_with_the_stated_lengths_are_refused() {
        let mut writer = Asn1Writer::new(Vec::new());
        writer.begin(&[0x30], Asn1Length::Definite(3)).unwrap();
        assert!(writer.end().is_err());
        assert!(writer.primitive(&[0x04], Asn1Length::Definite(2)).is_err());
        writer.primitive(&[0x04], Asn1Length::Definite(1)).unwrap();
        assert!(writer.value(&[0xAA, 0xBB]).is_err());
        assert!(writer.end().is_err());
        writer.value(&[0xAA]).unwrap();
        writer.end().unwrap();
        assert!(writer.end().is_err());
    }
}
