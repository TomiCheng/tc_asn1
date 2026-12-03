use std::io::{self, Write};

use crate::Asn1Length;

const MAX_TAG_LEN: usize = 6;

/// Writes values to `W`, a file, a socket or any other [`std::io::Write`],
/// one node at a time.
///
/// [`begin`](Self::begin) opens a constructed value and [`end`](Self::end)
/// closes it, writing the end-of-contents octets for an indefinite length;
/// [`primitive`](Self::primitive) writes the header of a primitive value and
/// [`value`](Self::value) its contents, in as many pieces as needed. So a
/// value larger than memory can be written part by part, and the encode
/// traits write through the same writer.
///
/// The writer keeps the nesting itself and checks the lengths it is given:
/// contents past a stated length are refused at once, and contents short of
/// it at the next `begin`, `primitive` or `end`. Otherwise it writes what it
/// is told and takes no [`EncodingOptions`](crate::EncodingOptions): choosing
/// the length forms the rules require is the caller's part. Misuse, such as a
/// malformed tag, a primitive with an indefinite length, an `end` with
/// nothing open or a length that disagrees with what is written, is
/// `io::ErrorKind::InvalidInput` and writes nothing; a failure of the writer
/// underneath is its own error. Variable time, for public values only: it
/// branches on the structure.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1Integer, Asn1Length, Asn1Writer, Encode, EncodingOptions};
///
/// let mut writer = Asn1Writer::new(Vec::new());
/// writer.begin(&[0x30], Asn1Length::Indefinite)?; // SEQUENCE
/// Asn1Integer::from(5).encode_to_writer(&EncodingOptions::BER, &mut writer)?;
/// writer.primitive(&[0x04], Asn1Length::Definite(5))?; // OCTET STRING, in pieces
/// writer.value(b"he")?;
/// writer.value(b"llo")?;
/// writer.end()?;
///
/// assert_eq!(
///     writer.into_inner(),
///     [0x30, 0x80, 0x02, 0x01, 0x05, 0x04, 0x05, b'h', b'e', b'l', b'l', b'o', 0x00, 0x00]
/// );
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct Asn1Writer<W: Write> {
    inner: W,
    levels: Vec<Option<u64>>,
    position: u64,
    pending: u64,
}

impl<W: Write> Asn1Writer<W> {
    /// A writer to `inner`, at the top level. Constant time.
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            levels: Vec::new(),
            position: 0,
            pending: 0,
        }
    }

    /// Gives back the writer underneath, without flushing it or checking that
    /// every value is closed. Constant time.
    pub fn into_inner(self) -> W {
        self.inner
    }

    /// Writes the identifier octets `tag`, which must have the constructed bit,
    /// and `len`, and opens the value: its contents follow until
    /// [`end`](Self::end). A definite `len` is the exact count of contents
    /// octets to come. Variable time, for public values only.
    pub fn begin(&mut self, tag: &[u8], len: Asn1Length) -> io::Result<()> {
        self.header(tag, true, len)?;
        self.levels.push(match len {
            Asn1Length::Definite(len) => Some(self.position + len),
            Asn1Length::Indefinite => None,
        });
        Ok(())
    }

    /// Writes the identifier octets `tag`, which must be primitive, and a
    /// definite `len`; the contents follow with [`value`](Self::value). An
    /// indefinite `len` is refused. Variable time, for public values only.
    pub fn primitive(&mut self, tag: &[u8], len: Asn1Length) -> io::Result<()> {
        self.header(tag, false, len)?;
        if let Asn1Length::Definite(len) = len {
            self.pending = len;
        }
        Ok(())
    }

    /// Writes `buf` as contents of the value [`primitive`](Self::primitive)
    /// started; it can be called as often as needed until the stated length is
    /// reached. More than the length is `io::ErrorKind::InvalidInput` and
    /// writes nothing. Variable time: branches only on the lengths.
    pub fn value(&mut self, buf: &[u8]) -> io::Result<()> {
        if buf.len() as u64 > self.pending {
            return Err(misuse("value longer than its length"));
        }
        self.put(buf)?;
        self.pending -= buf.len() as u64;
        Ok(())
    }

    /// Flushes the writer underneath, pushing out what is written so far,
    /// also while a value is still open, as for contents streamed to a peer.
    /// It checks nothing about the values. Variable time, for public values
    /// only.
    pub fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }

    // Writes complete TLVs already encoded (one or more); the contents are not checked, the caller keeps them valid
    pub(crate) fn raw(&mut self, encoded: &[u8]) -> io::Result<()> {
        self.check_pending()?;
        self.put(encoded)
    }

    /// Closes the value the last open [`begin`](Self::begin) started: writes
    /// `00 00` for an indefinite length and checks that a definite one is
    /// complete. With nothing open or with contents still owed it is
    /// `io::ErrorKind::InvalidInput`. Variable time, for public values only.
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
