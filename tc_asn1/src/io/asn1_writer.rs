//! Writing encoded values to a `std::io::Write`.

use alloc::vec::Vec;
use std::io::{self, Write};

use super::{Asn1Length, Asn1Write};
use crate::asn1_ref::parse_tag;
use crate::traits::encode::write_len;
use crate::{Encode, EncodingOptions, EncodingType};

// A call the state of its level does not allow; nothing is written for it
fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

// Identifier octets that are one valid tag, end-of-contents aside
fn check_tag(tag: &[u8]) -> io::Result<()> {
    if tag == [0x00] || !parse_tag(tag).is_ok_and(|parsed| parsed.len() == tag.len()) {
        return Err(misuse("identifier octets that are not one valid tag"));
    }
    Ok(())
}

// Where the contents of a level end
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum End {
    Output,
    At(u64),
    Eoc,
}

// What a level expects next
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Header,
    Len,
    Body,
}

// The contents of one value being written, or the output itself at level 0
#[derive(Clone, Copy, Debug)]
struct Level {
    end: End,
    step: Step,
    // The value whose header this level has written
    constructed: bool,
    value_end: End,
}

impl Level {
    fn new(end: End) -> Self {
        Self {
            end,
            step: Step::Header,
            constructed: false,
            value_end: End::Output,
        }
    }
}

// Counts what an encoding writes through it
struct Counting<'a, W> {
    inner: &'a mut W,
    count: u64,
}

impl<W: Write> Write for Counting<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.count += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Writes values to `W` under one set of rules: a file, a socket or any
/// other `std::io::Write`.
///
/// It is a cursor that moves through the output one value at a time and
/// keeps the nesting itself, through the steps of [`Asn1Write`]: a value is
/// written whole with [`write_value`](Asn1Write::write_value), or in steps,
/// [`write_header`](Asn1Write::write_header) for its identifier octets,
/// [`write_len`](Asn1Write::write_len) for its length and then its contents,
/// [`write_body`](Asn1Write::write_body) for the octets of a primitive value
/// or, for a constructed one, the values inside it with the same steps. A
/// definite length closes its value once its contents are written; an
/// indefinite one is closed with [`write_foot`](Asn1Write::write_foot).
/// Writing in steps lets a value larger than memory be written part by part.
/// [`finish`](Self::finish) comes last: it checks that every value is closed
/// and gives back the writer underneath.
///
/// Each level keeps a state machine: a call out of order, a length or
/// contents past the value around them, identifier octets that are not
/// valid, and an indefinite length where it is not allowed are
/// `io::ErrorKind::InvalidInput` and write nothing. An encoding failure is
/// `io::ErrorKind::InvalidData` carrying the
/// [`Asn1Error`](crate::Asn1Error), with nothing written. A failure of the
/// writer underneath leaves the output cut inside a value, so the writer
/// fails from then on and every call gives that error again. Writing is
/// variable time, for public values only: it branches on the structure.
///
/// Available with the `std` feature.
///
/// ```
/// use tc_asn1::io::{Asn1Length, Asn1Write, Asn1Writer};
/// use tc_asn1::{Asn1Integer, EncodingOptions};
///
/// let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// writer.write_header(&[0x30])?; // SEQUENCE
/// writer.write_len(Asn1Length::Indefinite)?;
/// writer.write_value(&Asn1Integer::from(5))?; // inside the SEQUENCE
/// writer.write_header(&[0x04])?; // OCTET STRING, in steps
/// writer.write_len(Asn1Length::Definite(5))?;
/// writer.write_body(b"he")?;
/// writer.write_body(b"llo")?;
/// writer.write_foot()?; // closes the SEQUENCE
///
/// assert_eq!(
///     writer.finish()?,
///     [
///         0x30, 0x80, 0x02, 0x01, 0x05, 0x04, 0x05, b'h', b'e', b'l', b'l', b'o', 0x00,
///         0x00,
///     ]
/// );
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Asn1Writer<W> {
    inner: W,
    options: EncodingOptions,
    // Octets written to `inner` through this writer
    position: u64,
    // Level 0 is the output; each body written pushes the next
    levels: Vec<Level>,
    failed: Option<io::ErrorKind>,
}

impl<W: Write> Asn1Writer<W> {
    /// A writer to `inner` that writes every value under `options`.
    /// Constant time.
    pub fn new(inner: W, options: EncodingOptions) -> Self {
        Self {
            inner,
            options,
            position: 0,
            levels: alloc::vec![Level::new(End::Output)],
            failed: None,
        }
    }

    /// The writer underneath. Constant time.
    pub fn get_ref(&self) -> &W {
        &self.inner
    }

    /// The writer underneath, to write other data between values. What is
    /// written through it is not counted, so use it only when every value
    /// is closed. Constant time.
    pub fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    /// Gives back the writer underneath, without flushing it or checking
    /// that every value is closed; [`finish`](Self::finish) does both.
    /// Constant time.
    pub fn into_inner(self) -> W {
        self.inner
    }

    /// Ends the writing: checks that every value is closed, flushes the
    /// writer underneath, and gives it back. A value not closed, a constructed
    /// one of indefinite length without its [`write_foot`](Asn1Write::write_foot)
    /// or a definite length whose contents are short, is
    /// `io::ErrorKind::InvalidInput`; a writer that failed gives that error
    /// again. [`flush`](Asn1Write::flush), by contrast, may be called while a
    /// value is open. Variable time, for public values only.
    pub fn finish(mut self) -> io::Result<W> {
        self.guarded(|writer| {
            writer.settle(0);
            if writer.levels.len() != 1 || writer.levels[0].step != Step::Header {
                return Err(misuse("finish with a value not closed"));
            }
            writer.inner.flush()
        })?;
        Ok(self.inner)
    }

    // The innermost level, where the cursor is, once the values whose
    // definite length is used up are closed
    fn cursor(&mut self) -> usize {
        self.settle(0);
        self.levels.len() - 1
    }

    // Runs one call, failing the writer when the writer underneath fails
    fn guarded<T>(&mut self, call: impl FnOnce(&mut Self) -> io::Result<T>) -> io::Result<T> {
        if let Some(kind) = self.failed {
            return Err(io::Error::from(kind));
        }
        let result = call(self);
        if let Err(error) = &result {
            if !matches!(
                error.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
            ) {
                self.failed = Some(error.kind());
            }
        }
        result
    }

    // Closes the value in progress at `level`, and those above it, whose
    // definite length is used up
    fn settle(&mut self, level: usize) {
        if self.levels.len() > level + 1 {
            self.settle(level + 1);
        }
        let current = self.levels[level];
        if current.step == Step::Body && current.value_end == End::At(self.position) {
            let child_open = self
                .levels
                .get(level + 1)
                .is_some_and(|child| child.step != Step::Header);
            if !child_open {
                self.levels.truncate(level + 1);
                self.levels[level].step = Step::Header;
            }
        }
    }

    // The level `level` ready for its next value
    fn ready(&mut self, level: usize) -> io::Result<()> {
        self.settle(level);
        match self.levels[level] {
            Level {
                step: Step::Header, ..
            } => Ok(()),
            Level {
                step: Step::Len, ..
            } => Err(misuse("write_len before the next value")),
            Level {
                value_end: End::Eoc,
                ..
            } => Err(misuse("write_foot before the next value")),
            _ => Err(misuse(
                "the contents of the value before are shorter than its length",
            )),
        }
    }

    // The innermost definite end around the position
    fn limit(&self) -> Option<u64> {
        self.levels.iter().rev().find_map(|level| match level.end {
            End::At(end) => Some(end),
            _ => None,
        })
    }

    fn check_room(&self, more: u64) -> io::Result<()> {
        match self.limit() {
            Some(limit) if self.position + more > limit => {
                Err(misuse("past the length of the value around it"))
            }
            _ => Ok(()),
        }
    }

    fn put(&mut self, octets: &[u8]) -> io::Result<()> {
        self.inner.write_all(octets)?;
        self.position += octets.len() as u64;
        Ok(())
    }

    fn header_at(&mut self, level: usize, tag: &[u8]) -> io::Result<()> {
        self.guarded(|writer| {
            writer.ready(level)?;
            check_tag(tag)?;
            writer.check_room(tag.len() as u64)?;
            writer.put(tag)?;
            let current = &mut writer.levels[level];
            current.step = Step::Len;
            current.constructed = tag[0] & 0x20 != 0;
            Ok(())
        })
    }

    fn len_at(&mut self, level: usize, length: Asn1Length) -> io::Result<()> {
        self.guarded(|writer| {
            let current = writer.levels[level];
            if current.step != Step::Len {
                return Err(misuse("write_len right after write_header"));
            }
            let mut octets = [0u8; 1 + core::mem::size_of::<usize>()];
            let (count, value_end) = match length {
                Asn1Length::Definite(len) => {
                    let count = write_len(len, &mut octets);
                    writer.check_room(count as u64 + len as u64)?;
                    (count, End::At(writer.position + count as u64 + len as u64))
                }
                Asn1Length::Indefinite => {
                    if !current.constructed {
                        return Err(misuse("an indefinite length on a primitive value"));
                    }
                    if matches!(writer.options.encoding_type(), EncodingType::Der) {
                        return Err(misuse("an indefinite length under DER"));
                    }
                    // Room for the end-of-contents octets at least
                    writer.check_room(3)?;
                    octets[0] = 0x80;
                    (1, End::Eoc)
                }
            };
            writer.put(&octets[..count])?;
            let current = &mut writer.levels[level];
            current.value_end = value_end;
            current.step = Step::Body;
            Ok(())
        })
    }

    fn body_at(&mut self, level: usize) -> io::Result<()> {
        self.guarded(|writer| {
            let current = writer.levels[level];
            if current.step != Step::Body {
                return Err(misuse("write_body after write_len"));
            }
            if writer.levels.len() == level + 1 {
                writer.levels.push(Level::new(current.value_end));
            }
            Ok(())
        })
    }

    fn foot_at(&mut self, level: usize) -> io::Result<()> {
        self.guarded(|writer| {
            let current = writer.levels[level];
            if current.step != Step::Body || current.value_end != End::Eoc {
                return Err(misuse(
                    "write_foot on a value of indefinite length after its body",
                ));
            }
            if writer.levels.len() > level + 1 {
                writer.settle(level + 1);
                let child = writer.levels[level + 1];
                if child.step != Step::Header || writer.levels.len() > level + 2 {
                    return Err(misuse("write_foot with a value inside not finished"));
                }
            }
            writer.check_room(2)?;
            writer.put(&[0x00, 0x00])?;
            writer.levels.truncate(level + 1);
            writer.levels[level].step = Step::Header;
            Ok(())
        })
    }

    fn value_at<T: Encode + ?Sized>(&mut self, level: usize, value: &T) -> io::Result<()> {
        self.guarded(|writer| {
            writer.ready(level)?;
            let len = value.encoded_len(&writer.options) as u64;
            writer.check_room(len)?;
            let mut counting = Counting {
                inner: &mut writer.inner,
                count: 0,
            };
            let result = value.encode_to_writer(&writer.options, &mut counting);
            let written = counting.count;
            writer.position += written;
            if let Err(error) = result {
                // An encoding failure writes nothing; anything else cut the output
                if written > 0 {
                    writer.failed = Some(error.kind());
                }
                return Err(error);
            }
            debug_assert_eq!(written, len, "encoded_len and the encoding disagree");
            Ok(())
        })
    }

    fn raw_at(&mut self, level: usize, buf: &[u8]) -> io::Result<usize> {
        self.guarded(|writer| {
            if writer.levels.len() != level + 1 || writer.levels[level].step != Step::Header {
                return Err(misuse(
                    "contents between values, not inside the steps of one",
                ));
            }
            writer.check_room(buf.len() as u64)?;
            writer.put(buf)?;
            Ok(buf.len())
        })
    }
}

/// The steps of [`Asn1Write`], at the level the cursor is at.
impl<W: Write> Asn1Write for Asn1Writer<W> {
    fn options(&self) -> &EncodingOptions {
        &self.options
    }

    fn write_header(&mut self, tag: &[u8]) -> io::Result<()> {
        let level = self.cursor();
        self.header_at(level, tag)
    }

    fn write_len(&mut self, length: Asn1Length) -> io::Result<()> {
        let level = self.levels.len() - 1;
        self.len_at(level, length)?;
        self.body_at(level)
    }

    fn write_body(&mut self, buf: &[u8]) -> io::Result<()> {
        let level = self.cursor();
        if level == 0 || self.levels[level - 1].constructed {
            return Err(misuse(
                "write_body outside the contents of a primitive value",
            ));
        }
        self.raw_at(level, buf)?;
        Ok(())
    }

    fn write_foot(&mut self) -> io::Result<()> {
        let level = self.cursor();
        if level == 0 {
            return Err(misuse("write_foot outside a value of indefinite length"));
        }
        self.foot_at(level - 1)
    }

    fn write_value<T: Encode + ?Sized>(&mut self, value: &T) -> io::Result<()> {
        let level = self.cursor();
        self.value_at(level, value)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.guarded(|writer| writer.inner.flush())
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use std::io;

    use super::Asn1Writer;
    use crate::io::Asn1Length;
    use crate::io::Asn1Write;
    use crate::{Asn1Integer, Asn1OctetString, Encode, EncodingOptions};

    fn refused(result: io::Result<()>) {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn values_are_written_back_to_back() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::DER);
        writer.write_value(&Asn1Integer::from(5)).unwrap();
        writer.write_value(&Asn1OctetString::new(b"hi")).unwrap();
        assert_eq!(
            writer.into_inner(),
            [0x02, 0x01, 0x05, 0x04, 0x02, b'h', b'i']
        );
    }

    #[test]
    fn the_steps_write_what_the_encoding_of_the_whole_gives() {
        let whole = Asn1OctetString::new(b"hello")
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap();
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::DER);
        writer.write_header(&[0x04]).unwrap();
        writer.write_len(Asn1Length::Definite(5)).unwrap();
        writer.write_body(b"he").unwrap();
        writer.write_body(b"llo").unwrap();
        assert_eq!(writer.into_inner(), whole);
    }

    #[test]
    fn a_definite_constructed_value_closes_itself_and_the_cursor_goes_back_out() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::DER);
        writer.write_header(&[0x30]).unwrap();
        writer.write_len(Asn1Length::Definite(3)).unwrap();
        writer.write_value(&Asn1Integer::from(1)).unwrap();
        writer.write_value(&Asn1Integer::from(2)).unwrap();
        assert_eq!(
            writer.into_inner(),
            [0x30, 0x03, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]
        );
    }

    #[test]
    fn an_indefinite_value_is_closed_by_the_foot_at_any_depth() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        writer.write_header(&[0x30]).unwrap();
        writer.write_len(Asn1Length::Indefinite).unwrap();
        writer.write_header(&[0xA0]).unwrap();
        writer.write_len(Asn1Length::Indefinite).unwrap();
        writer.write_value(&Asn1Integer::from(7)).unwrap();
        writer.write_foot().unwrap();
        writer.write_value(&Asn1Integer::from(8)).unwrap();
        writer.write_foot().unwrap();
        assert_eq!(
            writer.into_inner(),
            [
                0x30, 0x80, 0xA0, 0x80, 0x02, 0x01, 0x07, 0x00, 0x00, 0x02, 0x01, 0x08, 0x00, 0x00,
            ]
        );
    }

    #[test]
    fn contents_out_of_place_or_past_the_length_are_refused() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        refused(writer.write_body(b"x"));
        refused(writer.write_foot());
        writer.write_header(&[0x30]).unwrap();
        writer.write_len(Asn1Length::Indefinite).unwrap();
        refused(writer.write_body(b"x"));
        writer.write_header(&[0x04]).unwrap();
        writer.write_len(Asn1Length::Definite(2)).unwrap();
        refused(writer.write_body(b"xyz"));
        writer.write_body(b"xy").unwrap();
        refused(writer.write_body(b"z"));
        writer.write_foot().unwrap();
        assert_eq!(
            writer.into_inner(),
            [0x30, 0x80, 0x04, 0x02, b'x', b'y', 0x00, 0x00]
        );
    }

    #[test]
    fn an_indefinite_length_under_der_and_an_invalid_tag_are_refused() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::DER);
        refused(writer.write_header(&[0x00]));
        writer.write_header(&[0x30]).unwrap();
        refused(writer.write_len(Asn1Length::Indefinite));
    }

    #[test]
    fn flush_goes_through_while_a_value_is_open() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        writer.write_header(&[0x30]).unwrap();
        writer.write_len(Asn1Length::Indefinite).unwrap();
        writer.flush().unwrap();
        assert_eq!(writer.get_ref(), &[0x30, 0x80]);
    }

    #[test]
    fn finish_gives_back_the_output_only_when_every_value_is_closed() {
        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        writer.write_header(&[0x30]).unwrap();
        writer.write_len(Asn1Length::Indefinite).unwrap();
        writer.write_value(&Asn1Integer::from(1)).unwrap();
        refused(writer.finish().map(drop));

        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::DER);
        writer.write_header(&[0x04]).unwrap();
        writer.write_len(Asn1Length::Definite(2)).unwrap();
        writer.write_body(b"x").unwrap();
        refused(writer.finish().map(drop));

        let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
        writer.write_header(&[0x30]).unwrap();
        writer.write_len(Asn1Length::Indefinite).unwrap();
        writer.write_value(&Asn1Integer::from(1)).unwrap();
        writer.write_foot().unwrap();
        assert_eq!(
            writer.finish().unwrap(),
            [0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00]
        );
    }
}
