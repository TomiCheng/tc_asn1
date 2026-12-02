//! Reading encoded values from a `std::io::Read`.

use alloc::vec::Vec;
use std::io::{self, Read};

use super::{Asn1Length, Asn1Read, Asn1Tag};
use crate::asn1_ref::{parse_len, parse_tag};
use crate::{Asn1Error, Asn1Object, Decode, DecodingOptions};

// Room for the identifier and length octets of the outermost value
const HEADER_ALLOWANCE: usize = 32;
// Identifier octets beyond this are refused rather than read without end
const MAX_TAG_LEN: usize = 16;

fn invalid(error: Asn1Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn unexpected_eof() -> io::Error {
    io::Error::from(io::ErrorKind::UnexpectedEof)
}

// A call the state of its level does not allow; nothing is read for it
fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

// Where the contents of a level end
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum End {
    Input,
    At(u64),
    Eoc,
}

// Every step: a read of the next value closes the one in progress
const ALL_STEPS: &[Step] = &[
    Step::Header,
    Step::Len,
    Step::Body,
    Step::Opened,
    Step::Done,
];

// What a level expects next
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Header,
    Len,
    Body,
    Opened,
    Done,
}

// The contents of one value being read, or the input itself at level 0
#[derive(Clone, Copy, Debug)]
struct Level {
    end: End,
    step: Step,
    // The value whose header this level is reading
    constructed: bool,
    value_end: End,
    // How far the contents of an indefinite length may run: they are held to
    // max_content_len in total, as a definite length is
    cap: Option<u64>,
}

impl Level {
    fn new(end: End, cap: Option<u64>) -> Self {
        Self {
            end,
            cap,
            step: Step::Header,
            constructed: false,
            value_end: End::Input,
        }
    }
}

// An error after which the position in the input is lost
#[derive(Clone, Copy, Debug)]
struct Failure {
    kind: io::ErrorKind,
    error: Option<Asn1Error>,
}

impl Failure {
    fn of(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            error: error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<Asn1Error>())
                .copied(),
        }
    }

    fn to_error(self) -> io::Error {
        match self.error {
            Some(error) => io::Error::new(self.kind, error),
            None => io::Error::from(self.kind),
        }
    }
}

/// Reads values from `R`: a file, a socket or any other `std::io::Read`.
///
/// It is a cursor that moves through the input one value at a time and
/// keeps the nesting itself, through the steps of [`Asn1Read`]: a value is
/// read whole with [`read_value`](Asn1Read::read_value),
/// [`read_value_der`](Self::read_value_der) or
/// [`read_object`](Self::read_object), or in steps,
/// [`read_header`](Asn1Read::read_header) for its identifier octets,
/// [`read_len`](Asn1Read::read_len) for its length and then its contents,
/// [`read_body`](Asn1Read::read_body) for the octets of a primitive value or,
/// for a constructed one, the values inside it with the same steps. At the
/// end of the values inside, `read_header` gives `None` and the cursor is back
/// at the level around them. The next read at a level closes the value
/// before it, skipping what was left unread of it, so a value need not be
/// read to its end, and a value too large to hold is read part by part.
///
/// Each level keeps a state machine: a call out of order is
/// `io::ErrorKind::InvalidInput` and reads nothing. An error in the input
/// leaves the position inside a value, so the reader fails from then on and
/// every call gives that error again. A value that does not decode as the
/// type asked for has been read whole by then and does not fail the reader.
///
/// It reads exactly the octets of each value and nothing past them. It reads
/// a header an octet at a time, so wrap an unbuffered source in a
/// `std::io::BufReader`. Every definite length is held to
/// [`DecodingOptions::max_content_len`] when it is read, before any of its
/// contents; the contents of an indefinite length are held to it in total,
/// their end-of-contents octets aside, and a value read whole is held to it
/// as well. Memory grows with the octets that arrive rather than with the
/// length a peer claims. Nesting is held to [`DecodingOptions::depth`].
/// Values are decoded as BER. Reading is variable time, for public values
/// only: it branches on the structure.
///
/// Available with the `std` feature.
///
/// ```
/// use tc_asn1::io::{Asn1Length, Asn1Read, Asn1Reader};
/// use tc_asn1::{Asn1Integer, DecodingOptions};
///
/// // SEQUENCE { INTEGER 5, OCTET STRING "hello" }, then INTEGER 6
/// let data: &[u8] = &[
///     0x30, 0x0A, 0x02, 0x01, 0x05, 0x04, 0x05, b'h', b'e', b'l', b'l', b'o',
///     0x02, 0x01, 0x06,
/// ];
/// let mut reader = Asn1Reader::new(data, DecodingOptions::default());
///
/// assert_eq!(reader.read_header()?.unwrap().as_bytes(), [0x30]);
/// reader.read_len()?; // inside the SEQUENCE from here
/// assert_eq!(reader.read_value::<Asn1Integer>()?, Some(Asn1Integer::from(5)));
/// assert_eq!(reader.read_header()?.unwrap().as_bytes(), [0x04]);
/// assert_eq!(reader.read_len()?, Asn1Length::Definite(5));
/// let mut contents = [0u8; 5];
/// let mut read = 0;
/// while read < 5 {
///     read += reader.read_body(&mut contents[read..])?;
/// }
/// assert_eq!(&contents, b"hello");
/// assert!(reader.read_header()?.is_none()); // the end of the SEQUENCE
/// assert_eq!(reader.read_value::<Asn1Integer>()?, Some(Asn1Integer::from(6)));
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Asn1Reader<R> {
    inner: R,
    options: DecodingOptions,
    // Octets read from `inner` through this reader
    position: u64,
    // Level 0 is the input; each body read pushes the next
    levels: Vec<Level>,
    // The identifier octets of the value whose header was read last, which
    // only the innermost level can be waiting on
    header: Vec<u8>,
    failed: Option<Failure>,
}

impl<R: Read> Asn1Reader<R> {
    /// A reader from `inner` that reads every value within `options`.
    /// Constant time.
    pub fn new(inner: R, options: DecodingOptions) -> Self {
        Self {
            inner,
            options,
            position: 0,
            levels: alloc::vec![Level::new(End::Input, None)],
            header: Vec::new(),
            failed: None,
        }
    }

    /// [`read_value`](Asn1Read::read_value) under DER, for input that must
    /// be in the one form X.509 and every signed structure require: any
    /// encoding that is valid BER but not that form, an indefinite length or
    /// a length not in its shortest form among them, is `NotDer`, as
    /// `io::ErrorKind::InvalidData`. The value has been read by then, so the
    /// next call starts after it. Variable time, for public values only.
    pub fn read_value_der<T: Decode>(&mut self) -> io::Result<Option<T>> {
        self.value(true)
    }

    /// Reads the next value at the current level whole as an
    /// [`Asn1Object`], for input whose type is not known;
    /// [`read_value`](Asn1Read::read_value) with `Asn1Object`. Variable time,
    /// for public values only.
    pub fn read_object(&mut self) -> io::Result<Option<Asn1Object>> {
        self.value(false)
    }

    /// The reader underneath. Constant time.
    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    /// The reader underneath. What is read through it is not counted, so
    /// use it only when the reader is done with the input. Constant time.
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Gives back the reader underneath. Constant time.
    pub fn into_inner(self) -> R {
        self.inner
    }

    // The level where the cursor is, once out of the contents of a
    // primitive value, which take no values
    fn cursor(&mut self) -> io::Result<usize> {
        let level = self.levels.len() - 1;
        if level > 0
            && self.levels[level - 1].step == Step::Opened
            && !self.levels[level - 1].constructed
        {
            self.guarded(|reader| reader.finish_innermost())?;
        }
        Ok(self.levels.len() - 1)
    }

    // Leaves `level` for the level around it, once its values are read
    fn leave(&mut self, level: usize) -> io::Result<()> {
        if level == 0 {
            return Ok(());
        }
        self.guarded(|reader| reader.finish_innermost())
    }

    // The next value at the cursor, whole
    fn value<T: Decode>(&mut self, der: bool) -> io::Result<Option<T>> {
        let level = self.cursor()?;
        let value = self.value_at(level, der)?;
        if value.is_none() {
            self.leave(level)?;
        }
        Ok(value)
    }

    // Runs one call, failing the reader on an error that loses the position
    fn guarded<T>(&mut self, call: impl FnOnce(&mut Self) -> io::Result<T>) -> io::Result<T> {
        if let Some(failure) = self.failed {
            return Err(failure.to_error());
        }
        let result = call(self);
        if let Err(error) = &result {
            if error.kind() != io::ErrorKind::InvalidInput {
                self.failed = Some(Failure::of(error));
            }
        }
        result
    }

    // The level `level` when it reads values and expects `step`
    fn expect(&self, level: usize, steps: &[Step], message: &'static str) -> io::Result<Level> {
        let current = self.levels[level];
        if !steps.contains(&current.step) {
            return Err(misuse(message));
        }
        Ok(current)
    }

    fn header_at(&mut self, level: usize) -> io::Result<Option<Asn1Tag>> {
        self.guarded(|reader| {
            reader.expect(level, ALL_STEPS, "")?;
            reader.close(level)?;
            if reader.levels[level].step == Step::Done {
                return Ok(None);
            }
            let mut raw = Vec::new();
            let Some(tag) = reader.next_tag(level, &mut raw)? else {
                reader.levels[level].step = Step::Done;
                return Ok(None);
            };
            let current = &mut reader.levels[level];
            current.step = Step::Len;
            current.constructed = tag.is_constructed();
            reader.header.clear();
            reader.header.extend_from_slice(tag.as_bytes());
            Ok(Some(tag))
        })
    }

    fn len_at(&mut self, level: usize) -> io::Result<Asn1Length> {
        self.guarded(|reader| {
            let current = reader.expect(level, &[Step::Len], "read_len right after read_header")?;
            let length = reader.read_length(&mut Vec::new())?;
            let value_end = reader.value_end(current.constructed, length)?;
            let current = &mut reader.levels[level];
            current.value_end = value_end;
            current.step = Step::Body;
            Ok(length)
        })
    }

    fn body_at(&mut self, level: usize) -> io::Result<()> {
        self.guarded(|reader| {
            reader.expect(level, &[Step::Body], "read_body right after read_len, once")?;
            reader.open_body(level)
        })
    }

    // Closes the value in progress at `level`, if any, skipping what is
    // left of it and reading its end-of-contents octets
    fn close(&mut self, level: usize) -> io::Result<()> {
        if self.levels[level].step == Step::Len {
            let constructed = self.levels[level].constructed;
            let length = self.read_length(&mut Vec::new())?;
            let value_end = self.value_end(constructed, length)?;
            let current = &mut self.levels[level];
            current.value_end = value_end;
            current.step = Step::Body;
        }
        if self.levels[level].step == Step::Body {
            self.open_body(level)?;
        }
        while self.levels.len() > level + 1 {
            self.finish_innermost()?;
        }
        Ok(())
    }

    fn value_at<T: Decode>(&mut self, level: usize, der: bool) -> io::Result<Option<T>> {
        let buffer = self.guarded(|reader| {
            reader.expect(level, ALL_STEPS, "")?;
            reader.close(level)?;
            if reader.levels[level].step == Step::Done {
                return Ok(None);
            }
            let mut buffer = Vec::new();
            let Some(tag) = reader.next_tag(level, &mut buffer)? else {
                reader.levels[level].step = Step::Done;
                return Ok(None);
            };
            let length = reader.read_length(&mut buffer)?;
            reader.value_end(tag.is_constructed(), length)?;
            let depth = u32::try_from(level).unwrap_or(u32::MAX);
            reader.read_contents(tag.is_constructed(), length, &mut buffer, depth)?;
            Ok(Some(buffer))
        })?;
        let Some(buffer) = buffer else {
            return Ok(None);
        };
        let decoded = if der {
            T::decode_der(&buffer, &self.options)
        } else {
            T::decode(&buffer, &self.options)
        };
        let (used, value) = decoded.map_err(invalid)?;
        if used != buffer.len() {
            return Err(invalid(Asn1Error::TrailingData));
        }
        Ok(Some(value))
    }

    fn raw_at(&mut self, level: usize, buf: &mut [u8]) -> io::Result<usize> {
        self.guarded(|reader| {
            if reader.levels.len() != level + 1 || reader.levels[level].step != Step::Header {
                return Err(misuse(
                    "io::Read on a body between its values, not inside the steps of one",
                ));
            }
            let End::At(end) = reader.levels[level].end else {
                return Err(misuse(
                    "io::Read on a body of definite length; an indefinite one ends at end-of-contents octets",
                ));
            };
            let left = end - reader.position;
            if left == 0 || buf.is_empty() {
                return Ok(0);
            }
            let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            let read = loop {
                match reader.inner.read(&mut buf[..want]) {
                    Ok(read) => break read,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
            };
            if read == 0 {
                return Err(unexpected_eof());
            }
            reader.position += read as u64;
            Ok(read)
        })
    }

    // Pushes the level of the contents of the value whose length was read
    fn open_body(&mut self, level: usize) -> io::Result<()> {
        let current = self.levels[level];
        let depth = u32::try_from(level + 1).unwrap_or(u32::MAX);
        if depth > self.options.depth() {
            return Err(invalid(Asn1Error::DepthExceeded));
        }
        self.levels[level].step = Step::Opened;
        let cap = (current.value_end == End::Eoc).then(|| {
            // The end-of-contents octets come on top of the contents
            self.position
                .saturating_add(self.options.max_content_len() as u64)
                .saturating_add(2)
        });
        self.levels.push(Level::new(current.value_end, cap));
        Ok(())
    }

    // Reads the innermost level to its end and closes it in its parent
    fn finish_innermost(&mut self) -> io::Result<()> {
        let index = self.levels.len() - 1;
        let current = self.levels[index];
        match current.step {
            Step::Len => {
                let length = self.read_length(&mut Vec::new())?;
                let value_end = self.value_end(current.constructed, length)?;
                let current = &mut self.levels[index];
                current.value_end = value_end;
                current.step = Step::Body;
            }
            Step::Body => self.open_body(index)?,
            Step::Header if current.end == End::Eoc => {
                let tag = self.next_tag(index, &mut Vec::new())?;
                let current = &mut self.levels[index];
                match tag {
                    Some(tag) => {
                        current.step = Step::Len;
                        current.constructed = tag.is_constructed();
                        self.header.clear();
                        self.header.extend_from_slice(tag.as_bytes());
                    }
                    None => current.step = Step::Done,
                }
            }
            Step::Header | Step::Done => {
                if let End::At(end) = current.end {
                    self.skip(end - self.position)?;
                }
                self.levels.pop();
                if let Some(parent) = self.levels.last_mut() {
                    parent.step = Step::Header;
                }
            }
            Step::Opened => unreachable!("a level with an opened body has that body above it"),
        }
        Ok(())
    }

    // The innermost definite end around the position
    fn limit(&self) -> Option<u64> {
        self.levels.iter().rev().find_map(|level| match level.end {
            End::At(end) => Some(end),
            _ => None,
        })
    }

    // The nearest point an indefinite length around the position may run to
    fn cap(&self) -> Option<u64> {
        self.levels.iter().filter_map(|level| level.cap).min()
    }

    // Where the contents of a value whose header ends here end, within the
    // values around it
    fn value_end(&self, constructed: bool, length: Asn1Length) -> io::Result<End> {
        let end = match length {
            Asn1Length::Definite(len) if len > self.options.max_content_len() => {
                return Err(invalid(Asn1Error::ContentLengthExceeded));
            }
            Asn1Length::Definite(len) => End::At(
                self.position
                    .checked_add(len as u64)
                    .ok_or_else(|| invalid(Asn1Error::LengthOverflow))?,
            ),
            Asn1Length::Indefinite if constructed => End::Eoc,
            Asn1Length::Indefinite => return Err(invalid(Asn1Error::MalformedValue)),
        };
        if let End::At(end) = end {
            if self.limit().is_some_and(|limit| end > limit) {
                return Err(invalid(Asn1Error::MalformedValue));
            }
            if self.cap().is_some_and(|cap| end > cap) {
                return Err(invalid(Asn1Error::ContentLengthExceeded));
            }
        }
        Ok(end)
    }

    // The identifier octets of the next value of `level`, appended to `raw`;
    // None at the end of the level, its end-of-contents octets read
    fn next_tag(&mut self, level: usize, raw: &mut Vec<u8>) -> io::Result<Option<Asn1Tag>> {
        let end = self.levels[level].end;
        if end == End::At(self.position) {
            return Ok(None);
        }
        let Some(tag) = self.read_tag(raw)? else {
            return match end {
                End::Input => Ok(None),
                _ => Err(unexpected_eof()),
            };
        };
        if tag.as_bytes() == [0x00] {
            if end != End::Eoc || self.read_byte(raw)? != 0x00 {
                return Err(invalid(Asn1Error::MalformedValue));
            }
            return Ok(None);
        }
        Ok(Some(tag))
    }

    fn read_tag(&mut self, raw: &mut Vec<u8>) -> io::Result<Option<Asn1Tag>> {
        let start = raw.len();
        let Some(first) = self.read_first_octet()? else {
            return Ok(None);
        };
        raw.push(first);
        let tag_len = loop {
            match parse_tag(&raw[start..]) {
                Ok(tag) => break tag.len(),
                Err(Asn1Error::Truncated) if raw.len() - start < MAX_TAG_LEN => {
                    self.read_byte(raw)?;
                }
                Err(Asn1Error::Truncated) => return Err(invalid(Asn1Error::MalformedValue)),
                Err(error) => return Err(invalid(error)),
            }
        };
        Ok(Some(Asn1Tag::new(raw[start..start + tag_len].to_vec())))
    }

    fn read_length(&mut self, raw: &mut Vec<u8>) -> io::Result<Asn1Length> {
        let start = raw.len();
        let first = self.read_byte(raw)?;
        if first > 0x80 && first != 0xFF {
            for _ in 0..first & 0x7F {
                self.read_byte(raw)?;
            }
        }
        let (_, length) = parse_len(&raw[start..]).map_err(invalid)?;
        Ok(length.map_or(Asn1Length::Indefinite, Asn1Length::Definite))
    }

    // Refuses to read past the innermost definite end
    fn check_room(&self, more: u64) -> io::Result<()> {
        let end = self.position + more;
        if self.limit().is_some_and(|limit| end > limit) {
            return Err(invalid(Asn1Error::MalformedValue));
        }
        if self.cap().is_some_and(|cap| end > cap) {
            return Err(invalid(Asn1Error::ContentLengthExceeded));
        }
        Ok(())
    }

    // The first octet of a value, or None at the end of the input
    fn read_first_octet(&mut self) -> io::Result<Option<u8>> {
        self.check_room(1)?;
        let mut octet = [0u8; 1];
        loop {
            match self.inner.read(&mut octet) {
                Ok(0) => return Ok(None),
                Ok(_) => {
                    self.position += 1;
                    return Ok(Some(octet[0]));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }

    fn read_byte(&mut self, raw: &mut Vec<u8>) -> io::Result<u8> {
        self.check_room(1)?;
        let mut octet = [0u8; 1];
        self.inner.read_exact(&mut octet)?;
        self.position += 1;
        raw.push(octet[0]);
        Ok(octet[0])
    }

    fn skip(&mut self, count: u64) -> io::Result<()> {
        let skipped = io::copy(&mut (&mut self.inner).take(count), &mut io::sink())?;
        self.position += skipped;
        if skipped != count {
            return Err(unexpected_eof());
        }
        Ok(())
    }

    fn reserve(&self, buffer: &[u8], more: usize) -> io::Result<()> {
        let limit = self
            .options
            .max_content_len()
            .saturating_add(HEADER_ALLOWANCE);
        if buffer.len().saturating_add(more) > limit {
            return Err(invalid(Asn1Error::ContentLengthExceeded));
        }
        Ok(())
    }

    // Appends the contents of a value whose header is already in `buffer`,
    // following an indefinite length to its end-of-contents octets
    fn read_contents(
        &mut self,
        constructed: bool,
        length: Asn1Length,
        buffer: &mut Vec<u8>,
        depth: u32,
    ) -> io::Result<()> {
        if depth > self.options.depth() {
            return Err(invalid(Asn1Error::DepthExceeded));
        }
        self.reserve(buffer, 0)?;
        match length {
            Asn1Length::Definite(len) => {
                if len > self.options.max_content_len() {
                    return Err(invalid(Asn1Error::ContentLengthExceeded));
                }
                self.reserve(buffer, len)?;
                self.check_room(len as u64)?;
                // Grows with the octets that arrive, not with the length claimed
                let read = (&mut self.inner).take(len as u64).read_to_end(buffer)?;
                self.position += read as u64;
                if read != len {
                    return Err(unexpected_eof());
                }
                Ok(())
            }
            Asn1Length::Indefinite => {
                if !constructed {
                    return Err(invalid(Asn1Error::MalformedValue));
                }
                loop {
                    let tag = self.read_tag(buffer)?.ok_or_else(unexpected_eof)?;
                    let length = self.read_length(buffer)?;
                    if tag.as_bytes() == [0x00] {
                        if length != Asn1Length::Definite(0) {
                            return Err(invalid(Asn1Error::MalformedValue));
                        }
                        return Ok(());
                    }
                    self.read_contents(tag.is_constructed(), length, buffer, depth + 1)?;
                }
            }
        }
    }
}

/// The steps of [`Asn1Read`], at the level the cursor is at.
impl<R: Read> Asn1Read for Asn1Reader<R> {
    fn options(&self) -> &DecodingOptions {
        &self.options
    }

    fn read_header(&mut self) -> io::Result<Option<Asn1Tag>> {
        let level = self.cursor()?;
        let tag = self.header_at(level)?;
        if tag.is_none() {
            self.leave(level)?;
        }
        Ok(tag)
    }

    fn read_len(&mut self) -> io::Result<Asn1Length> {
        let level = self.levels.len() - 1;
        let length = self.len_at(level)?;
        self.body_at(level)?;
        Ok(length)
    }

    fn read_body(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let level = self.levels.len() - 1;
        if level == 0
            || self.levels[level - 1].step != Step::Opened
            || self.levels[level - 1].constructed
        {
            return Err(misuse(
                "read_body outside the contents of a primitive value",
            ));
        }
        self.raw_at(level, buf)
    }

    fn read_value<T: Decode>(&mut self) -> io::Result<Option<T>> {
        self.value(false)
    }

    /// Reads the length and contents octets as they come, after the
    /// identifier octets of `tag`, and decodes those very octets, so a type
    /// that keeps what it was read with keeps the input. The value is held to
    /// the decoding limits as [`read_value`](Asn1Read::read_value) holds it.
    /// A `tag` other than the identifier octets just read is
    /// `io::ErrorKind::InvalidInput` and reads nothing.
    fn read_value_with_header<T: Decode>(&mut self, tag: &Asn1Tag) -> io::Result<T> {
        let level = self.levels.len() - 1;
        let buffer = self.guarded(|reader| {
            let current = reader.expect(
                level,
                &[Step::Len],
                "read_value_with_header right after read_header",
            )?;
            if tag.as_bytes() != reader.header.as_slice() {
                return Err(misuse(
                    "read_value_with_header with another tag than the header read",
                ));
            }
            let mut buffer = tag.as_bytes().to_vec();
            let length = reader.read_length(&mut buffer)?;
            reader.value_end(current.constructed, length)?;
            let depth = u32::try_from(level).unwrap_or(u32::MAX);
            reader.read_contents(current.constructed, length, &mut buffer, depth)?;
            reader.levels[level].step = Step::Header;
            Ok(buffer)
        })?;
        let (used, value) = T::decode(&buffer, &self.options).map_err(invalid)?;
        if used != buffer.len() {
            return Err(invalid(Asn1Error::TrailingData));
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use std::io;

    use super::Asn1Reader;
    use crate::io::Asn1Length;
    use crate::io::Asn1Read;
    use crate::{Asn1Boolean, Asn1Error, Asn1Integer, Asn1Object, DecodingOptions};

    fn open(data: &[u8]) -> Asn1Reader<&[u8]> {
        Asn1Reader::new(data, DecodingOptions::default())
    }

    fn tag(reader: &mut Asn1Reader<&[u8]>) -> Option<Vec<u8>> {
        reader
            .read_header()
            .unwrap()
            .map(|tag| tag.as_bytes().to_vec())
    }

    #[test]
    fn values_are_read_back_to_back_until_the_input_ends() {
        let mut reader = open(&[0x02, 0x01, 0x05, 0x01, 0x01, 0xFF]);
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(5))
        );
        assert_eq!(
            reader.read_value::<Asn1Boolean>().unwrap(),
            Some(Asn1Boolean::from(true))
        );
        assert_eq!(reader.read_value::<Asn1Integer>().unwrap(), None);
        assert_eq!(reader.read_header().unwrap(), None);
    }

    #[test]
    fn the_cursor_goes_into_a_constructed_value_and_back_out_at_its_end() {
        // SEQUENCE { SEQUENCE { INTEGER 1 }, INTEGER 2 }, INTEGER 3
        let mut reader = open(&[
            0x30, 0x08, 0x30, 0x03, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03,
        ]);
        assert_eq!(tag(&mut reader), Some(vec![0x30]));
        reader.read_len().unwrap();
        assert_eq!(tag(&mut reader), Some(vec![0x30]));
        reader.read_len().unwrap();
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(1))
        );
        assert_eq!(tag(&mut reader), None);
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(2))
        );
        assert_eq!(reader.read_value::<Asn1Integer>().unwrap(), None);
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(3))
        );
    }

    #[test]
    fn an_indefinite_value_ends_at_its_end_of_contents_octets() {
        let mut reader = open(&[0x30, 0x80, 0x02, 0x01, 0x07, 0x00, 0x00, 0x05, 0x00]);
        assert_eq!(tag(&mut reader), Some(vec![0x30]));
        assert_eq!(reader.read_len().unwrap(), Asn1Length::Indefinite);
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(7))
        );
        assert_eq!(tag(&mut reader), None);
        assert_eq!(tag(&mut reader), Some(vec![0x05]));
    }

    #[test]
    fn the_contents_of_a_primitive_value_are_read_in_parts_or_skipped() {
        let mut reader = open(&[
            0x04, 0x03, b'a', b'b', b'c', 0x04, 0x02, b'x', b'y', 0x05, 0x00,
        ]);
        assert_eq!(tag(&mut reader), Some(vec![0x04]));
        assert_eq!(reader.read_len().unwrap(), Asn1Length::Definite(3));
        let mut buffer = [0u8; 2];
        assert_eq!(reader.read_body(&mut buffer).unwrap(), 2);
        assert_eq!(&buffer, b"ab");
        assert_eq!(reader.read_body(&mut buffer).unwrap(), 1);
        assert_eq!(buffer[0], b'c');
        assert_eq!(reader.read_body(&mut buffer).unwrap(), 0);
        // The next OCTET STRING is left unread and skipped
        assert_eq!(tag(&mut reader), Some(vec![0x04]));
        reader.read_len().unwrap();
        assert_eq!(tag(&mut reader), Some(vec![0x05]));
    }

    #[test]
    fn contents_out_of_place_are_refused_without_failing_the_reader() {
        let mut reader = open(&[0x30, 0x03, 0x02, 0x01, 0x05]);
        let refused = |result: io::Result<usize>| {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        };
        refused(reader.read_body(&mut [0u8; 4]));
        assert_eq!(tag(&mut reader), Some(vec![0x30]));
        reader.read_len().unwrap();
        refused(reader.read_body(&mut [0u8; 4]));
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(5))
        );
    }

    #[test]
    fn a_length_past_the_limit_is_refused_before_its_contents() {
        let options = DecodingOptions::new(32, 4, 65536);
        let mut reader = Asn1Reader::new(&[0x04, 0x05, 1, 2, 3, 4, 5][..], options);
        assert_eq!(tag(&mut reader), Some(vec![0x04]));
        let error = reader.read_len().unwrap_err();
        assert_eq!(
            error.get_ref().and_then(|e| e.downcast_ref::<Asn1Error>()),
            Some(&Asn1Error::ContentLengthExceeded)
        );
    }

    #[test]
    fn input_cut_short_fails_the_reader_from_then_on() {
        let mut reader = open(&[0x30, 0x80, 0x02, 0x01]);
        assert_eq!(tag(&mut reader), Some(vec![0x30]));
        reader.read_len().unwrap();
        let error = reader.read_value::<Asn1Integer>().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(
            reader.read_header().unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn read_value_der_refuses_ber_and_read_object_takes_any_value() {
        let mut reader = open(&[0x01, 0x01, 0x01, 0x30, 0x03, 0x02, 0x01, 0x09]);
        let error = reader.read_value_der::<Asn1Boolean>().unwrap_err();
        assert_eq!(
            error.get_ref().and_then(|e| e.downcast_ref::<Asn1Error>()),
            Some(&Asn1Error::NotDer)
        );
        assert!(matches!(
            reader.read_object().unwrap(),
            Some(Asn1Object::SequenceOf(_))
        ));
    }

    // An Asn1Read that keeps the provided read_value_with_header
    struct Plain<'a>(&'a mut Asn1Reader<&'static [u8]>);

    impl Asn1Read for Plain<'_> {
        fn options(&self) -> &DecodingOptions {
            self.0.options()
        }

        fn read_header(&mut self) -> io::Result<Option<crate::io::Asn1Tag>> {
            self.0.read_header()
        }

        fn read_len(&mut self) -> io::Result<Asn1Length> {
            self.0.read_len()
        }

        fn read_body(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read_body(buf)
        }

        fn read_value<T: crate::Decode>(&mut self) -> io::Result<Option<T>> {
            self.0.read_value()
        }
    }

    #[test]
    fn a_value_told_apart_by_its_header_is_decoded_from_the_octets_read() {
        // OCTET STRING with a long-form length, then INTEGER 5
        let mut reader = open(&[0x04, 0x81, 0x02, b'A', b'B', 0x02, 0x01, 0x05]);
        let tag = reader.read_header().unwrap().unwrap();
        let any: crate::Asn1Any = reader.read_value_with_header(&tag).unwrap();
        assert_eq!(any.raw(), [0x04, 0x81, 0x02, b'A', b'B']);
        assert_eq!(
            reader.read_value::<Asn1Integer>().unwrap(),
            Some(Asn1Integer::from(5))
        );
    }

    #[test]
    fn the_provided_method_decodes_the_same_value_under_a_shortest_definite_length() {
        static INPUT: [u8; 11] = [
            0x30, 0x80, 0x02, 0x01, 0x07, 0x00, 0x00, // SEQUENCE of indefinite length
            0x04, 0x81, 0x01, b'A', // OCTET STRING with a long-form length
        ];
        let mut reader = Asn1Reader::new(&INPUT[..], DecodingOptions::default());
        let mut plain = Plain(&mut reader);

        let tag = plain.read_header().unwrap().unwrap();
        let sequence: crate::Asn1Any = plain.read_value_with_header(&tag).unwrap();
        assert_eq!(sequence.raw(), [0x30, 0x03, 0x02, 0x01, 0x07]);

        let tag = plain.read_header().unwrap().unwrap();
        let octets: crate::Asn1OctetString = plain.read_value_with_header(&tag).unwrap();
        assert_eq!(octets.as_bytes(), b"A");
        assert_eq!(plain.read_header().unwrap(), None);
    }

    #[test]
    fn a_tag_other_than_the_header_read_or_a_value_of_another_type_is_refused() {
        // BOOLEAN TRUE, INTEGER 5, INTEGER 6
        let mut reader = open(&[0x01, 0x01, 0xFF, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06]);
        let boolean = reader.read_header().unwrap().unwrap();
        assert!(
            reader
                .read_value_with_header::<Asn1Boolean>(&boolean)
                .unwrap()
                .is_true()
        );

        let tag = reader.read_header().unwrap().unwrap();
        let constructed = open(&[0x30, 0x00]).read_header().unwrap().unwrap();
        for other in [&boolean, &constructed] {
            assert_eq!(
                reader
                    .read_value_with_header::<Asn1Boolean>(other)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        // A refused tag reads nothing, so the header read is still waiting
        assert_eq!(
            reader.read_value_with_header::<Asn1Integer>(&tag).unwrap(),
            Asn1Integer::from(5)
        );

        let tag = reader.read_header().unwrap().unwrap();
        assert_eq!(
            reader
                .read_value_with_header::<Asn1Boolean>(&tag)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        // The value was read whole, so the reader goes on
        assert_eq!(reader.read_header().unwrap(), None);
    }
}
