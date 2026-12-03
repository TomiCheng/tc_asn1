use std::borrow::BorrowMut;
use std::io::{self, Write};
use std::marker::PhantomData;

use crate::{Asn1Length, Asn1Writer};

/// A BIT STRING written through [`Write`] in segments: the constructed form
/// with an indefinite length, each segment a `03`, and the count of unused
/// bits written into the last segment by `finish`.
///
/// `A` is the [`Asn1Writer`] itself or `&mut Asn1Writer`; `finish` gives it back.
pub struct Asn1BitStringWriter<W: Write, A: BorrowMut<Asn1Writer<W>>, B: AsMut<[u8]> = Vec<u8>> {
    // Taken out by finish; Drop wipes the buffer, so fields cannot be moved out
    writer: Option<A>,
    // The constructed identifier octets init writes
    tag: Vec<u8>,
    buffer: B,
    // Whether init has written the header
    started: bool,
    // Octets at the start of the buffer not written yet
    filled: usize,
    _write: PhantomData<W>,
}

impl<W: Write, A: BorrowMut<Asn1Writer<W>>> Asn1BitStringWriter<W, A> {
    /// The size of the buffer [`with_writer`](Self::with_writer) and
    /// [`with_tag`](Self::with_tag) allocate, 1000 octets.
    pub const DEFAULT_BUFFER_SIZE: usize = 1000;

    /// [`new`](Self::new) for a BIT STRING, `23`, with a buffer of
    /// [`DEFAULT_BUFFER_SIZE`](Self::DEFAULT_BUFFER_SIZE) octets it
    /// allocates. Constant time: writes nothing.
    pub fn with_writer(writer: A) -> Self {
        Self::with_tag(writer, &[0x23])
    }

    /// [`new`](Self::new) under the constructed identifier octets `tag`, with
    /// a buffer of [`DEFAULT_BUFFER_SIZE`](Self::DEFAULT_BUFFER_SIZE) octets
    /// it allocates. Constant time: writes nothing.
    pub fn with_tag(writer: A, tag: &[u8]) -> Self {
        Self::new(writer, tag, vec![0u8; Self::DEFAULT_BUFFER_SIZE])
    }
}

impl<W: Write, A: BorrowMut<Asn1Writer<W>>, B: AsMut<[u8]>> Asn1BitStringWriter<W, A, B> {
    /// `tag` is the constructed identifier octets: `23` for a BIT STRING, or
    /// a context tag such as `A1` for an IMPLICIT one. Segments of up to the
    /// size of `buffer` follow, universal BIT STRINGs whatever `tag` is.
    /// Nothing is checked or written until [`init`](Self::init). Constant
    /// time: writes nothing.
    pub fn new(writer: A, tag: &[u8], buffer: B) -> Self {
        Self {
            writer: Some(writer),
            tag: tag.to_vec(),
            buffer,
            started: false,
            filled: 0,
            _write: PhantomData,
        }
    }

    /// Writes `tag` and an indefinite length as the next value of the writer.
    /// Called once, before writing. A `tag` that is not constructed, or an
    /// empty buffer, is `InvalidInput` with nothing written; other refusals
    /// are those of [`Asn1Writer::begin`]. Variable time, for public values
    /// only.
    pub fn init(&mut self) -> io::Result<()> {
        if self.started {
            return Err(refused("init once, before writing"));
        }
        if self.tag.first().is_none_or(|first| first & 0x20 == 0) {
            return Err(refused(
                "identifier octets not constructed for a segmented BIT STRING",
            ));
        }
        if self.buffer.as_mut().is_empty() {
            return Err(refused("segments of no octets"));
        }
        let tag = &self.tag;
        self.writer
            .as_mut()
            .expect("present until finish")
            .borrow_mut()
            .begin(tag, Asn1Length::Indefinite)?;
        self.started = true;
        Ok(())
    }

    /// Writes the last segment, with the count of unused bits, and the end, and
    /// gives the writer back. Before [`init`](Self::init) it is
    /// `InvalidInput`.
    pub fn finish(mut self, unused: u8) -> io::Result<A> {
        if !self.started {
            return Err(refused("finish after init"));
        }
        if unused > 7 || (self.filled == 0 && unused != 0) {
            return Err(refused("a count of unused bits over 7, or with no octets"));
        }
        let mut writer = self.writer.take().expect("present until finish");
        let out = writer.borrow_mut();
        if self.filled > 0 {
            write_segment(out, unused, &self.buffer.as_mut()[..self.filled])?;
        }
        out.end()?;
        Ok(writer)
    }

    fn out(&mut self) -> &mut Asn1Writer<W> {
        self.writer
            .as_mut()
            .expect("present until finish")
            .borrow_mut()
    }
}

impl<W: Write, A: BorrowMut<Asn1Writer<W>>, B: AsMut<[u8]>> Write for Asn1BitStringWriter<W, A, B> {
    /// Before [`init`](Asn1BitStringWriter::init) it is `InvalidInput`.
    fn write(&mut self, octets: &[u8]) -> io::Result<usize> {
        if !self.started {
            return Err(refused("write after init"));
        }
        let size = self.buffer.as_mut().len();
        let mut rest = octets;
        while !rest.is_empty() {
            if self.filled == size {
                let writer = self.writer.as_mut().expect("present until finish");
                write_segment(writer.borrow_mut(), 0, self.buffer.as_mut())?;
                self.filled = 0;
            }
            // With more than a buffer left, write a segment directly, so the last segment always has octets to carry the count
            if self.filled == 0 && rest.len() > size {
                let (segment, after) = rest.split_at(size);
                write_segment(self.out(), 0, segment)?;
                rest = after;
                continue;
            }
            let taken = rest.len().min(size - self.filled);
            let filled = self.filled;
            self.buffer.as_mut()[filled..filled + taken].copy_from_slice(&rest[..taken]);
            self.filled += taken;
            rest = &rest[taken..];
        }
        Ok(octets.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out().flush()
    }
}

#[cfg(feature = "zeroize")]
impl<W: Write, A: BorrowMut<Asn1Writer<W>>, B: AsMut<[u8]>> Drop for Asn1BitStringWriter<W, A, B> {
    fn drop(&mut self) {
        tc_zeroize::Zeroize::zeroize(self.buffer.as_mut());
    }
}

fn write_segment<W: Write>(
    writer: &mut Asn1Writer<W>,
    unused: u8,
    octets: &[u8],
) -> io::Result<()> {
    writer.primitive(&[0x03], Asn1Length::Definite(octets.len() as u64 + 1))?;
    writer.value(&[unused])?;
    writer.value(octets)
}

fn refused(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_count_it_cannot_carry_is_refused() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut bits = Asn1BitStringWriter::with_writer(&mut writer);
        bits.init().unwrap();
        assert_eq!(
            bits.finish(1).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );

        let mut writer = Asn1Writer::new(Vec::new());
        let mut bits = Asn1BitStringWriter::with_writer(&mut writer);
        bits.init().unwrap();
        bits.write_all(&[0xFF]).unwrap();
        assert_eq!(
            bits.finish(8).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn a_primitive_tag_and_an_empty_buffer_are_refused_with_nothing_written() {
        let refused = |tag: &[u8], buffer: &mut [u8]| {
            let mut writer = Asn1Writer::new(Vec::new());
            let mut bits = Asn1BitStringWriter::new(&mut writer, tag, buffer);
            let error = bits.init().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            drop(bits);
            assert!(writer.into_inner().is_empty());
        };
        refused(&[0x03], &mut [0u8; 16]);
        refused(&[0x23], &mut []);
    }

    #[test]
    fn an_owned_writer_comes_back_from_finish() {
        let mut bits = Asn1BitStringWriter::with_tag(Asn1Writer::new(Vec::new()), &[0xA1]);
        bits.init().unwrap();
        bits.write_all(&[0xF0]).unwrap();
        let writer = bits.finish(4).unwrap();
        assert_eq!(
            writer.into_inner(),
            [0xA1, 0x80, 0x03, 0x02, 0x04, 0xF0, 0x00, 0x00]
        );
    }

    #[test]
    fn new_writes_nothing_and_writing_waits_for_init() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut bits = Asn1BitStringWriter::with_writer(&mut writer);
        let error = bits.write(&[0xFF]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        bits.init().unwrap();
        let error = bits.init().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        bits.finish(0).unwrap();
        assert_eq!(writer.into_inner(), [0x23, 0x80, 0x00, 0x00]);

        let mut writer = Asn1Writer::new(Vec::new());
        let error = Asn1BitStringWriter::with_writer(&mut writer)
            .finish(0)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(writer.into_inner().is_empty());
    }

    #[cfg(feature = "zeroize")]
    #[test]
    fn a_buffer_lent_is_wiped_on_drop() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut buffer = [0u8; 8];
        {
            let mut bits = Asn1BitStringWriter::new(&mut writer, &[0x23], &mut buffer);
            bits.init().unwrap();
            bits.write_all(b"secret").unwrap();
            bits.finish(0).unwrap();
        }
        assert_eq!(buffer, [0u8; 8]);
    }
}
