use std::borrow::BorrowMut;
use std::io::{self, Write};
use std::marker::PhantomData;

use crate::{Asn1Length, Asn1Writer};

/// An OCTET STRING written through [`Write`] in segments: the constructed form
/// with an indefinite length, each segment a `04` the size of the buffer.
///
/// `A` is the [`Asn1Writer`] itself or `&mut Asn1Writer`; `finish` gives it back.
///
/// # Examples
///
/// ```
/// use std::io::{self, Write};
/// use tc_asn1::io::Asn1OctetWriter;
/// use tc_asn1::{Asn1Length, Asn1Writer};
///
/// // The output may be a file or a socket; a Vec here
/// let mut writer = Asn1Writer::new(Vec::new());
///
/// // Inside a SEQUENCE
/// writer.begin(&[0x30], Asn1Length::Indefinite)?;
///
/// // Lend the writer; contents of unknown size are written as they come
/// let mut octets = Asn1OctetWriter::with_writer(&mut writer);
/// octets.init()?;
/// let mut source: &[u8] = b"contents of unknown size";
/// io::copy(&mut source, &mut octets)?;
/// octets.write_all(b", and more")?;
/// octets.finish()?;
///
/// // After finish the writer is back at the SEQUENCE, ready for the next field
/// writer.end()?;
/// let encoded = writer.into_inner();
///
/// // A buffer of your own, which may live on the stack, under [0] IMPLICIT
/// let mut writer = Asn1Writer::new(Vec::new());
/// let mut buffer = [0u8; 512];
/// let mut octets = Asn1OctetWriter::new(&mut writer, &[0xA0], &mut buffer);
/// octets.init()?;
/// octets.write_all(b"encrypted content")?;
/// octets.finish()?;
///
/// // Hand the writer over: finish gives it back
/// let mut octets = Asn1OctetWriter::with_writer(Asn1Writer::new(Vec::new()));
/// octets.init()?;
/// octets.write_all(b"hi")?;
/// let encoded = octets.finish()?.into_inner();
/// assert_eq!(encoded, [0x24, 0x80, 0x04, 0x02, b'h', b'i', 0x00, 0x00]);
/// # Ok::<(), io::Error>(())
/// ```
pub struct Asn1OctetWriter<W: Write, A: BorrowMut<Asn1Writer<W>>, B: AsMut<[u8]> = Vec<u8>> {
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

impl<W: Write, A: BorrowMut<Asn1Writer<W>>> Asn1OctetWriter<W, A> {
    /// The size of the segments [`with_writer`](Self::with_writer) and
    /// [`with_tag`](Self::with_tag) cut, 1000 octets, the default of Bouncy
    /// Castle's `BerOctetStringGenerator`.
    pub const DEFAULT_BUFFER_SIZE: usize = 1000;

    /// [`new`](Self::new) for an OCTET STRING, `24`, with a buffer of
    /// [`DEFAULT_BUFFER_SIZE`](Self::DEFAULT_BUFFER_SIZE) octets it
    /// allocates. Constant time: writes nothing.
    pub fn with_writer(writer: A) -> Self {
        Self::with_tag(writer, &[0x24])
    }

    /// [`new`](Self::new) under the constructed identifier octets `tag`, with
    /// a buffer of [`DEFAULT_BUFFER_SIZE`](Self::DEFAULT_BUFFER_SIZE) octets
    /// it allocates. Constant time: writes nothing.
    pub fn with_tag(writer: A, tag: &[u8]) -> Self {
        Self::new(writer, tag, vec![0u8; Self::DEFAULT_BUFFER_SIZE])
    }
}

impl<W: Write, A: BorrowMut<Asn1Writer<W>>, B: AsMut<[u8]>> Asn1OctetWriter<W, A, B> {
    /// `tag` is the constructed identifier octets: `24` for an OCTET STRING,
    /// or `A0` for the `[0] IMPLICIT OCTET STRING` that CMS gives encrypted
    /// content. Segments the size of `buffer` follow, universal OCTET STRINGs
    /// whatever `tag` is. Nothing is checked or written until
    /// [`init`](Self::init). Constant time: writes nothing.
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
            return Err(misuse("init once, before writing"));
        }
        if self.tag.first().is_none_or(|first| first & 0x20 == 0) {
            return Err(misuse(
                "identifier octets not constructed for a segmented OCTET STRING",
            ));
        }
        if self.buffer.as_mut().is_empty() {
            return Err(misuse("segments of no octets"));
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

    /// Writes the last segment and the end, and gives the writer back.
    /// Before [`init`](Self::init) it is `InvalidInput`.
    pub fn finish(mut self) -> io::Result<A> {
        if !self.started {
            return Err(misuse("finish after init"));
        }
        let mut writer = self.writer.take().expect("present until finish");
        let out = writer.borrow_mut();
        if self.filled > 0 {
            write_segment(out, &self.buffer.as_mut()[..self.filled])?;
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

fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl<W: Write, A: BorrowMut<Asn1Writer<W>>, B: AsMut<[u8]>> Write for Asn1OctetWriter<W, A, B> {
    /// Before [`init`](Asn1OctetWriter::init) it is `InvalidInput`.
    fn write(&mut self, octets: &[u8]) -> io::Result<usize> {
        if !self.started {
            return Err(misuse("write after init"));
        }
        let size = self.buffer.as_mut().len();
        let mut rest = octets;
        while !rest.is_empty() {
            if self.filled == 0 && rest.len() >= size {
                let (segment, after) = rest.split_at(size);
                write_segment(self.out(), segment)?;
                rest = after;
                continue;
            }
            let taken = rest.len().min(size - self.filled);
            let filled = self.filled;
            self.buffer.as_mut()[filled..filled + taken].copy_from_slice(&rest[..taken]);
            self.filled += taken;
            rest = &rest[taken..];
            if self.filled == size {
                let writer = self.writer.as_mut().expect("present until finish");
                write_segment(writer.borrow_mut(), self.buffer.as_mut())?;
                self.filled = 0;
            }
        }
        Ok(octets.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out().flush()
    }
}

#[cfg(feature = "zeroize")]
impl<W: Write, A: BorrowMut<Asn1Writer<W>>, B: AsMut<[u8]>> Drop for Asn1OctetWriter<W, A, B> {
    fn drop(&mut self) {
        tc_zeroize::Zeroize::zeroize(self.buffer.as_mut());
    }
}

fn write_segment<W: Write>(writer: &mut Asn1Writer<W>, octets: &[u8]) -> io::Result<()> {
    writer.primitive(&[0x04], Asn1Length::Definite(octets.len() as u64))?;
    writer.value(octets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Asn1Constructed, Asn1Null, Asn1OctetString, Decode, DecodingOptions, Encode};

    fn segments(encoding: &[u8]) -> (Vec<usize>, Vec<u8>) {
        let (read, value) =
            Asn1Constructed::<Asn1OctetString>::decode(encoding, &DecodingOptions::default())
                .unwrap();
        assert_eq!(read, encoding.len());
        let lengths = value.items().iter().map(|s| s.as_bytes().len()).collect();
        let contents = value
            .items()
            .iter()
            .flat_map(|s| s.as_bytes().to_vec())
            .collect();
        (lengths, contents)
    }

    #[test]
    fn a_reader_is_cut_into_segments_of_the_buffer_size_whatever_it_reads() {
        // A reader giving at most 7 octets at a time
        struct Trickle<'a>(&'a [u8]);
        impl io::Read for Trickle<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = buf.len().min(7).min(self.0.len());
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        let content: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        let mut writer = Asn1Writer::new(Vec::new());
        let mut octets = Asn1OctetWriter::new(&mut writer, &[0x24], vec![0u8; 4096]);
        octets.init().unwrap();
        let read = io::copy(&mut Trickle(&content), &mut octets).unwrap();
        octets.finish().unwrap();

        assert_eq!(read, 10_000);
        let (lengths, contents) = segments(&writer.into_inner());
        assert_eq!(lengths, [4096, 4096, 1808]);
        assert_eq!(contents, content);
    }

    #[test]
    fn writes_of_any_size_give_segments_of_the_buffer_size() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut buffer = [0u8; 3];
        let mut octets = Asn1OctetWriter::new(&mut writer, &[0x24], &mut buffer);
        octets.init().unwrap();
        octets.write_all(b"a").unwrap();
        octets.write_all(b"bcdefgh").unwrap();
        octets.write_all(b"").unwrap();
        octets.write_all(b"ij").unwrap();
        octets.finish().unwrap();

        let (lengths, contents) = segments(&writer.into_inner());
        assert_eq!(lengths, [3, 3, 3, 1]);
        assert_eq!(contents, b"abcdefghij");
    }

    #[test]
    fn an_implicit_tag_marks_the_outside_and_the_segments_stay_octet_strings() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut buffer = [0u8; 2];
        let mut octets = Asn1OctetWriter::new(&mut writer, &[0xA0], &mut buffer);
        octets.init().unwrap();
        octets.write_all(b"abc").unwrap();
        octets.finish().unwrap();
        assert_eq!(
            writer.into_inner(),
            [
                0xA0, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c', 0x00, 0x00
            ]
        );
    }

    #[test]
    fn with_writer_and_with_tag_allocate_segments_of_1000_octets() {
        let content = [7u8; 2500];
        let mut writer = Asn1Writer::new(Vec::new());
        let mut octets = Asn1OctetWriter::with_writer(&mut writer);
        octets.init().unwrap();
        octets.write_all(&content).unwrap();
        octets.finish().unwrap();
        let (lengths, contents) = segments(&writer.into_inner());
        assert_eq!(lengths, [1000, 1000, 500]);
        assert_eq!(contents, content);

        let mut writer = Asn1Writer::new(Vec::new());
        let mut octets = Asn1OctetWriter::with_tag(&mut writer, &[0xA0]);
        octets.init().unwrap();
        octets.write_all(b"abc").unwrap();
        octets.finish().unwrap();
        assert_eq!(
            writer.into_inner(),
            [0xA0, 0x80, 0x04, 0x03, b'a', b'b', b'c', 0x00, 0x00]
        );
    }

    #[test]
    fn an_owned_writer_comes_back_from_finish() {
        let mut octets = Asn1OctetWriter::with_writer(Asn1Writer::new(Vec::new()));
        octets.init().unwrap();
        octets.write_all(b"hi").unwrap();
        let writer = octets.finish().unwrap();
        assert_eq!(
            writer.into_inner(),
            [0x24, 0x80, 0x04, 0x02, b'h', b'i', 0x00, 0x00]
        );
    }

    #[test]
    fn no_contents_give_an_empty_segmented_octet_string() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut octets = Asn1OctetWriter::with_writer(&mut writer);
        octets.init().unwrap();
        octets.finish().unwrap();
        assert_eq!(writer.into_inner(), [0x24, 0x80, 0x00, 0x00]);
    }

    #[test]
    fn a_primitive_tag_and_an_empty_buffer_are_refused_by_init_with_nothing_written() {
        let refused = |tag: &[u8], buffer: &mut [u8]| {
            let mut writer = Asn1Writer::new(Vec::new());
            let mut octets = Asn1OctetWriter::new(&mut writer, tag, buffer);
            let error = octets.init().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            drop(octets);
            assert!(writer.into_inner().is_empty());
        };
        refused(&[0x04], &mut [0u8; 16]);
        refused(&[0x24], &mut []);
    }

    #[test]
    fn new_writes_nothing_and_writing_waits_for_init() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut octets = Asn1OctetWriter::with_writer(&mut writer);
        let error = octets.write(b"abc").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        octets.init().unwrap();
        let error = octets.init().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        octets.finish().unwrap();
        assert_eq!(writer.into_inner(), [0x24, 0x80, 0x00, 0x00]);

        let mut writer = Asn1Writer::new(Vec::new());
        let error = Asn1OctetWriter::with_writer(&mut writer)
            .finish()
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(writer.into_inner().is_empty());
    }

    #[test]
    fn a_writer_left_without_finish_leaves_its_value_open() {
        let mut writer = Asn1Writer::new(Vec::new());
        {
            let mut octets = Asn1OctetWriter::with_writer(&mut writer);
            octets.init().unwrap();
            octets.write_all(b"abc").unwrap();
        }
        // The cursor is still inside the OCTET STRING; the buffered octets are lost
        writer.end().unwrap();
        assert_eq!(writer.into_inner(), [0x24, 0x80, 0x00, 0x00]);
    }

    #[test]
    fn the_segments_go_inside_the_value_around_them() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut buffer = [0u8; 2];
        writer.begin(&[0x30], Asn1Length::Indefinite).unwrap();
        let mut octets = Asn1OctetWriter::new(&mut writer, &[0x24], &mut buffer);
        octets.init().unwrap();
        octets.write_all(b"abc").unwrap();
        octets.finish().unwrap();
        Asn1Null
            .encode_to_writer(&crate::EncodingOptions::BER, &mut writer)
            .unwrap();
        writer.end().unwrap();
        assert_eq!(
            writer.into_inner(),
            [
                0x30, 0x80, // SEQUENCE
                0x24, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c', 0x00, 0x00, // contents
                0x05, 0x00, 0x00, 0x00,
            ]
        );
    }

    #[test]
    fn segments_that_run_past_a_definite_outer_length_are_refused() {
        let mut writer = Asn1Writer::new(Vec::new());
        writer.begin(&[0x30], Asn1Length::Definite(4)).unwrap();
        let mut octets = Asn1OctetWriter::with_writer(&mut writer);
        octets.init().unwrap();
        octets.write_all(b"abc").unwrap();
        assert!(octets.finish().is_err());
    }

    #[cfg(feature = "zeroize")]
    #[test]
    fn a_buffer_lent_is_wiped_on_drop() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut buffer = [0u8; 8];
        {
            let mut octets = Asn1OctetWriter::new(&mut writer, &[0x24], &mut buffer);
            octets.init().unwrap();
            octets.write_all(b"secret").unwrap();
            octets.finish().unwrap();
        }
        assert_eq!(buffer, [0u8; 8]);
    }
}
