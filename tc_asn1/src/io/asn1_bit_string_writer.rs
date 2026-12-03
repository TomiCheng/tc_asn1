use std::borrow::BorrowMut;
use std::io::{self, Write};
use std::marker::PhantomData;

use crate::{Asn1Length, Asn1Writer};

// 用 Write 寫出分段的 BIT STRING：外層不定長的建構形式，每段是 03，
// 未用位元數在 finish 時寫進最後一段
// A 可以是 Asn1Writer 本身或 &mut Asn1Writer，finish 時交還
pub struct Asn1BitStringWriter<W: Write, A: BorrowMut<Asn1Writer<W>>, B: AsMut<[u8]> = Vec<u8>> {
    // finish 時取出；Drop 要清緩衝區，所以不能直接搬出欄位
    writer: Option<A>,
    buffer: B,
    // 緩衝區開頭還沒寫出的 bytes 數
    filled: usize,
    _write: PhantomData<W>,
}

impl<W: Write, A: BorrowMut<Asn1Writer<W>>> Asn1BitStringWriter<W, A> {
    pub const DEFAULT_BUFFER_SIZE: usize = 1000;

    pub fn with_writer(writer: A) -> io::Result<Self> {
        Self::with_tag(writer, &[0x23])
    }

    pub fn with_tag(writer: A, tag: &[u8]) -> io::Result<Self> {
        Self::new(writer, tag, vec![0u8; Self::DEFAULT_BUFFER_SIZE])
    }
}

impl<W: Write, A: BorrowMut<Asn1Writer<W>>, B: AsMut<[u8]>> Asn1BitStringWriter<W, A, B> {
    pub fn new(mut writer: A, tag: &[u8], mut buffer: B) -> io::Result<Self> {
        if tag.first().is_none_or(|first| first & 0x20 == 0) {
            return Err(refused(
                "identifier octets not constructed for a segmented BIT STRING",
            ));
        }
        if buffer.as_mut().is_empty() {
            return Err(refused("segments of no octets"));
        }
        writer.borrow_mut().begin(tag, Asn1Length::Indefinite)?;
        Ok(Self {
            writer: Some(writer),
            buffer,
            filled: 0,
            _write: PhantomData,
        })
    }

    // 寫出最後一段（帶未用位元數）與結尾，交還 writer
    pub fn finish(mut self, unused: u8) -> io::Result<A> {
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
    fn write(&mut self, octets: &[u8]) -> io::Result<usize> {
        let size = self.buffer.as_mut().len();
        let mut rest = octets;
        while !rest.is_empty() {
            if self.filled == size {
                let writer = self.writer.as_mut().expect("present until finish");
                write_segment(writer.borrow_mut(), 0, self.buffer.as_mut())?;
                self.filled = 0;
            }
            // 剩下超過一個緩衝區時直接寫一段，保證最後一段一定有資料可帶未用位元數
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
        let bits = Asn1BitStringWriter::with_writer(&mut writer).unwrap();
        assert_eq!(
            bits.finish(1).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );

        let mut writer = Asn1Writer::new(Vec::new());
        let mut bits = Asn1BitStringWriter::with_writer(&mut writer).unwrap();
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
            let error = Asn1BitStringWriter::new(&mut writer, tag, buffer)
                .err()
                .unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(writer.into_inner().is_empty());
        };
        refused(&[0x03], &mut [0u8; 16]);
        refused(&[0x23], &mut []);
    }

    #[test]
    fn an_owned_writer_comes_back_from_finish() {
        let mut bits = Asn1BitStringWriter::with_tag(Asn1Writer::new(Vec::new()), &[0xA1]).unwrap();
        bits.write_all(&[0xF0]).unwrap();
        let writer = bits.finish(4).unwrap();
        assert_eq!(
            writer.into_inner(),
            [0xA1, 0x80, 0x03, 0x02, 0x04, 0xF0, 0x00, 0x00]
        );
    }

    #[cfg(feature = "zeroize")]
    #[test]
    fn a_buffer_lent_is_wiped_on_drop() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut buffer = [0u8; 8];
        {
            let mut bits = Asn1BitStringWriter::new(&mut writer, &[0x23], &mut buffer).unwrap();
            bits.write_all(b"secret").unwrap();
            bits.finish(0).unwrap();
        }
        assert_eq!(buffer, [0u8; 8]);
    }
}
