use std::io::{self, Write};
use std::vec;
use std::vec::Vec;

use tc_asn1::io::{Asn1Length, Asn1Write};

use super::field::{Lent, failed};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Open,
    Ended,
    Failed,
}

// 跟 tc_asn1 的 Asn1OctetWriter 一樣切段，差別是 end 不吃掉自己，父 writer 之後收回 &mut T
pub struct Asn1OctetWriter<'a, T: Asn1Write + ?Sized> {
    writer: &'a mut T,
    buffer: Vec<u8>,
    filled: usize,
    step: Step,
}

impl<'a, T: Asn1Write + ?Sized> Asn1OctetWriter<'a, T> {
    pub const DEFAULT_BUFFER_SIZE: usize = 1000;

    pub fn with_writer(writer: &'a mut T) -> io::Result<Self> {
        Self::with_tag(writer, &[0x24])
    }

    pub fn with_tag(writer: &'a mut T, tag: &[u8]) -> io::Result<Self> {
        if writer.options().is_canonical() {
            return Err(misuse("a segmented OCTET STRING under DER or CER"));
        }
        if tag.first().is_none_or(|first| first & 0x20 == 0) {
            return Err(misuse(
                "identifier octets not constructed for a segmented OCTET STRING",
            ));
        }
        writer.write_header(tag)?;
        writer.write_len(Asn1Length::Indefinite)?;
        Ok(Self {
            writer,
            buffer: vec![0; Self::DEFAULT_BUFFER_SIZE],
            filled: 0,
            step: Step::Open,
        })
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            if this.filled > 0 {
                write_segment(this.writer, &this.buffer[..this.filled])?;
                this.filled = 0;
            }
            this.writer.write_foot()?;
            this.step = Step::Ended;
            Ok(())
        })
    }

    // 讀寫出錯後停在 Failed，之後都拒絕；end 之後再寫是呼叫順序錯誤
    fn guard<V>(&mut self, f: impl FnOnce(&mut Self) -> io::Result<V>) -> io::Result<V> {
        match self.step {
            Step::Failed => return Err(failed()),
            Step::Ended => return Err(misuse("nothing after end")),
            Step::Open => {}
        }
        let result = f(self);
        if result.is_err() {
            self.step = Step::Failed;
        }
        result
    }
}

impl<T: Asn1Write + ?Sized> Write for Asn1OctetWriter<'_, T> {
    fn write(&mut self, octets: &[u8]) -> io::Result<usize> {
        self.guard(|this| {
            let size = this.buffer.len();
            let mut rest = octets;
            while !rest.is_empty() {
                if this.filled == 0 && rest.len() >= size {
                    let (segment, after) = rest.split_at(size);
                    write_segment(this.writer, segment)?;
                    rest = after;
                    continue;
                }
                let taken = rest.len().min(size - this.filled);
                this.buffer[this.filled..this.filled + taken].copy_from_slice(&rest[..taken]);
                this.filled += taken;
                rest = &rest[taken..];
                if this.filled == size {
                    write_segment(this.writer, &this.buffer)?;
                    this.filled = 0;
                }
            }
            Ok(octets.len())
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

fn write_segment<T: Asn1Write + ?Sized>(writer: &mut T, octets: &[u8]) -> io::Result<()> {
    writer.write_header(&[0x04])?;
    writer.write_len(Asn1Length::Definite(octets.len()))?;
    writer.write_body(octets)
}

fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl<'a, T: Asn1Write + ?Sized> Lent<'a, T> for Asn1OctetWriter<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        Some(self.writer)
    }
}
