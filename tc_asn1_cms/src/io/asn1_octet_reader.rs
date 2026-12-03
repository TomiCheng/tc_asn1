use std::io::{self, Read};

use tc_asn1::Asn1Error;
use tc_asn1::io::Asn1Read;

use super::field::{Lent, failed, invalid, misuse};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Open,
    Ended,
    Failed,
}

// 跟 tc_asn1 的 Asn1OctetReader 一樣把分段讀成一條串流，差別是 end 不吃掉自己，父 reader 之後收回 &mut T
pub struct Asn1OctetReader<'a, T: Asn1Read + ?Sized> {
    reader: &'a mut T,
    in_octets: bool,
    depth: usize,
    step: Step,
}

impl<'a, T: Asn1Read + ?Sized> Asn1OctetReader<'a, T> {
    pub fn with_reader(reader: &'a mut T) -> io::Result<Self> {
        Self::new(reader, &[0x24])
    }

    // tag 是建構形式；也接受對應的原始形式（例如 24 與 04、A0 與 80）
    pub fn new(reader: &'a mut T, tag: &[u8]) -> io::Result<Self> {
        let Some((first, rest)) = tag.split_first().filter(|(first, _)| *first & 0x20 != 0) else {
            return Err(misuse(
                "identifier octets not constructed for an OCTET STRING",
            ));
        };
        let read = reader
            .read_header()?
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        let read = read.as_bytes();
        let constructed = if read == tag {
            true
        } else if read.split_first() == Some((&(first & !0x20), rest)) {
            false
        } else {
            return Err(invalid(Asn1Error::UnexpectedTag));
        };
        reader.read_len()?;
        Ok(Self {
            reader,
            in_octets: !constructed,
            depth: usize::from(constructed),
            step: Step::Open,
        })
    }

    // 沒讀完的內容略過，讀到 OCTET STRING 結尾
    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            let mut buffer = [0u8; 1024];
            while this.read_octets(&mut buffer)? > 0 {}
            this.step = Step::Ended;
            Ok(())
        })
    }

    fn read_octets(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.in_octets {
                let read = self.reader.read_body(buf)?;
                if read > 0 {
                    return Ok(read);
                }
                self.in_octets = false;
            }
            if self.depth == 0 {
                return Ok(0);
            }
            match self.reader.read_header()? {
                None => self.depth -= 1,
                Some(tag) => {
                    let constructed = match tag.as_bytes() {
                        [0x04] => false,
                        [0x24] => true,
                        _ => return Err(invalid(Asn1Error::UnexpectedTag)),
                    };
                    self.reader.read_len()?;
                    if constructed {
                        self.depth += 1;
                    } else {
                        self.in_octets = true;
                    }
                }
            }
        }
    }

    // 讀出錯後停在 Failed，之後都拒絕；end 之後再讀是呼叫順序錯誤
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

impl<T: Asn1Read + ?Sized> Read for Asn1OctetReader<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.guard(|this| this.read_octets(buf))
    }
}

impl<'a, T: Asn1Read + ?Sized> Lent<'a, T> for Asn1OctetReader<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        Some(self.reader)
    }
}
