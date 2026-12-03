use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;

use crate::asn1_error::Asn1Error;
use crate::decoding::tag_len;
use crate::{Asn1Length, Asn1Reader, Kind};

// 把 BIT STRING 的內容（不含未用位元數）當成一條 Read，分段也接成連續的 bytes
// A 可以是 Asn1Reader 本身或 &mut Asn1Reader，finish 時連同未用位元數交還
pub struct Asn1BitStringReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    reader: A,
    // 游標是否在某段的內容裡
    in_octets: bool,
    // 還在幾層分段裡；0 表示讀完
    depth: usize,
    // 最近一段的未用位元數
    unused: u8,
    // 是否已讀到結尾
    done: bool,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Asn1BitStringReader<R, A> {
    // read() 回 Begin 或 Primitive 之後呼叫，標籤為 BIT STRING
    pub fn with_reader(reader: A) -> io::Result<Self> {
        Self::new(reader, &[0x23])
    }

    // tag 給建構形式；讀到的若是它的基本形式也接受（IMPLICIT 標籤）
    pub fn new(mut reader: A, tag: &[u8]) -> io::Result<Self> {
        let (first, rest) = constructed(tag)?;
        let header = reader.borrow_mut().header();
        if header.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "new only after read gives Begin or Primitive",
            ));
        }
        let read = &header[..tag_len(header)];
        let constructed = if read == tag {
            true
        } else if read.split_first() == Some((&(first & !0x20), rest)) {
            false
        } else {
            return Err(Asn1Error::UnexpectedTag.into());
        };
        let mut bits = Self {
            reader,
            in_octets: false,
            depth: usize::from(constructed),
            unused: 0,
            done: false,
            _read: PhantomData,
        };
        if !constructed {
            bits.begin_segment()?;
        }
        Ok(bits)
    }

    // 讀到結尾後才有值
    pub fn unused_bits(&self) -> Option<u8> {
        self.done.then_some(self.unused)
    }

    // 跳過沒讀完的內容，交還 reader 與未用位元數；reader 停在這個值之後
    pub fn finish(mut self) -> io::Result<(A, u8)> {
        let mut buffer = [0u8; 1024];
        while self.read(&mut buffer)? > 0 {}
        Ok((self.reader, self.unused))
    }

    // 讀一段開頭的未用位元數
    fn begin_segment(&mut self) -> io::Result<()> {
        // 只有最後一段可以有未用位元
        if self.unused != 0 {
            return Err(Asn1Error::MalformedValue.into());
        }
        let reader = self.reader.borrow_mut();
        let Some(Asn1Length::Definite(length)) = reader.length() else {
            return Err(Asn1Error::MalformedValue.into());
        };
        let mut count = [0u8; 1];
        if length == 0 || reader.value(&mut count)? == 0 {
            return Err(Asn1Error::MalformedValue.into());
        }
        if count[0] > 7 || (length == 1 && count[0] != 0) {
            return Err(Asn1Error::MalformedValue.into());
        }
        self.unused = count[0];
        self.in_octets = true;
        Ok(())
    }
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Read for Asn1BitStringReader<R, A> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.done {
            return Ok(0);
        }
        loop {
            if self.in_octets {
                let read = self.reader.borrow_mut().value(buf)?;
                if read > 0 {
                    return Ok(read);
                }
                self.in_octets = false;
            }
            if self.depth == 0 {
                self.done = true;
                return Ok(0);
            }
            let reader = self.reader.borrow_mut();
            match reader.read()? {
                Some(Kind::End) => self.depth -= 1,
                Some(kind) => match (kind, reader.header().first()) {
                    (Kind::Begin, Some(0x23)) => self.depth += 1,
                    (Kind::Primitive, Some(0x03)) => self.begin_segment()?,
                    _ => return Err(Asn1Error::UnexpectedTag.into()),
                },
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
    }
}

fn constructed(tag: &[u8]) -> io::Result<(u8, &[u8])> {
    tag.split_first()
        .filter(|(first, _)| *first & 0x20 != 0)
        .map(|(first, rest)| (*first, rest))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "identifier octets not constructed for a BIT STRING",
            )
        })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::asn1_error::asn1_result;
    use crate::io::Asn1BitStringWriter;
    use crate::{
        Asn1BitString, Asn1Integer, Asn1Writer, Decode, DecodingOptions, Encode, EncodingOptions,
    };

    fn written(octets: &[u8], unused: u8, size: usize) -> Vec<u8> {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut bits = Asn1BitStringWriter::new(&mut writer, &[0x23], vec![0u8; size]).unwrap();
        bits.write_all(octets).unwrap();
        bits.finish(unused).unwrap();
        writer.into_inner()
    }

    fn started(encoding: &[u8]) -> Asn1Reader<&[u8]> {
        let mut reader = Asn1Reader::new(encoding, DecodingOptions::default());
        reader.read().unwrap();
        reader
    }

    fn read_back(encoding: &[u8], chunk: usize) -> io::Result<(Vec<u8>, Option<u8>)> {
        let mut reader = started(encoding);
        let mut bits = Asn1BitStringReader::with_reader(&mut reader)?;
        let mut octets = Vec::new();
        let mut buffer = vec![0u8; chunk];
        loop {
            let read = bits.read(&mut buffer)?;
            if read == 0 {
                return Ok((octets, bits.unused_bits()));
            }
            octets.extend_from_slice(&buffer[..read]);
        }
    }

    fn malformed(result: io::Result<(Vec<u8>, Option<u8>)>) {
        assert!(matches!(
            asn1_result(result),
            Err(Asn1Error::MalformedValue)
        ));
    }

    fn next_integer(reader: &mut Asn1Reader<&[u8]>) -> Asn1Integer {
        Asn1Integer::decode_from_reader(reader).unwrap()
    }

    #[test]
    fn what_the_writer_segments_the_reader_puts_back_with_its_unused_bits() {
        let octets: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        for (size, unused) in [(1, 0), (7, 3), (1000, 7), (4999, 1), (5000, 2), (6000, 0)] {
            let encoding = written(&octets, unused, size);
            for chunk in [1, 13, 4096] {
                assert_eq!(
                    read_back(&encoding, chunk).unwrap(),
                    (octets.clone(), Some(unused)),
                    "buffer {size}, chunk {chunk}"
                );
            }
        }
    }

    #[test]
    fn the_last_segment_carries_the_count_and_is_never_empty() {
        assert_eq!(
            written(&[0xAB, 0xCD], 4, 2),
            [0x23, 0x80, 0x03, 0x03, 0x04, 0xAB, 0xCD, 0x00, 0x00]
        );
        assert_eq!(
            written(&[0xAB, 0xCD, 0xEF], 1, 2),
            [
                0x23, 0x80, 0x03, 0x03, 0x00, 0xAB, 0xCD, 0x03, 0x02, 0x01, 0xEF, 0x00, 0x00
            ]
        );
        assert_eq!(written(&[], 0, 2), [0x23, 0x80, 0x00, 0x00]);
        assert_eq!(
            read_back(&written(&[], 0, 2), 8).unwrap(),
            (vec![], Some(0))
        );
    }

    #[test]
    fn a_primitive_value_is_read_whole_and_the_reader_goes_on() {
        let encoding = [0x03, 0x03, 0x06, 0xFF, 0xC0, 0x02, 0x01, 0x05];
        let mut reader = started(&encoding);
        let mut bits = Asn1BitStringReader::with_reader(&mut reader).unwrap();
        assert_eq!(bits.unused_bits(), None);
        let mut octets = Vec::new();
        bits.read_to_end(&mut octets).unwrap();
        assert_eq!((octets, bits.unused_bits()), (vec![0xFF, 0xC0], Some(6)));
        assert_eq!(next_integer(&mut reader), Asn1Integer::from(5));
    }

    #[test]
    fn inside_a_value_with_segments_inside_segments() {
        let rules = EncodingOptions::BER;
        let mut writer = Asn1Writer::new(Vec::new());
        writer.begin(&[0x30], Asn1Length::Indefinite).unwrap();
        writer.begin(&[0x23], Asn1Length::Indefinite).unwrap();
        Asn1BitString::from_bytes(&[0x11])
            .encode_to_writer(&rules, &mut writer)
            .unwrap();
        writer.begin(&[0x23], Asn1Length::Indefinite).unwrap();
        Asn1BitString::from_bits(&[0x22, 0x30], 12)
            .encode_to_writer(&rules, &mut writer)
            .unwrap();
        writer.end().unwrap();
        writer.end().unwrap();
        Asn1Integer::from(9)
            .encode_to_writer(&rules, &mut writer)
            .unwrap();
        writer.end().unwrap();
        let encoding = writer.into_inner();

        let mut reader = started(&encoding);
        reader.read().unwrap();
        let mut bits = Asn1BitStringReader::with_reader(&mut reader).unwrap();
        let mut octets = Vec::new();
        bits.read_to_end(&mut octets).unwrap();
        assert_eq!(
            (octets, bits.unused_bits()),
            (vec![0x11, 0x22, 0x30], Some(4))
        );
        assert_eq!(next_integer(&mut reader), Asn1Integer::from(9));
        assert_eq!(reader.read().unwrap(), Some(Kind::End));
        assert_eq!(reader.read().unwrap(), None);
    }

    #[test]
    fn unused_bits_before_the_last_segment_over_7_or_without_octets_are_malformed() {
        // 不是最後一段卻有未用位元
        malformed(read_back(
            &[
                0x23, 0x80, 0x03, 0x02, 0x01, 0xAA, 0x03, 0x02, 0x00, 0xBB, 0x00, 0x00,
            ],
            8,
        ));
        // 超過 7
        malformed(read_back(&[0x03, 0x02, 0x08, 0xAA], 8));
        // 有未用位元卻沒有資料
        malformed(read_back(&[0x03, 0x01, 0x03], 8));
        // 連未用位元數都沒有
        malformed(read_back(&[0x23, 0x80, 0x03, 0x00, 0x00, 0x00], 8));
    }

    #[test]
    fn finish_gives_the_count_and_the_reader_back() {
        // 分段的 BIT STRING，接著 INTEGER 5
        let encoding = [
            0x23, 0x80, 0x03, 0x02, 0x00, 0xAA, 0x03, 0x02, 0x04, 0xB0, 0x00, 0x00, 0x02, 0x01,
            0x05,
        ];
        let mut reader = started(&encoding);
        let mut bits = Asn1BitStringReader::with_reader(&mut reader).unwrap();
        let mut first = [0u8; 1];
        assert_eq!(bits.read(&mut first).unwrap(), 1);
        let (back, unused) = bits.finish().unwrap();
        assert_eq!(unused, 4);
        assert_eq!(next_integer(back), Asn1Integer::from(5));
    }

    #[test]
    fn an_owned_reader_comes_back_from_finish() {
        let encoding = [0x03, 0x02, 0x00, 0xAA, 0x02, 0x01, 0x05];
        let bits = Asn1BitStringReader::with_reader(started(&encoding)).unwrap();
        let (mut reader, unused) = bits.finish().unwrap();
        assert_eq!(unused, 0);
        assert_eq!(next_integer(&mut reader), Asn1Integer::from(5));
    }

    #[test]
    fn an_implicit_tag_takes_its_primitive_form_and_refuses_the_universal_one() {
        let mut reader = started(&[0x80, 0x02, 0x00, 0xAA]);
        let mut stream = Asn1BitStringReader::new(&mut reader, &[0xA0]).unwrap();
        let mut octets = Vec::new();
        stream.read_to_end(&mut octets).unwrap();
        assert_eq!(octets, [0xAA]);

        let mut reader = started(&[0x03, 0x02, 0x00, 0xAA]);
        let error = Asn1BitStringReader::new(&mut reader, &[0xA0])
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
