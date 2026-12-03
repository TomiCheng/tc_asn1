use std::io;

use tc_asn1::io::Asn1Read;
use tc_asn1::{Asn1Any, Asn1Error, Decode, DecodeContent, DecodingContext};

use super::Asn1PeekRead;

pub(super) fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(super) fn failed() -> io::Error {
    io::Error::other("an earlier read or write failed")
}

pub(super) fn invalid(error: Asn1Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

pub(super) fn peek_is<T: Asn1PeekRead>(reader: &mut T, tags: &[u8]) -> io::Result<bool> {
    Ok(
        matches!(reader.peek_header()?, Some(tag) if tag.as_bytes().len() == 1 && tags.contains(&tag.as_bytes()[0])),
    )
}

// 讀下一個 header，必須是 tags 之一；不讀長度，值留給下一次 read_header 略過
pub(super) fn read_tag<T: Asn1Read>(reader: &mut T, tags: &[u8]) -> io::Result<()> {
    let read = reader
        .read_header()?
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    if read.as_bytes().len() != 1 || !tags.contains(&read.as_bytes()[0]) {
        return Err(invalid(Asn1Error::UnexpectedTag));
    }
    Ok(())
}

pub(super) fn enter<T: Asn1Read>(reader: &mut T, tag: u8) -> io::Result<()> {
    read_tag(reader, &[tag])?;
    reader.read_len()?;
    Ok(())
}

pub(super) fn read_required<V: Decode, T: Asn1Read>(reader: &mut T) -> io::Result<V> {
    reader
        .read_value::<V>()?
        .ok_or_else(|| invalid(Asn1Error::MalformedValue))
}

pub(super) fn read_opt<V: Decode, T: Asn1PeekRead>(
    reader: &mut T,
    tags: &[u8],
) -> io::Result<Option<V>> {
    if !peek_is(reader, tags)? {
        return Ok(None);
    }
    reader.read_value::<V>()
}

pub(super) fn read_implicit_opt<V: DecodeContent, T: Asn1PeekRead>(
    reader: &mut T,
    tag: u8,
) -> io::Result<Option<V>> {
    if !peek_is(reader, &[tag])? {
        return Ok(None);
    }
    let any: Asn1Any = read_required(reader)?;
    let mut context = DecodingContext::new(reader.options().clone());
    V::decode_content(any.as_ref().value(), &mut context)
        .map(Some)
        .map_err(invalid)
}

pub(super) fn drain<T: Asn1Read>(reader: &mut T) -> io::Result<()> {
    while reader.read_header()?.is_some() {}
    Ok(())
}

// 借到 &mut T 的子 reader／writer：end 之後父層才能收回
pub(super) trait Lent<'a, T: ?Sized> {
    fn is_ended(&self) -> bool;
    fn into_inner(self) -> Option<&'a mut T>;
}

// 父層拿著 &mut T，或把它借給子層；下一次取用時收回已 end 的子層
pub(super) struct Lender<'a, T: ?Sized, C> {
    writer: Option<&'a mut T>,
    child: Option<C>,
}

impl<'a, T: ?Sized, C: Lent<'a, T>> Lender<'a, T, C> {
    pub(super) fn new(writer: &'a mut T) -> Self {
        Self {
            writer: Some(writer),
            child: None,
        }
    }

    pub(super) fn get(&mut self) -> io::Result<&mut T> {
        if let Some(child) = self.child.take() {
            if !child.is_ended() {
                self.child = Some(child);
                return Err(misuse("end the lent reader or writer first"));
            }
            self.writer = child.into_inner();
        }
        match self.writer.as_deref_mut() {
            Some(writer) => Ok(writer),
            None => Err(failed()),
        }
    }

    pub(super) fn lend(&mut self, open: impl FnOnce(&'a mut T) -> io::Result<C>) -> io::Result<()> {
        self.get()?;
        let Some(writer) = self.writer.take() else {
            return Err(failed());
        };
        self.child = Some(open(writer)?);
        Ok(())
    }

    pub(super) fn lent(&mut self) -> Option<&mut C> {
        self.child.as_mut()
    }

    pub(super) fn into_inner(self) -> Option<&'a mut T> {
        match self.child {
            Some(child) => child.into_inner(),
            None => self.writer,
        }
    }
}
