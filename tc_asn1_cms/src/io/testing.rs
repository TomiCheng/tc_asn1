// Helpers the stream tests share: started readers, contexts, and the child streams
// read into, or written from, the values they stand for

use std::borrow::BorrowMut;
use std::io::{self, Read, Write};

use tc_asn1::{
    Asn1Any, Asn1OctetString, Asn1Oid, Asn1Reader, Asn1Writer, Decode, DecodingContext,
    DecodingOptions, tag,
};

use super::{
    EncapsulatedContentInfoReader, EncapsulatedContentInfoWriter, EncryptedContentInfoReader,
    EncryptedContentInfoWriter,
};
use crate::content::{ContentInfo, EncryptedContentInfo};

pub(super) fn started(encoding: &[u8]) -> Asn1Reader<&[u8]> {
    let mut reader = Asn1Reader::new(encoding, DecodingOptions::default());
    reader.read().unwrap();
    reader
}

pub(super) fn ber() -> DecodingContext {
    DecodingContext::new(DecodingOptions::default())
}

pub(super) fn der() -> DecodingContext {
    DecodingContext::new_der(DecodingOptions::default())
}

// The whole encoding decoded as a T
pub(super) fn decoded<T: Decode>(encoding: &[u8]) -> T {
    let (read, value) = T::decode(encoding, &DecodingOptions::default()).unwrap();
    assert_eq!(read, encoding.len());
    value
}

pub(super) fn read_to_vec(content: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut octets = Vec::new();
    content.read_to_end(&mut octets)?;
    Ok(octets)
}

pub(super) fn read_encrypted<R: Read, A: BorrowMut<Asn1Reader<R>>>(
    info: &mut EncryptedContentInfoReader<R, A>,
    context: &mut DecodingContext,
) -> io::Result<EncryptedContentInfo> {
    let content_type = info.read_content_type(context)?;
    let algorithm = info.read_content_encryption_algorithm(context)?;
    let value = EncryptedContentInfo::new(content_type, algorithm);
    Ok(match info.encrypted_content()? {
        Some(content) => value.with_encrypted_content(Asn1OctetString::new(&read_to_vec(content)?)),
        None => value,
    })
}

pub(super) fn write_encrypted<W: Write, A: BorrowMut<Asn1Writer<W>>>(
    info: &mut EncryptedContentInfoWriter<'_, W, A>,
    value: &EncryptedContentInfo,
) -> io::Result<()> {
    info.write_content_type(value.content_type())?;
    info.write_content_encryption_algorithm(value.content_encryption_algorithm())?;
    if let Some(content) = value.encrypted_content() {
        info.encrypted_content()?.write_all(content.as_bytes())?;
    }
    Ok(())
}

// The content, if any, as the OCTET STRING DER gives it
pub(super) fn encap(content_type: Asn1Oid, content: Option<&[u8]>) -> ContentInfo {
    let info = ContentInfo::new(content_type);
    match content {
        Some(content) => info.with_content(Asn1Any::primitive(tag::OCTET_STRING, content)),
        None => info,
    }
}

pub(super) fn read_encap<R: Read, A: BorrowMut<Asn1Reader<R>>>(
    info: &mut EncapsulatedContentInfoReader<R, A>,
    context: &mut DecodingContext,
) -> io::Result<ContentInfo> {
    let content_type = info.read_content_type(context)?;
    let content = match info.content()? {
        Some(content) => Some(read_to_vec(content)?),
        None => None,
    };
    Ok(encap(content_type, content.as_deref()))
}

pub(super) fn write_encap<W: Write, A: BorrowMut<Asn1Writer<W>>>(
    info: &mut EncapsulatedContentInfoWriter<'_, W, A>,
    content_type: &Asn1Oid,
    content: Option<&[u8]>,
) -> io::Result<()> {
    info.write_content_type(content_type)?;
    if let Some(content) = content {
        info.content()?.write_all(content)?;
    }
    Ok(())
}

// The DER SEQUENCE with a NULL appended to its contents, its length redone
pub(super) fn with_null_after(encoding: &[u8]) -> Vec<u8> {
    let (start, len) = match encoding[1] {
        short @ 0..0x80 => (2, usize::from(short)),
        long => {
            let n = usize::from(long & 0x7F);
            let len = encoding[2..2 + n]
                .iter()
                .fold(0, |len, &b| (len << 8) | usize::from(b));
            (2 + n, len)
        }
    };
    let mut contents = encoding[start..start + len].to_vec();
    contents.extend_from_slice(&[0x05, 0x00]);
    let mut out = vec![encoding[0]];
    match contents.len() {
        short @ 0..0x80 => out.push(short as u8),
        long => {
            let bytes = (long as u32).to_be_bytes();
            let skip = bytes.iter().take_while(|&&b| b == 0).count();
            out.push(0x80 | (4 - skip) as u8);
            out.extend_from_slice(&bytes[skip..]);
        }
    }
    out.extend_from_slice(&contents);
    out
}
