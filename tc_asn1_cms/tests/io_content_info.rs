#![cfg(feature = "std")]

use std::io::{self, Read, Write};

use tc_asn1::io::{Asn1Reader, Asn1Writer};
use tc_asn1::{Asn1Oid, DecodingOptions, EncodingOptions};
use tc_asn1_cms::content::ContentType;
use tc_asn1_cms::io::{Asn1PeekReader, ContentInfoReader, ContentInfoWriter};

fn data() -> Asn1Oid {
    ContentType::DATA.oid()
}

fn write(content: Option<&[u8]>) -> io::Result<Vec<u8>> {
    let mut asn1 = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
    let mut info = ContentInfoWriter::new(&mut asn1);
    info.begin()?;
    info.write_content_type(&data())?;
    if let Some(content) = content {
        info.content_octet()?.write_all(content)?;
        info.content_octet()?.end()?;
    }
    info.end()?;
    asn1.finish()
}

fn read(encoding: &[u8]) -> io::Result<(Asn1Oid, Option<Vec<u8>>)> {
    let mut asn1 = Asn1PeekReader::new(Asn1Reader::new(encoding, DecodingOptions::default()));
    let mut info = ContentInfoReader::new(&mut asn1);
    info.begin()?;
    let content_type = info.content_type()?;
    let content = if info.has_content()? {
        let mut read = Vec::new();
        info.content_octet()?.read_to_end(&mut read)?;
        info.content_octet()?.end()?;
        Some(read)
    } else {
        None
    };
    info.end()?;
    Ok((content_type, content))
}

#[test]
fn data_written_in_segments_reads_back_whole_at_any_size() {
    for size in [0, 1, 999, 1000, 1001, 5000] {
        let content: Vec<u8> = (0..size).map(|i| i as u8).collect();
        let encoding = write(Some(&content)).unwrap();
        let (content_type, read) = read(&encoding).unwrap();
        assert_eq!(content_type, data(), "size {size}");
        assert_eq!(read, Some(content), "size {size}");
    }
}

#[test]
fn a_content_info_without_content_reads_back_as_detached() {
    let encoding = write(None).unwrap();
    assert_eq!(read(&encoding).unwrap(), (data(), None));
}

#[test]
fn ending_is_refused_until_the_content_is_taken() {
    let mut encoding = write(Some(b"skipped")).unwrap();
    encoding.extend_from_slice(&[0x05, 0x00]);
    let mut asn1 = Asn1PeekReader::new(Asn1Reader::new(&encoding[..], DecodingOptions::default()));
    let mut info = ContentInfoReader::new(&mut asn1);
    info.begin().unwrap();
    assert_eq!(info.end().unwrap_err().kind(), io::ErrorKind::InvalidInput);
    info.content_type().unwrap();
    assert!(info.has_content().unwrap());
    assert_eq!(info.end().unwrap_err().kind(), io::ErrorKind::InvalidInput);
    info.content().unwrap();
    info.end().unwrap();
    use tc_asn1::io::Asn1Read;
    assert_eq!(asn1.read_header().unwrap().unwrap().as_bytes(), [0x05]);
}

#[test]
fn fields_out_of_order_are_refused() {
    let encoding = write(Some(b"x")).unwrap();
    let mut asn1 = Asn1PeekReader::new(Asn1Reader::new(&encoding[..], DecodingOptions::default()));
    let mut info = ContentInfoReader::new(&mut asn1);
    assert_eq!(
        info.content_type().unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    info.begin().unwrap();
    assert_eq!(
        info.content_octet().err().unwrap().kind(),
        io::ErrorKind::InvalidInput
    );

    let mut asn1 = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
    let mut writer = ContentInfoWriter::new(&mut asn1);
    writer.begin().unwrap();
    assert_eq!(
        writer.end().unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        writer.content().err().unwrap().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn a_reader_refuses_every_call_after_a_read_fails() -> io::Result<()> {
    let encoding = write(Some(b"hello"))?;
    let truncated = &encoding[..6];
    let mut asn1 = Asn1PeekReader::new(Asn1Reader::new(truncated, DecodingOptions::default()));
    let mut info = ContentInfoReader::new(&mut asn1);
    info.begin()?;
    assert!(info.content_type().is_err());
    let error = info.has_content().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    let error = info.end().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    Ok(())
}

#[test]
fn a_call_out_of_order_leaves_the_reader_usable() -> io::Result<()> {
    let encoding = write(Some(b"hello"))?;
    let mut asn1 = Asn1PeekReader::new(Asn1Reader::new(&encoding[..], DecodingOptions::default()));
    let mut info = ContentInfoReader::new(&mut asn1);
    info.begin()?;
    let error = info.has_content().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(info.content_type()?, data());
    assert!(info.has_content()?);
    let mut content = Vec::new();
    info.content_octet()?.read_to_end(&mut content)?;
    info.content_octet()?.end()?;
    assert_eq!(content, b"hello");
    info.end()
}
