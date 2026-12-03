use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::{
    Asn1Oid, Asn1Reader, Asn1Writer, DecodingContext, DecodingOptions, EncodingOptions, Kind,
};
use tc_asn1_cms::content::ContentType;
use tc_asn1_cms::io::{ContentInfoReader, ContentInfoWriter};

fn data() -> Asn1Oid {
    ContentType::DATA.oid()
}

fn context() -> DecodingContext {
    DecodingContext::new(DecodingOptions::default())
}

fn started(encoding: &[u8]) -> io::Result<Asn1Reader<&[u8]>> {
    let mut reader = Asn1Reader::new(encoding, DecodingOptions::default());
    reader.read()?;
    Ok(reader)
}

fn write(content: Option<&[u8]>) -> io::Result<Vec<u8>> {
    let rules = EncodingOptions::BER;
    let mut info = ContentInfoWriter::new(Asn1Writer::new(Vec::new()), &rules);
    info.init()?;
    info.write_content_type(&data())?;
    if let Some(content) = content {
        info.content_data()?.write_all(content)?;
    }
    Ok(info.finish()?.into_inner())
}

fn read(encoding: &[u8]) -> io::Result<(Asn1Oid, Option<Vec<u8>>)> {
    let mut context = context();
    let mut info = ContentInfoReader::new(started(encoding)?, &context);
    info.init()?;
    let content_type = info.read_content_type(&mut context)?;
    let content = match info.content_data()? {
        Some(octets) => {
            let mut read = Vec::new();
            octets.read_to_end(&mut read)?;
            Some(read)
        }
        None => None,
    };
    info.finish()?;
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
fn finish_skips_the_content_left_unread_and_stops_at_the_end_of_the_value() {
    let mut encoding = write(Some(b"skipped")).unwrap();
    encoding.extend_from_slice(&[0x05, 0x00]);
    let mut context = context();
    let mut reader = started(&encoding).unwrap();
    let mut info = ContentInfoReader::new(&mut reader, &context);
    info.init().unwrap();
    info.read_content_type(&mut context).unwrap();
    info.finish().unwrap();
    assert_eq!(reader.read().unwrap(), Some(Kind::Primitive));
    assert_eq!(reader.tag(), [0x05]);
}

#[test]
fn fields_out_of_order_are_refused() {
    let encoding = write(Some(b"x")).unwrap();
    let mut context = context();
    let mut info = ContentInfoReader::new(started(&encoding).unwrap(), &context);
    assert_eq!(
        info.read_content_type(&mut context).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    info.init().unwrap();
    assert_eq!(
        info.content_data().err().unwrap().kind(),
        io::ErrorKind::InvalidInput
    );

    let rules = EncodingOptions::BER;
    let mut writer = ContentInfoWriter::new(Asn1Writer::new(Vec::new()), &rules);
    writer.init().unwrap();
    assert_eq!(
        writer.content_data().err().unwrap().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        writer.finish().err().unwrap().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn a_truncated_content_info_is_unexpected_eof() -> io::Result<()> {
    let encoding = write(Some(b"hello"))?;
    for end in [6, encoding.len() - 4] {
        assert_eq!(
            read(&encoding[..end]).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof,
            "end {end}"
        );
    }
    Ok(())
}

#[test]
fn a_call_out_of_order_leaves_the_reader_usable() -> io::Result<()> {
    let encoding = write(Some(b"hello"))?;
    let mut context = context();
    let mut info = ContentInfoReader::new(started(&encoding)?, &context);
    info.init()?;
    let error = info.content_data().err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(info.read_content_type(&mut context)?, data());
    let mut content = Vec::new();
    info.content_data()?.unwrap().read_to_end(&mut content)?;
    assert_eq!(content, b"hello");
    info.finish().map(drop)
}

#[test]
fn after_an_error_in_the_input_the_content_info_and_the_reader_underneath_fail() {
    // SEQUENCE { INTEGER 1 } where the content type should be
    let encoding = [0x30, 0x03, 0x02, 0x01, 0x01];
    let mut context = context();
    let mut reader = started(&encoding).unwrap();
    let mut info = ContentInfoReader::new(&mut reader, &context);
    info.init().unwrap();
    let error = info.read_content_type(&mut context).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    let error = info.read_content_type(&mut context).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert!(info.finish().is_err());
    assert_eq!(reader.read().unwrap_err().kind(), io::ErrorKind::Other);
}

#[test]
fn after_an_error_in_the_content_the_content_info_and_the_reader_underneath_fail() {
    let mut encoding = write(Some(b"hello")).unwrap();
    // The first segment of the content becomes an INTEGER
    let segment = encoding
        .windows(2)
        .position(|pair| pair == [0x04, 0x05])
        .unwrap();
    encoding[segment] = 0x02;
    let mut context = context();
    let mut reader = started(&encoding).unwrap();
    let mut info = ContentInfoReader::new(&mut reader, &context);
    info.init().unwrap();
    info.read_content_type(&mut context).unwrap();
    let error = info
        .content_data()
        .unwrap()
        .unwrap()
        .read_to_end(&mut Vec::new())
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(info.finish().err().unwrap().kind(), io::ErrorKind::Other);
    assert_eq!(reader.read().unwrap_err().kind(), io::ErrorKind::Other);
}
