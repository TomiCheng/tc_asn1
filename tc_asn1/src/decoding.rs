use std::io::{self, Read};

use crate::Asn1Reader;
use crate::asn1_error::Asn1Error;

pub(crate) fn tag_len(header: &[u8]) -> usize {
    if header[0] & 0x1F != 0x1F {
        return 1;
    }
    header[1..]
        .iter()
        .position(|octet| octet & 0x80 == 0)
        .map_or(header.len(), |index| index + 2)
}

// Without a type, DER can only check the header: the tag is not 0, a known tag has the right form, the length is shortest definite
pub(crate) fn check_der_header<R: Read>(reader: &Asn1Reader<R>) -> io::Result<()> {
    let header = reader.header();
    let tag_len = tag_len(header);
    let tag = &header[..tag_len];
    if tag == [0x00] {
        return Err(Asn1Error::NotDer.into());
    }
    check_der_tag(tag)?;
    if !reader.is_der_length() {
        return Err(Asn1Error::NotDer.into());
    }
    Ok(())
}

// Under DER a known universal tag only takes its prescribed primitive or constructed form
pub(crate) fn check_der_tag(identifier: &[u8]) -> Result<(), Asn1Error> {
    if identifier[0] & 0xc0 != 0 {
        return Ok(());
    }
    use crate::tag;
    for expected in [
        tag::BOOLEAN,
        tag::INTEGER,
        tag::BIT_STRING,
        tag::OCTET_STRING,
        tag::NULL,
        tag::OBJECT_IDENTIFIER,
        tag::OBJECT_DESCRIPTOR,
        tag::EXTERNAL,
        tag::REAL,
        tag::ENUMERATED,
        tag::EMBEDDED_PDV,
        tag::UTF8_STRING,
        tag::RELATIVE_OID,
        tag::TIME,
        tag::SEQUENCE,
        tag::SET,
        tag::NUMERIC_STRING,
        tag::PRINTABLE_STRING,
        tag::TELETEX_STRING,
        tag::VIDEOTEX_STRING,
        tag::IA5_STRING,
        tag::UTC_TIME,
        tag::GENERALIZED_TIME,
        tag::GRAPHIC_STRING,
        tag::VISIBLE_STRING,
        tag::GENERAL_STRING,
        tag::UNIVERSAL_STRING,
        tag::CHARACTER_STRING,
        tag::BMP_STRING,
        tag::DATE,
        tag::TIME_OF_DAY,
        tag::DATE_TIME,
        tag::DURATION,
        tag::OID_IRI,
        tag::RELATIVE_OID_IRI,
    ] {
        if identifier.len() == expected.len()
            && identifier[0] & !0x20 == expected[0] & !0x20
            && identifier[1..] == expected[1..]
            && identifier != expected
        {
            return Err(Asn1Error::NotDer);
        }
    }
    Ok(())
}
