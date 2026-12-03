use super::cer_common::check_cer_primitive;
use std::io::{self, Read, Write};

use crate::asn1_error::Asn1Error;
use crate::traits::decode_content::read_primitive_contents;
use crate::traits::encode_tagged::default_encode_tagged_to_writer;
use crate::{
    Asn1Reader, Asn1Writer, DecodeContent, DecodingContext, EncodeContent, EncodeTagged,
    EncodingOptions,
};

/// Any Unicode text, written as UTF-8.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1Utf8String, Decode, DecodingOptions, Encode, EncodingOptions};
///
/// let text = Asn1Utf8String::new("caf\u{e9}");
/// let der = text.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der, [0x0C, 0x05, b'c', b'a', b'f', 0xC3, 0xA9]);
/// let (_, back) = Asn1Utf8String::decode(&der, &DecodingOptions::default())?;
/// assert_eq!(back.as_str(), "caf\u{e9}");
///
/// // Octets that are not UTF-8 are rejected.
/// assert!(Asn1Utf8String::decode(&[0x0C, 0x01, 0xFF], &DecodingOptions::default()).is_err());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Asn1Utf8String {
    text: String,
}

impl Asn1Utf8String {
    /// The identifier octets, [`tag::UTF8_STRING`](crate::tag::UTF8_STRING).
    pub const TAG: &'static [u8] = super::tag::UTF8_STRING;

    /// Copies the text.
    pub fn new(text: &str) -> Self {
        Self {
            text: String::from(text),
        }
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl From<String> for Asn1Utf8String {
    fn from(text: String) -> Self {
        Self { text }
    }
}

impl std::fmt::Display for Asn1Utf8String {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl DecodeContent for Asn1Utf8String {
    const CONSTRUCTED: bool = false;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Self::decode_content(&read_primitive_contents(reader)?, context)
    }

    fn decode_content(value: &[u8], _context: &mut DecodingContext) -> io::Result<Self> {
        let text = std::str::from_utf8(value).map_err(|_| Asn1Error::MalformedValue)?;
        Ok(Self::new(text))
    }
}

impl EncodeContent for Asn1Utf8String {
    fn encode_content_to_writer<W: Write>(
        &self,
        _rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        out.value(self.text.as_bytes())
    }

    fn content_len(&self, _rules: &EncodingOptions) -> u64 {
        self.text.len() as u64
    }
}

impl EncodeTagged for Asn1Utf8String {
    fn encode_tagged_to_writer<W: Write>(
        &self,
        tag: &[u8],
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        check_cer_primitive(self.text.len(), rules)?;
        default_encode_tagged_to_writer(self, tag, rules, out)
    }
}

#[cfg(feature = "zeroize")]
impl tc_zeroize::Zeroize for Asn1Utf8String {
    fn zeroize(&mut self) {
        crate::wipe::wipe_string(&mut self.text);
    }
}

super::universal_type!(Asn1Utf8String);

#[cfg(test)]
mod tests {
    use crate::asn1_error::asn1_result;

    use super::Asn1Utf8String;
    use crate::asn1_error::Asn1Error;
    use crate::{Decode, DecodingOptions, Encode, EncodingOptions};

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn the_wire_form_is_the_utf8_octets() {
        let der = EncodingOptions::DER;
        for (text, wire) in [
            ("", &[0x0C, 0x00][..]),
            ("abc", &[0x0C, 0x03, b'a', b'b', b'c']),
            ("\u{53f0}", &[0x0C, 0x03, 0xE5, 0x8F, 0xB0]),
            ("\u{1F600}", &[0x0C, 0x04, 0xF0, 0x9F, 0x98, 0x80]),
        ] {
            let value = Asn1Utf8String::new(text);
            assert_eq!(value.encode_to_vec(&der).unwrap(), wire, "{text:?}");
            let (used, back) = Asn1Utf8String::decode(wire, &options()).unwrap();
            assert_eq!((used, back.as_str()), (wire.len(), text));
            assert_eq!(back.to_string(), text);
        }
        assert_eq!(
            Asn1Utf8String::from(String::from("x")),
            Asn1Utf8String::new("x")
        );
    }

    #[test]
    fn invalid_utf8_the_constructed_form_and_other_tags_are_rejected() {
        for wire in [
            &[0x0C, 0x01, 0xFF][..],
            &[0x0C, 0x02, 0xC3, 0x28],
            &[0x0C, 0x01, 0x80],
        ] {
            assert!(matches!(
                asn1_result(Asn1Utf8String::decode(wire, &options())),
                Err(Asn1Error::MalformedValue)
            ));
        }
        assert!(matches!(
            asn1_result(Asn1Utf8String::decode(
                &[0x2C, 0x02, 0x0C, 0x00],
                &options()
            )),
            Err(Asn1Error::UnexpectedTag)
        ));
        assert!(matches!(
            asn1_result(Asn1Utf8String::decode(&[0x13, 0x01, b'a'], &options())),
            Err(Asn1Error::UnexpectedTag)
        ));
    }

    #[test]
    fn cer_counts_octets_not_characters() {
        let cer = EncodingOptions::CER;
        let just_fits = Asn1Utf8String::new(&"\u{53f0}".repeat(333)); // 999 octets
        assert!(just_fits.encode_to_vec(&cer).is_ok());
        let too_long = Asn1Utf8String::new(&"\u{53f0}".repeat(334)); // 1002 octets
        assert!(matches!(
            asn1_result(too_long.encode_to_vec(&cer)),
            Err(Asn1Error::PrimitiveTooLong)
        ));
    }
}
