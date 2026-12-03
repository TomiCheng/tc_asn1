use super::cer_common::check_cer_primitive;
use std::io::{self, Read, Write};

use crate::asn1_error::Asn1Error;
use crate::traits::decode_content::read_primitive_contents;
use crate::traits::encode_tagged::default_encode_tagged_to_writer;
use crate::{
    Asn1Reader, Asn1Writer, DecodeContent, DecodingContext, EncodeContent, EncodeTagged,
    EncodingOptions,
};

/// Any Unicode text, written as UCS-4.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1UniversalString, Decode, DecodingOptions, Encode, EncodingOptions};
///
/// let text = Asn1UniversalString::new("A\u{1F600}");
/// let der = text.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der, [0x1C, 0x08, 0x00, 0x00, 0x00, 0x41, 0x00, 0x01, 0xF6, 0x00]);
/// let (_, back) = Asn1UniversalString::decode(&der, &DecodingOptions::default())?;
/// assert_eq!(back.as_str(), "A\u{1F600}");
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Asn1UniversalString {
    text: String,
}

impl Asn1UniversalString {
    /// The identifier octets, [`tag::UNIVERSAL_STRING`](crate::tag::UNIVERSAL_STRING).
    pub const TAG: &'static [u8] = super::tag::UNIVERSAL_STRING;

    /// Copies the text; every `char` is a UCS-4 value, so nothing is rejected.
    pub fn new(text: &str) -> Self {
        Self {
            text: String::from(text),
        }
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    fn wire_len(&self) -> usize {
        self.text.chars().count() * 4
    }
}

impl From<String> for Asn1UniversalString {
    fn from(text: String) -> Self {
        Self { text }
    }
}

impl std::fmt::Display for Asn1UniversalString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl DecodeContent for Asn1UniversalString {
    const CONSTRUCTED: bool = false;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Self::decode_content(&read_primitive_contents(reader)?, context)
    }

    fn decode_content(value: &[u8], _context: &mut DecodingContext) -> io::Result<Self> {
        let units = value.chunks_exact(4);
        if !units.remainder().is_empty() {
            return Err(Asn1Error::MalformedValue.into());
        }
        let mut text = String::with_capacity(units.len());
        for bytes in units {
            let unit = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let ch = char::from_u32(unit).ok_or(Asn1Error::MalformedValue)?;
            text.push(ch);
        }
        Ok(Self { text })
    }
}

impl EncodeContent for Asn1UniversalString {
    fn encode_content_to_writer<W: Write>(
        &self,
        _rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        let wire: Vec<u8> = self
            .text
            .chars()
            .flat_map(|ch| u32::from(ch).to_be_bytes())
            .collect();
        out.value(&wire)
    }

    fn content_len(&self, _rules: &EncodingOptions) -> u64 {
        self.wire_len() as u64
    }
}

impl EncodeTagged for Asn1UniversalString {
    fn encode_tagged_to_writer<W: Write>(
        &self,
        tag: &[u8],
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        check_cer_primitive(self.wire_len(), rules)?;
        default_encode_tagged_to_writer(self, tag, rules, out)
    }
}

#[cfg(feature = "zeroize")]
impl tc_zeroize::Zeroize for Asn1UniversalString {
    fn zeroize(&mut self) {
        crate::wipe::wipe_string(&mut self.text);
    }
}

super::universal_type!(Asn1UniversalString);

#[cfg(test)]
mod tests {
    use crate::asn1_error::asn1_result;

    use super::Asn1UniversalString;
    use crate::asn1_error::Asn1Error;
    use crate::{Decode, DecodingOptions, Encode, EncodingOptions};

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn each_character_is_four_big_endian_octets() {
        let der = EncodingOptions::DER;
        for (text, wire) in [
            ("", &[0x1C, 0x00][..]),
            ("A", &[0x1C, 0x04, 0x00, 0x00, 0x00, 0x41]),
            ("\u{53f0}", &[0x1C, 0x04, 0x00, 0x00, 0x53, 0xF0]),
            ("\u{1F600}", &[0x1C, 0x04, 0x00, 0x01, 0xF6, 0x00]),
        ] {
            let value = Asn1UniversalString::new(text);
            assert_eq!(value.encode_to_vec(&der).unwrap(), wire, "{text:?}");
            let (used, back) = Asn1UniversalString::decode(wire, &options()).unwrap();
            assert_eq!((used, back.as_str()), (wire.len(), text));
            assert_eq!(back.to_string(), text);
        }
        assert_eq!(
            Asn1UniversalString::from(String::from("x")),
            Asn1UniversalString::new("x")
        );
    }

    #[test]
    fn surrogates_values_past_unicode_and_partial_code_points_are_rejected() {
        for wire in [
            &[0x1C, 0x04, 0x00, 0x00, 0xD8, 0x00][..], // a surrogate
            &[0x1C, 0x04, 0x00, 0x11, 0x00, 0x00],     // U+110000
            &[0x1C, 0x03, 0x00, 0x00, 0x41],           // three octets
        ] {
            assert!(
                matches!(
                    asn1_result(Asn1UniversalString::decode(wire, &options())),
                    Err(Asn1Error::MalformedValue)
                ),
                "{wire:02X?}"
            );
        }
        assert!(matches!(
            asn1_result(Asn1UniversalString::decode(
                &[0x3C, 0x02, 0x1C, 0x00],
                &options()
            )),
            Err(Asn1Error::UnexpectedTag)
        ));
    }

    #[test]
    fn cer_counts_wire_octets() {
        let cer = EncodingOptions::CER;
        assert!(
            Asn1UniversalString::new(&"a".repeat(250))
                .encode_to_vec(&cer)
                .is_ok()
        );
        assert!(matches!(
            asn1_result(Asn1UniversalString::new(&"a".repeat(251)).encode_to_vec(&cer)),
            Err(Asn1Error::PrimitiveTooLong)
        ));
    }
}
