use super::cer_common::check_cer_primitive;
use std::io::{self, Read, Write};

use crate::asn1_error::Asn1Error;
use crate::traits::decode_content::read_primitive_contents;
use crate::traits::encode_tagged::default_encode_tagged_to_writer;
use crate::{
    Asn1Reader, Asn1Writer, DecodeContent, DecodingContext, EncodeContent, EncodeTagged,
    EncodingOptions,
};

/// Text within the Basic Multilingual Plane, written as UCS-2.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1BmpString, Decode, DecodingOptions, Encode, EncodingOptions};
///
/// let text = Asn1BmpString::new("\u{53f0}\u{5317}")?;
/// let der = text.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der, [0x1E, 0x04, 0x53, 0xF0, 0x53, 0x17]);
/// let (_, back) = Asn1BmpString::decode(&der, &DecodingOptions::default())?;
/// assert_eq!(back.as_str(), "\u{53f0}\u{5317}");
///
/// // Outside the BMP there is no UCS-2 form.
/// assert!(Asn1BmpString::new("\u{1F600}").is_err());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Asn1BmpString {
    text: String,
}

impl Asn1BmpString {
    /// The identifier octets, [`tag::BMP_STRING`](crate::tag::BMP_STRING).
    pub const TAG: &'static [u8] = super::tag::BMP_STRING;

    /// Rejects any character above `U+FFFF`.
    pub fn new(text: &str) -> io::Result<Self> {
        if text.chars().any(|ch| u32::from(ch) > 0xFFFF) {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self {
            text: String::from(text),
        })
    }

    /// The text; every character is at most `U+FFFF`.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    fn wire_len(&self) -> usize {
        self.text.chars().count() * 2
    }
}

impl std::fmt::Display for Asn1BmpString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl DecodeContent for Asn1BmpString {
    const CONSTRUCTED: bool = false;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Self::decode_content(&read_primitive_contents(reader)?, context)
    }

    fn decode_content(value: &[u8], _context: &mut DecodingContext) -> io::Result<Self> {
        let units = value.chunks_exact(2);
        if !units.remainder().is_empty() {
            return Err(Asn1Error::MalformedValue.into());
        }
        let mut text = String::with_capacity(units.len());
        for bytes in units {
            let unit = u16::from_be_bytes([bytes[0], bytes[1]]);
            // from_u32 refuses D800-DFFF, which UCS-2 cannot hold anyway
            let ch = char::from_u32(u32::from(unit)).ok_or(Asn1Error::MalformedValue)?;
            text.push(ch);
        }
        Ok(Self { text })
    }
}

impl EncodeContent for Asn1BmpString {
    fn encode_content_to_writer<W: Write>(
        &self,
        _rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        let wire: Vec<u8> = self
            .text
            .chars()
            .flat_map(|ch| (ch as u16).to_be_bytes())
            .collect();
        out.value(&wire)
    }

    fn content_len(&self, _rules: &EncodingOptions) -> u64 {
        self.wire_len() as u64
    }
}

impl EncodeTagged for Asn1BmpString {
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
impl tc_zeroize::Zeroize for Asn1BmpString {
    fn zeroize(&mut self) {
        crate::wipe::wipe_string(&mut self.text);
    }
}

super::universal_type!(Asn1BmpString);

#[cfg(test)]
mod tests {
    use crate::asn1_error::asn1_result;

    use super::Asn1BmpString;
    use crate::asn1_error::Asn1Error;
    use crate::{Decode, DecodingOptions, Encode, EncodingOptions};

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn each_character_is_two_big_endian_octets() {
        let der = EncodingOptions::DER;
        for (text, wire) in [
            ("", &[0x1E, 0x00][..]),
            ("A", &[0x1E, 0x02, 0x00, 0x41]),
            ("\u{53f0}\u{5317}", &[0x1E, 0x04, 0x53, 0xF0, 0x53, 0x17]),
            ("\u{ffff}", &[0x1E, 0x02, 0xFF, 0xFF]),
        ] {
            let value = Asn1BmpString::new(text).unwrap();
            assert_eq!(value.encode_to_vec(&der).unwrap(), wire, "{text:?}");
            let (used, back) = Asn1BmpString::decode(wire, &options()).unwrap();
            assert_eq!((used, back.as_str()), (wire.len(), text));
            assert_eq!(back.to_string(), text);
        }
    }

    #[test]
    fn characters_beyond_the_bmp_surrogates_and_odd_lengths_are_rejected() {
        assert!(matches!(
            asn1_result(Asn1BmpString::new("\u{1F600}")),
            Err(Asn1Error::MalformedValue)
        ));
        for wire in [
            &[0x1E, 0x02, 0xD8, 0x00][..],         // a lone high surrogate
            &[0x1E, 0x04, 0xD8, 0x3D, 0xDE, 0x00], // a surrogate pair: UTF-16, not UCS-2
            &[0x1E, 0x01, 0x41],                   // half a code unit
        ] {
            assert!(
                matches!(
                    asn1_result(Asn1BmpString::decode(wire, &options())),
                    Err(Asn1Error::MalformedValue)
                ),
                "{wire:02X?}"
            );
        }
        assert!(matches!(
            asn1_result(Asn1BmpString::decode(&[0x3E, 0x02, 0x1E, 0x00], &options())),
            Err(Asn1Error::UnexpectedTag)
        ));
    }

    #[test]
    fn cer_counts_wire_octets() {
        let cer = EncodingOptions::CER;
        assert!(
            Asn1BmpString::new(&"a".repeat(500))
                .unwrap()
                .encode_to_vec(&cer)
                .is_ok()
        );
        assert!(matches!(
            asn1_result(
                Asn1BmpString::new(&"a".repeat(501))
                    .unwrap()
                    .encode_to_vec(&cer)
            ),
            Err(Asn1Error::PrimitiveTooLong)
        ));
    }
}
