use super::cer_common::check_cer_primitive;
use std::io::{self, Read, Write};

use crate::asn1_error::Asn1Error;
use crate::traits::decode_content::read_primitive_contents;
use crate::traits::encode_tagged::default_encode_tagged_to_writer;
use crate::{
    Asn1Reader, Asn1Writer, DecodeContent, DecodingContext, EncodeContent, EncodeTagged,
    EncodingOptions,
};

fn is_visible(byte: u8) -> bool {
    (0x20..=0x7E).contains(&byte)
}

/// Printable ASCII, space included.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1VisibleString, Decode, DecodingOptions, Encode, EncodingOptions};
///
/// let text = Asn1VisibleString::new("Hello, World!")?;
/// let der = text.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der[..2], [0x1A, 13]);
/// assert_eq!(&der[2..], "Hello, World!".as_bytes());
/// let (_, back) = Asn1VisibleString::decode(&der, &DecodingOptions::default())?;
/// assert_eq!(back.as_str(), "Hello, World!");
///
/// // A control character is not visible.
/// assert!(Asn1VisibleString::new("line\n").is_err());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Asn1VisibleString {
    text: String,
}

impl Asn1VisibleString {
    /// The identifier octets, [`tag::VISIBLE_STRING`](crate::tag::VISIBLE_STRING).
    pub const TAG: &'static [u8] = super::tag::VISIBLE_STRING;

    /// Rejects any character outside `0x20`-`0x7E`.
    pub fn new(text: &str) -> io::Result<Self> {
        if !text.bytes().all(is_visible) {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self {
            text: String::from(text),
        })
    }

    /// The text, `0x20`-`0x7E` only.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl std::fmt::Display for Asn1VisibleString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl DecodeContent for Asn1VisibleString {
    const CONSTRUCTED: bool = false;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Self::decode_content(&read_primitive_contents(reader)?, context)
    }

    fn decode_content(value: &[u8], _context: &mut DecodingContext) -> io::Result<Self> {
        if !value.iter().all(|b| is_visible(*b)) {
            return Err(Asn1Error::MalformedValue.into());
        }
        // The character set is a subset of ASCII, so always valid UTF-8
        let text = std::str::from_utf8(value).map_err(|_| Asn1Error::MalformedValue)?;
        Ok(Self {
            text: String::from(text),
        })
    }
}

impl EncodeContent for Asn1VisibleString {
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

impl EncodeTagged for Asn1VisibleString {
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
impl tc_zeroize::Zeroize for Asn1VisibleString {
    fn zeroize(&mut self) {
        crate::wipe::wipe_string(&mut self.text);
    }
}

super::universal_type!(Asn1VisibleString);

#[cfg(test)]
mod tests {
    use crate::asn1_error::asn1_result;

    use super::Asn1VisibleString;
    use crate::asn1_error::Asn1Error;
    use crate::{Decode, DecodingOptions, Encode, EncodingOptions};

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn only_the_character_set_is_accepted_when_built_or_decoded() {
        for text in ["Hello, World!", "~", " ", ""] {
            assert!(Asn1VisibleString::new(text).is_ok(), "{text:?}");
        }
        for text in ["tab\t", "nl\n", "\u{7f}", "café"] {
            assert!(
                matches!(
                    asn1_result(Asn1VisibleString::new(text)),
                    Err(Asn1Error::MalformedValue)
                ),
                "{text:?}"
            );
            let mut wire = std::vec![0x1A, text.len() as u8];
            wire.extend_from_slice(text.as_bytes());
            assert!(
                matches!(
                    asn1_result(Asn1VisibleString::decode(&wire, &options())),
                    Err(Asn1Error::MalformedValue)
                ),
                "{text:?}"
            );
        }
    }

    #[test]
    fn the_wire_form_is_one_octet_per_character() {
        let der = EncodingOptions::DER;
        let value = Asn1VisibleString::new("Hello, World!").unwrap();
        let wire = value.encode_to_vec(&der).unwrap();
        assert_eq!(wire[..2], [0x1A, 13]);
        assert_eq!(&wire[2..], "Hello, World!".as_bytes());
        let (used, back) = Asn1VisibleString::decode(&wire, &options()).unwrap();
        assert_eq!((used, &back), (wire.len(), &value));
        assert_eq!(back.to_string(), "Hello, World!");
        assert_eq!(
            Asn1VisibleString::decode_der(&wire, &options()).unwrap().1,
            value
        );
        assert_eq!(Asn1VisibleString::default().as_str(), "");
    }

    #[test]
    fn the_constructed_form_and_other_tags_are_unexpected_and_cer_limits_the_length() {
        assert!(matches!(
            asn1_result(Asn1VisibleString::decode(
                &[0x3A, 0x02, 0x1A, 0x00],
                &options()
            )),
            Err(Asn1Error::UnexpectedTag)
        ));
        assert!(matches!(
            asn1_result(Asn1VisibleString::decode(&[0x04, 0x01, 0x31], &options())),
            Err(Asn1Error::UnexpectedTag)
        ));
        let long =
            Asn1VisibleString::new(&String::from_utf8(std::vec![b'1'; 1001]).unwrap()).unwrap();
        assert!(matches!(
            asn1_result(long.encode_to_vec(&EncodingOptions::CER)),
            Err(Asn1Error::PrimitiveTooLong)
        ));
        assert!(long.encode_to_vec(&EncodingOptions::DER).is_ok());
    }
}
