use super::cer_common::check_cer_primitive;
use std::io::{self, Read, Write};

use crate::asn1_error::Asn1Error;
use crate::traits::decode_content::read_primitive_contents;
use crate::traits::encode_tagged::default_encode_tagged_to_writer;
use crate::{
    Asn1Reader, Asn1Writer, DecodeContent, DecodingContext, EncodeContent, EncodeTagged,
    EncodingOptions,
};

fn is_printable(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b' ' | 0x27 | b'(' | b')' | b'+' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
        )
}

/// Text in the PrintableString character set.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1PrintableString, Decode, DecodingOptions, Encode, EncodingOptions};
///
/// let text = Asn1PrintableString::new("Example Corp.")?;
/// let der = text.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der[..2], [0x13, 13]);
/// assert_eq!(&der[2..], "Example Corp.".as_bytes());
/// let (_, back) = Asn1PrintableString::decode(&der, &DecodingOptions::default())?;
/// assert_eq!(back.as_str(), "Example Corp.");
///
/// // `@` is not printable: an email address needs IA5String.
/// assert!(Asn1PrintableString::new("user@example.com").is_err());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Asn1PrintableString {
    text: String,
}

impl Asn1PrintableString {
    /// The identifier octets, [`tag::PRINTABLE_STRING`](crate::tag::PRINTABLE_STRING).
    pub const TAG: &'static [u8] = super::tag::PRINTABLE_STRING;

    /// Rejects any character outside the X.680 §41.4 set: letters, digits,
    /// space and `' ( ) + , - . / : = ?`.
    pub fn new(text: &str) -> io::Result<Self> {
        if !text.bytes().all(is_printable) {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self {
            text: String::from(text),
        })
    }

    /// The text, from the PrintableString set.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl std::fmt::Display for Asn1PrintableString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl DecodeContent for Asn1PrintableString {
    const CONSTRUCTED: bool = false;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Self::decode_content(&read_primitive_contents(reader)?, context)
    }

    fn decode_content(value: &[u8], _context: &mut DecodingContext) -> io::Result<Self> {
        if !value.iter().all(|b| is_printable(*b)) {
            return Err(Asn1Error::MalformedValue.into());
        }
        // The character set is a subset of ASCII, so always valid UTF-8
        let text = std::str::from_utf8(value).map_err(|_| Asn1Error::MalformedValue)?;
        Ok(Self {
            text: String::from(text),
        })
    }
}

impl EncodeContent for Asn1PrintableString {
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

impl EncodeTagged for Asn1PrintableString {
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
impl tc_zeroize::Zeroize for Asn1PrintableString {
    fn zeroize(&mut self) {
        crate::wipe::wipe_string(&mut self.text);
    }
}

super::universal_type!(Asn1PrintableString);

#[cfg(test)]
mod tests {
    use crate::asn1_error::asn1_result;

    use super::Asn1PrintableString;
    use crate::asn1_error::Asn1Error;
    use crate::{Decode, DecodingOptions, Encode, EncodingOptions};

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn only_the_character_set_is_accepted_when_built_or_decoded() {
        for text in ["Example Corp.", "1-2/3", "a (b) c, d:e=f?", ""] {
            assert!(Asn1PrintableString::new(text).is_ok(), "{text:?}");
        }
        for text in ["a@b", "x_y", "*", "café", "tab\t"] {
            assert!(
                matches!(
                    asn1_result(Asn1PrintableString::new(text)),
                    Err(Asn1Error::MalformedValue)
                ),
                "{text:?}"
            );
            let mut wire = std::vec![0x13, text.len() as u8];
            wire.extend_from_slice(text.as_bytes());
            assert!(
                matches!(
                    asn1_result(Asn1PrintableString::decode(&wire, &options())),
                    Err(Asn1Error::MalformedValue)
                ),
                "{text:?}"
            );
        }
    }

    #[test]
    fn the_wire_form_is_one_octet_per_character() {
        let der = EncodingOptions::DER;
        let value = Asn1PrintableString::new("Example Corp.").unwrap();
        let wire = value.encode_to_vec(&der).unwrap();
        assert_eq!(wire[..2], [0x13, 13]);
        assert_eq!(&wire[2..], "Example Corp.".as_bytes());
        let (used, back) = Asn1PrintableString::decode(&wire, &options()).unwrap();
        assert_eq!((used, &back), (wire.len(), &value));
        assert_eq!(back.to_string(), "Example Corp.");
        assert_eq!(
            Asn1PrintableString::decode_der(&wire, &options())
                .unwrap()
                .1,
            value
        );
        assert_eq!(Asn1PrintableString::default().as_str(), "");
    }

    #[test]
    fn the_constructed_form_and_other_tags_are_unexpected_and_cer_limits_the_length() {
        assert!(matches!(
            asn1_result(Asn1PrintableString::decode(
                &[0x33, 0x02, 0x13, 0x00],
                &options()
            )),
            Err(Asn1Error::UnexpectedTag)
        ));
        assert!(matches!(
            asn1_result(Asn1PrintableString::decode(&[0x04, 0x01, 0x31], &options())),
            Err(Asn1Error::UnexpectedTag)
        ));
        let long =
            Asn1PrintableString::new(&String::from_utf8(std::vec![b'1'; 1001]).unwrap()).unwrap();
        assert!(matches!(
            asn1_result(long.encode_to_vec(&EncodingOptions::CER)),
            Err(Asn1Error::PrimitiveTooLong)
        ));
        assert!(long.encode_to_vec(&EncodingOptions::DER).is_ok());
    }
}
