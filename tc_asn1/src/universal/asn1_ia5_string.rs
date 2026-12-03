use super::cer_common::check_cer_primitive;
use std::io::{self, Read, Write};

use crate::asn1_error::Asn1Error;
use crate::traits::decode_content::read_primitive_contents;
use crate::traits::encode_tagged::default_encode_tagged_to_writer;
use crate::{
    Asn1Reader, Asn1Writer, DecodeContent, DecodingContext, EncodeContent, EncodeTagged,
    EncodingOptions,
};

/// Text in 7-bit ASCII.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1Ia5String, Decode, DecodingOptions, Encode, EncodingOptions};
///
/// let text = Asn1Ia5String::new("user@example.com")?;
/// let der = text.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der[..2], [0x16, 16]);
/// assert_eq!(&der[2..], "user@example.com".as_bytes());
/// let (_, back) = Asn1Ia5String::decode(&der, &DecodingOptions::default())?;
/// assert_eq!(back.as_str(), "user@example.com");
///
/// // Anything above 0x7F is out; use UTF8String.
/// assert!(Asn1Ia5String::new("café").is_err());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Asn1Ia5String {
    text: String,
}

impl Asn1Ia5String {
    /// The identifier octets, [`tag::IA5_STRING`](crate::tag::IA5_STRING).
    pub const TAG: &'static [u8] = super::tag::IA5_STRING;

    /// Rejects any non-ASCII character.
    pub fn new(text: &str) -> io::Result<Self> {
        if !text.is_ascii() {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self {
            text: String::from(text),
        })
    }

    /// The text, ASCII only.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl std::fmt::Display for Asn1Ia5String {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl DecodeContent for Asn1Ia5String {
    const CONSTRUCTED: bool = false;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Self::decode_content(&read_primitive_contents(reader)?, context)
    }

    fn decode_content(value: &[u8], _context: &mut DecodingContext) -> io::Result<Self> {
        if !value.is_ascii() {
            return Err(Asn1Error::MalformedValue.into());
        }
        // ASCII is a subset of UTF-8, so this cannot fail after the check above
        let text = std::str::from_utf8(value).map_err(|_| Asn1Error::MalformedValue)?;
        Ok(Self {
            text: String::from(text),
        })
    }
}

impl EncodeContent for Asn1Ia5String {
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

impl EncodeTagged for Asn1Ia5String {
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
impl tc_zeroize::Zeroize for Asn1Ia5String {
    fn zeroize(&mut self) {
        crate::wipe::wipe_string(&mut self.text);
    }
}

super::universal_type!(Asn1Ia5String);

#[cfg(test)]
mod tests {
    use crate::asn1_error::asn1_result;

    use super::Asn1Ia5String;
    use crate::asn1_error::Asn1Error;
    use crate::{Decode, DecodingOptions, Encode, EncodingOptions};

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn only_the_character_set_is_accepted_when_built_or_decoded() {
        for text in ["user@example.com", "http://a/b?c=d", "tab\tnl\n", ""] {
            assert!(Asn1Ia5String::new(text).is_ok(), "{text:?}");
        }
        for text in ["café", "台北", "😀"] {
            assert!(
                matches!(
                    asn1_result(Asn1Ia5String::new(text)),
                    Err(Asn1Error::MalformedValue)
                ),
                "{text:?}"
            );
            let mut wire = std::vec![0x16, text.len() as u8];
            wire.extend_from_slice(text.as_bytes());
            assert!(
                matches!(
                    asn1_result(Asn1Ia5String::decode(&wire, &options())),
                    Err(Asn1Error::MalformedValue)
                ),
                "{text:?}"
            );
        }
    }

    #[test]
    fn the_wire_form_is_one_octet_per_character() {
        let der = EncodingOptions::DER;
        let value = Asn1Ia5String::new("user@example.com").unwrap();
        let wire = value.encode_to_vec(&der).unwrap();
        assert_eq!(wire[..2], [0x16, 16]);
        assert_eq!(&wire[2..], "user@example.com".as_bytes());
        let (used, back) = Asn1Ia5String::decode(&wire, &options()).unwrap();
        assert_eq!((used, &back), (wire.len(), &value));
        assert_eq!(back.to_string(), "user@example.com");
        assert_eq!(
            Asn1Ia5String::decode_der(&wire, &options()).unwrap().1,
            value
        );
        assert_eq!(Asn1Ia5String::default().as_str(), "");
    }

    #[test]
    fn the_constructed_form_and_other_tags_are_unexpected_and_cer_limits_the_length() {
        assert!(matches!(
            asn1_result(Asn1Ia5String::decode(&[0x36, 0x02, 0x16, 0x00], &options())),
            Err(Asn1Error::UnexpectedTag)
        ));
        assert!(matches!(
            asn1_result(Asn1Ia5String::decode(&[0x04, 0x01, 0x31], &options())),
            Err(Asn1Error::UnexpectedTag)
        ));
        let long = Asn1Ia5String::new(&String::from_utf8(std::vec![b'1'; 1001]).unwrap()).unwrap();
        assert!(matches!(
            asn1_result(long.encode_to_vec(&EncodingOptions::CER)),
            Err(Asn1Error::PrimitiveTooLong)
        ));
        assert!(long.encode_to_vec(&EncodingOptions::DER).is_ok());
    }
}
