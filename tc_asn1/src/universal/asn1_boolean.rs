use std::fmt;
use std::io::{self, Read, Write};

use crate::traits::decode_content::read_primitive_contents;
use crate::{
    Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged,
};

/// A `bool` with the BOOLEAN encoding.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1Boolean, Decode, DecodingOptions, Encode, EncodingOptions};
///
/// let der = EncodingOptions::DER;
/// let options = DecodingOptions::default();
///
/// assert_eq!(Asn1Boolean::from(true).encode_to_vec(&der)?, [0x01, 0x01, 0xFF]);
/// assert_eq!(Asn1Boolean::from(false).encode_to_vec(&der)?, [0x01, 0x01, 0x00]);
///
/// // BER takes any nonzero octet as TRUE; DER insists on FF.
/// let (_, lenient) = Asn1Boolean::decode(&[0x01, 0x01, 0x01], &options)?;
/// assert!(lenient.is_true());
/// assert!(Asn1Boolean::decode_der(&[0x01, 0x01, 0x01], &options).is_err());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Asn1Boolean(bool);

impl Asn1Boolean {
    /// The identifier octets, [`tag::BOOLEAN`](crate::tag::BOOLEAN).
    pub const TAG: &'static [u8] = super::tag::BOOLEAN;

    /// Whether the value is TRUE.
    pub const fn is_true(&self) -> bool {
        self.0
    }

    /// Whether the value is FALSE.
    pub const fn is_false(&self) -> bool {
        !self.0
    }
}

impl From<bool> for Asn1Boolean {
    fn from(value: bool) -> Self {
        Self(value)
    }
}

impl fmt::Display for Asn1Boolean {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(if self.0 { "TRUE" } else { "FALSE" })
    }
}

impl DecodeContent for Asn1Boolean {
    const CONSTRUCTED: bool = false;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Self::decode_content(&read_primitive_contents(reader)?, context)
    }

    fn decode_content(value: &[u8], context: &mut DecodingContext) -> io::Result<Self> {
        match value {
            // BER takes any nonzero octet as TRUE; under DER TRUE is FF only (X.690 §11.1).
            // Encoding always writes FF.
            [octet] => {
                if context.is_der() && !matches!(octet, 0x00 | 0xFF) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "BOOLEAN TRUE other than FF under DER",
                    ));
                }
                Ok(Asn1Boolean(*octet != 0))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed BOOLEAN",
            )),
        }
    }
}

impl EncodeContent for Asn1Boolean {
    fn encode_content_to_writer<W: Write>(
        &self,
        _rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        out.value(&[u8::from(self.0).wrapping_neg()])
    }

    fn content_len(&self, _rules: &EncodingOptions) -> u64 {
        1
    }
}

impl DecodeInner for Asn1Boolean {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        crate::traits::decode_inner::expect_tag(reader, Self::TAG, context)?;
        Self::decode_content_from_reader(reader, context)
    }
}

impl Decode for Asn1Boolean {}

impl Tagged for Asn1Boolean {
    const TAG: &'static [u8] = Self::TAG;
}

impl EncodeTagged for Asn1Boolean {}

impl Encode for Asn1Boolean {
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        self.encoded_len_tagged(Self::TAG, rules)
    }

    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.encode_tagged_to_writer(Self::TAG, rules, out)
    }
}

#[cfg(feature = "zeroize")]
impl tc_zeroize::Zeroize for Asn1Boolean {
    fn zeroize(&mut self) {
        tc_zeroize::Zeroize::zeroize(&mut self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DecodingOptions, EncodingType, LengthForm};

    fn ber() -> DecodingContext {
        DecodingContext::new(DecodingOptions::default())
    }

    fn der() -> DecodingContext {
        DecodingContext::new_der(DecodingOptions::default())
    }

    #[test]
    fn true_is_ff_and_false_is_00_under_every_rule_set() {
        for rules in [
            EncodingType::Ber(LengthForm::Definite),
            EncodingType::Ber(LengthForm::Indefinite),
            EncodingType::Cer,
            EncodingType::Der,
        ] {
            let rules = EncodingOptions::new(rules);
            assert_eq!(
                Asn1Boolean::from(true).encode_to_vec(&rules).unwrap(),
                [0x01, 0x01, 0xFF]
            );
            assert_eq!(
                Asn1Boolean::from(false).encode_to_vec(&rules).unwrap(),
                [0x01, 0x01, 0x00]
            );
        }
    }

    #[test]
    fn any_nonzero_octet_is_true_under_ber_but_only_ff_under_der() {
        for octet in [0x01, 0x7F, 0x80, 0xFF] {
            let value = Asn1Boolean::decode_content(&[octet], &mut ber()).unwrap();
            assert!(value.is_true());
            let strict = Asn1Boolean::decode_content(&[octet], &mut der());
            if octet == 0xFF {
                assert!(strict.unwrap().is_true());
            } else {
                assert_eq!(strict.unwrap_err().kind(), io::ErrorKind::InvalidData);
            }
        }
        let value = Asn1Boolean::decode_content(&[0x00], &mut der()).unwrap();
        assert!(value.is_false());
    }

    #[test]
    fn a_lenient_true_re_encodes_as_ff() {
        let value = Asn1Boolean::decode_content(&[0x01], &mut ber()).unwrap();
        assert_eq!(
            value.encode_to_vec(&EncodingOptions::DER).unwrap(),
            [0x01, 0x01, 0xFF]
        );
    }

    #[test]
    fn a_contents_length_other_than_one_is_malformed() {
        for value in [&[][..], &[0x00, 0x00]] {
            let error = Asn1Boolean::decode_content(value, &mut ber()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn it_converts_from_bool_and_displays_in_asn1_notation() {
        let value = Asn1Boolean::from(true);
        assert!(value.is_true());
        assert!(!value.is_false());
        assert_eq!(value.to_string(), "TRUE");
        assert_eq!(Asn1Boolean::from(false).to_string(), "FALSE");
        assert_eq!(format!("{value:>6}|"), "  TRUE|");
    }
}
