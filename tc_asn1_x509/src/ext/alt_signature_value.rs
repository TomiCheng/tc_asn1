//! ITU-T X.509 (2019) `AltSignatureValue` alternative-signature extension value.
//!
//! ```text
//! AltSignatureValue ::= BIT STRING
//! ```
//!
//! This is a typed wrapper with the same encoding as `Asn1BitString`.
//! Algorithm suitability, bit lengths, extension combinations and the signed
//! data are the responsibility of the validator or signing layer.
use std::io::{self, Read, Write};

use tc_asn1::{
    Asn1BitString, Asn1Reader, Asn1Writer, Decode, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged,
};

/// The alternative signature bits, distinct from the primary signature.
///
/// ```
/// use tc_asn1::{Asn1BitString, Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_x509::ext::AltSignatureValue;
///
/// let value = AltSignatureValue::new(Asn1BitString::from_bytes(&[0xaa]));
/// assert_eq!(value.signature_value().as_bytes(), &[0xaa]);
/// let der = value.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(AltSignatureValue::decode_der(&der, &DecodingOptions::default())?.1, value);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct AltSignatureValue(Asn1BitString);

impl AltSignatureValue {
    /// Wraps signature bits without interpreting the signing algorithm's format.
    pub fn new(signature_value: Asn1BitString) -> Self {
        Self(signature_value)
    }

    /// Returns the alternative signature bits, including their unused-bit count.
    pub fn signature_value(&self) -> &Asn1BitString {
        &self.0
    }
}

impl From<Asn1BitString> for AltSignatureValue {
    fn from(value: Asn1BitString) -> Self {
        Self(value)
    }
}

impl DecodeInner for AltSignatureValue {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = Asn1BitString::decode_inner_from_reader(reader, context)?;
        Ok(Self(value))
    }
}

impl Decode for AltSignatureValue {}

impl Tagged for AltSignatureValue {
    const TAG: &'static [u8] = Asn1BitString::TAG;
}

impl EncodeContent for AltSignatureValue {
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.0.content_len(rules)
    }

    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.0.encode_content_to_writer(rules, out)
    }
}

impl EncodeTagged for AltSignatureValue {}

impl Encode for AltSignatureValue {
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        self.0.encoded_len(rules)
    }

    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.0.encode_to_writer(rules, out)
    }
}

#[cfg(test)]
mod tests {
    use crate::test_util::{Failure, contents, failure};
    use tc_asn1::{
        Asn1BitString, Asn1Error, Decode, DecodingOptions, Encode, EncodeContent, EncodingOptions,
    };

    use super::AltSignatureValue;

    #[test]
    fn alt_signature_value_preserves_the_underlying_value_and_der_encoding() {
        let inner = Asn1BitString::from_bytes(&[0xaa]);
        let value = AltSignatureValue::from(inner.clone());
        let wire = b"\x03\x02\x00\xaa";
        assert_eq!(value.signature_value(), &inner);
        assert_eq!(value.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
        assert_eq!(
            AltSignatureValue::decode_der(wire, &DecodingOptions::default())
                .unwrap()
                .1,
            value
        );
    }

    #[test]
    fn alt_signature_value_delegates_lengths_and_content_encoding_without_an_extra_wrapper() {
        let inner = Asn1BitString::from_bytes(&[0xaa]);
        let value = AltSignatureValue::from(inner.clone());
        for rules in [
            EncodingOptions::BER,
            EncodingOptions::DER,
            EncodingOptions::CER,
        ] {
            assert_eq!(value.encoded_len(&rules), inner.encoded_len(&rules));
            assert_eq!(
                value.encode_to_vec(&rules).unwrap(),
                inner.encode_to_vec(&rules).unwrap()
            );
            assert_eq!(value.content_len(&rules), inner.content_len(&rules));
            assert_eq!(
                contents(&value, &[0x80], &rules),
                contents(&inner, &[0x80], &rules)
            );
        }
    }

    #[test]
    fn alternative_signature_bits_need_not_be_byte_aligned_or_nonempty() {
        for wire in [&b"\x03\x02\x03\xa0"[..], &b"\x03\x01\x00"[..]] {
            let inner = Asn1BitString::decode_der(wire, &DecodingOptions::default())
                .unwrap()
                .1;
            let value = AltSignatureValue::new(inner.clone());
            assert_eq!(value.signature_value(), &inner);
            assert_eq!(value.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
            assert_eq!(
                AltSignatureValue::decode_der(wire, &DecodingOptions::default())
                    .unwrap()
                    .1,
                value
            );
        }
    }

    #[test]
    fn alt_signature_value_rejects_a_null_in_place_of_its_underlying_tag() {
        assert_eq!(
            failure(AltSignatureValue::decode_der(
                b"\x05\x00",
                &DecodingOptions::default()
            )),
            Err(Failure::Asn1(Asn1Error::UnexpectedTag))
        );
    }
}
