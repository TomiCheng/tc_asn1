//! RFC 8017 A.1.1 RSA public keys.
//!
//! ```text
//! RSAPublicKey ::= SEQUENCE {
//!     modulus        INTEGER,
//!     publicExponent INTEGER }
//! ```
//!
//! Both integers must be positive. Key size and exponent policy belong to the caller.

use std::io::{self, Read, Write};
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{Asn1Reader, Asn1Writer};

use core::fmt;

use tc_asn1::{
    Asn1Error, Asn1Integer, Decode, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// An RSA modulus and public exponent, with no arithmetic validation.
///
/// ```
/// use tc_asn1_pkcs::RsaPublicKey;
///
/// let key = RsaPublicKey::new(323.into(), 5.into());
/// assert_eq!(key.modulus(), &323.into());
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct RsaPublicKey {
    modulus: Asn1Integer,
    public_exponent: Asn1Integer,
}

impl RsaPublicKey {
    /// Stores both integers without checking them; decoding rejects one that is
    /// not positive.
    /// Variable time: branches only on the encoding structure.
    pub fn new(modulus: Asn1Integer, public_exponent: Asn1Integer) -> Self {
        Self {
            modulus,
            public_exponent,
        }
    }

    /// Returns the modulus.
    /// Variable time: branches only on the encoding structure.
    pub fn modulus(&self) -> &Asn1Integer {
        &self.modulus
    }

    /// Returns the public exponent.
    /// Variable time: branches only on the encoding structure.
    pub fn public_exponent(&self) -> &Asn1Integer {
        &self.public_exponent
    }
}

impl fmt::Display for RsaPublicKey {
    /// Variable time: branches only on the encoding structure.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "n: {}, e: {}", self.modulus, self.public_exponent)
    }
}

impl DecodeInner for RsaPublicKey {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::new(reader, Self::TAG, context);
        fields.init()?;
        let modulus = fields.field(context)?;
        let exponent = fields.field(context)?;
        fields.finish()?;
        if [&modulus, &exponent]
            .into_iter()
            .any(|v: &Asn1Integer| v.is_negative() || v.as_bytes() == [0])
        {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self::new(modulus, exponent))
    }
}

impl EncodeContent for RsaPublicKey {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.modulus.encoded_len(rules) + self.public_exponent.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.modulus.encode_to_writer(rules, out)?;
        self.public_exponent.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for RsaPublicKey {}

impl Tagged for RsaPublicKey {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for RsaPublicKey {}

impl Encode for RsaPublicKey {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        self.encoded_len_tagged(Self::TAG, rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.encode_tagged_to_writer(Self::TAG, rules, out)
    }
}

#[cfg(test)]
mod tests {
    use crate::test_util::{Failure, failure};
    use std::string::ToString;

    use tc_asn1::{Asn1Error, Asn1Integer, Decode, DecodingOptions, Encode, EncodingOptions};

    use super::RsaPublicKey;

    #[test]
    fn the_public_key_vector_round_trips_and_displays_both_integers() {
        let key = RsaPublicKey::new(323.into(), 5.into());
        let wire = b"\x30\x07\x02\x02\x01\x43\x02\x01\x05";
        assert_eq!(key.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
        assert_eq!(
            RsaPublicKey::decode(wire, &DecodingOptions::default()).unwrap(),
            (wire.len(), key.clone())
        );
        assert_eq!(
            RsaPublicKey::decode_der(wire, &DecodingOptions::default())
                .unwrap()
                .1,
            key
        );
        assert_eq!(key.to_string(), "n: 323, e: 5");
        assert_eq!(key.public_exponent(), &5.into());
    }

    #[test]
    fn both_public_key_integers_must_be_positive_when_decoded() {
        for (n, e) in [(0, 1), (-1, 1), (1, 0), (1, -1)] {
            let wire = [0x30, 6, 2, 1, n as u8, 2, 1, e as u8];
            let key = RsaPublicKey::new(n.into(), e.into());
            assert_eq!(key.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
            assert_eq!(
                failure(RsaPublicKey::decode_der(&wire, &DecodingOptions::default())),
                Err(Failure::Asn1(Asn1Error::MalformedValue))
            );
        }
    }

    #[test]
    fn public_keys_require_exactly_two_integer_fields_inside_a_sequence() {
        for (wire, error) in [
            (
                &b"\x30\x03\x02\x01\x01"[..],
                Failure::Kind(std::io::ErrorKind::UnexpectedEof),
            ),
            (
                &b"\x30\x08\x02\x01\x01\x02\x01\x01\x05\x00"[..],
                Failure::Kind(std::io::ErrorKind::InvalidData),
            ),
            (
                &b"\x31\x06\x02\x01\x01\x02\x01\x01"[..],
                Failure::Asn1(Asn1Error::UnexpectedTag),
            ),
            (
                &b"\x30\x05\x05\x00\x02\x01\x01"[..],
                Failure::Asn1(Asn1Error::UnexpectedTag),
            ),
        ] {
            assert_eq!(
                failure(RsaPublicKey::decode_der(wire, &DecodingOptions::default())),
                Err(error)
            );
        }
    }

    #[test]
    fn public_key_storage_preserves_large_values_without_enforcing_exponent_policy() {
        let key = RsaPublicKey::new(Asn1Integer::from_unsigned_bytes(&[0xff; 300]), 2.into());
        let wire = key.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(
            RsaPublicKey::decode_der(&wire, &DecodingOptions::default())
                .unwrap()
                .1,
            key
        );
    }
}
