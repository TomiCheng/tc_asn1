//! X9.42 Diffie-Hellman domain validation parameters.
//!
//! ```text
//! ValidationParams ::= SEQUENCE {
//!     seed        BIT STRING,
//!     pgenCounter INTEGER }
//! ```
//!
//! The values are carried as encoded; regenerating the domain parameters
//! from the seed belongs to the validator.

use std::io::{self, Read, Write};
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{Asn1Reader, Asn1Writer};

use tc_asn1::{
    Asn1BitString, Asn1Integer, Decode, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// The seed and counter that generated a set of X9.42 domain parameters.
///
/// ```
/// use tc_asn1::{Asn1BitString, Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_x9::dh::ValidationParams;
///
/// let params = ValidationParams::new(Asn1BitString::from_bytes(&[0x5a; 20]), 42.into());
/// let der = params.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(ValidationParams::decode_der(&der, &DecodingOptions::default())?.1, params);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ValidationParams {
    seed: Asn1BitString,
    pgen_counter: Asn1Integer,
}

impl ValidationParams {
    /// Stores the seed and counter without checking them against any domain.
    /// Variable time: branches only on the encoding structure.
    pub fn new(seed: Asn1BitString, pgen_counter: Asn1Integer) -> Self {
        Self { seed, pgen_counter }
    }

    /// Returns the generation seed.
    /// Variable time: branches only on the encoding structure.
    pub fn seed(&self) -> &Asn1BitString {
        &self.seed
    }

    /// Returns the generation counter.
    /// Variable time: branches only on the encoding structure.
    pub fn pgen_counter(&self) -> &Asn1Integer {
        &self.pgen_counter
    }
}

impl DecodeInner for ValidationParams {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::new(reader, Self::TAG, context);
        fields.init()?;
        let seed = fields.field(context)?;
        let pgen_counter = fields.field(context)?;
        fields.finish()?;
        Ok(Self::new(seed, pgen_counter))
    }
}

impl EncodeContent for ValidationParams {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.seed.encoded_len(rules) + self.pgen_counter.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.seed.encode_to_writer(rules, out)?;
        self.pgen_counter.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for ValidationParams {}

impl Tagged for ValidationParams {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for ValidationParams {}

impl Encode for ValidationParams {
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
    use tc_asn1::{Asn1BitString, Asn1Error, Decode, DecodingOptions, Encode, EncodingOptions};

    use super::ValidationParams;

    #[test]
    fn the_seed_and_counter_encode_in_order_and_round_trip_under_every_rule() {
        let value = ValidationParams::new(Asn1BitString::from_bytes(&[0xab, 0xcd]), 300.into());
        assert_eq!(
            value.encode_to_vec(&EncodingOptions::DER).unwrap(),
            [
                0x30, 0x09, 0x03, 0x03, 0x00, 0xab, 0xcd, 0x02, 0x02, 0x01, 0x2c
            ]
        );
        for rules in [
            EncodingOptions::BER,
            EncodingOptions::DER,
            EncodingOptions::CER,
        ] {
            let wire = value.encode_to_vec(&rules).unwrap();
            assert_eq!(
                ValidationParams::decode(&wire, &DecodingOptions::default())
                    .unwrap()
                    .1,
                value
            );
        }
    }

    #[test]
    fn missing_swapped_or_extra_fields_are_rejected() {
        for (wire, error) in [
            (
                &b"\x30\x04\x03\x02\x00\xab"[..],
                Failure::Kind(std::io::ErrorKind::UnexpectedEof),
            ),
            (
                &b"\x30\x07\x02\x01\x01\x03\x02\x00\xab"[..],
                Failure::Asn1(Asn1Error::UnexpectedTag),
            ),
            (
                &b"\x30\x0a\x03\x02\x00\xab\x02\x01\x01\x02\x01\x01"[..],
                Failure::Kind(std::io::ErrorKind::InvalidData),
            ),
        ] {
            assert_eq!(
                failure(ValidationParams::decode_der(
                    wire,
                    &DecodingOptions::default()
                )),
                Err(error)
            );
        }
    }
}
