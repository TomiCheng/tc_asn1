//! RFC 5280 §5.2.3 CRL number, also the value of the delta CRL indicator.
//!
//! ```text
//! CRLNumber ::= INTEGER (0..MAX)
//! BaseCRLNumber ::= CRLNumber
//! ```
//!
//! Comparing numbers across CRLs from the same issuer belongs to the validator.
use std::fmt;
use std::io::{self, Read, Write};

use tc_asn1::{
    Asn1Error, Asn1Integer, Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner,
    DecodingContext, Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged,
};

/// A monotonically increasing CRL sequence number.
/// Arbitrarily large non-negative integers are preserved; RFC 5280 allows up to 20 octets.
///
/// # Examples
///
/// ```
/// use tc_asn1_x509::crl::CrlNumber;
///
/// let number = CrlNumber::new(42)?;
/// assert_eq!(number.to_string(), "42");
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CrlNumber {
    number: Asn1Integer,
}

impl CrlNumber {
    /// Creates a non-negative CRL number. Negative values are `MalformedValue`.
    pub fn new(number: impl Into<Asn1Integer>) -> io::Result<Self> {
        let number = number.into();
        if number.is_negative() {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self { number })
    }

    /// Returns the number without narrowing it to a machine integer.
    pub fn number(&self) -> &Asn1Integer {
        &self.number
    }
}

impl fmt::Display for CrlNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.number.fmt(f)
    }
}

impl DecodeContent for CrlNumber {
    const CONSTRUCTED: bool = false;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Self::new(Asn1Integer::decode_content_from_reader(reader, context)?)
    }
}

impl DecodeInner for CrlNumber {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let number = Asn1Integer::decode_inner_from_reader(reader, context)?;
        Self::new(number)
    }
}

impl EncodeContent for CrlNumber {
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.number.content_len(rules)
    }

    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.number.encode_content_to_writer(rules, out)
    }
}

impl Decode for CrlNumber {}

impl Tagged for CrlNumber {
    const TAG: &'static [u8] = Asn1Integer::TAG;
}

impl EncodeTagged for CrlNumber {}

impl Encode for CrlNumber {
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

#[cfg(test)]
mod tests {
    use crate::test_util::{Failure, failure};
    use tc_asn1::{Asn1Error, Decode, DecodingOptions, Encode, EncodingOptions};

    use super::CrlNumber;

    #[test]
    fn zero_and_a_twenty_octet_number_round_trip_without_narrowing() {
        let mut long = [0x02, 20, 0x7f].to_vec();
        long.extend([0xff; 19]);
        for wire in [&b"\x02\x01\x00"[..], &long[..]] {
            let (used, value) = CrlNumber::decode_der(wire, &DecodingOptions::default()).unwrap();
            assert_eq!(used, wire.len());
            assert_eq!(value.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
        }
    }

    #[test]
    fn negative_numbers_and_non_integer_tags_are_rejected() {
        assert_eq!(
            failure(CrlNumber::new(-1)),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        );
        assert!(matches!(
            failure(CrlNumber::decode(
                b"\x02\x01\xff",
                &DecodingOptions::default()
            )),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        ));
        assert!(matches!(
            failure(CrlNumber::decode(
                b"\x04\x01\x00",
                &DecodingOptions::default()
            )),
            Err(Failure::Asn1(Asn1Error::UnexpectedTag))
        ));
    }
}
