//! RFC 3739 §3.2.2 type of biometric data.
//!
//! ```text
//! TypeOfBiometricData ::= CHOICE {
//!     predefinedBiometricType PredefinedBiometricType,
//!     biometricDataOid        OBJECT IDENTIFIER }
//!
//! PredefinedBiometricType ::= INTEGER {
//!     picture(0), handwritten-signature(1) }
//!     (picture|handwritten-signature)
//! ```
//!
//! A predefined type outside the two values is `MalformedValue`.
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::{
    Asn1Error, Asn1Integer, Asn1Oid, Asn1Reader, Asn1Writer, Decode, DecodeInner, DecodingContext,
    Encode, EncodingOptions,
};

const PICTURE: u8 = 0;
const HANDWRITTEN_SIGNATURE: u8 = 1;

/// One of the predefined biometric types, or one named by an OID.
///
/// ```
/// use tc_asn1::{Encode, EncodingOptions};
/// use tc_asn1_x509::qualified::TypeOfBiometricData;
///
/// let picture = TypeOfBiometricData::Picture;
/// assert_eq!(picture.encode_to_vec(&EncodingOptions::DER)?, b"\x02\x01\x00");
/// # Ok::<(), std::io::Error>(())
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum TypeOfBiometricData {
    /// `picture(0)`, a picture of the subject.
    Picture,
    /// `handwritten-signature(1)`.
    HandwrittenSignature,
    /// `biometricDataOid`, a type named by an OID.
    Oid(Asn1Oid),
}

impl DecodeInner for TypeOfBiometricData {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let tag = reader.tag();
        if tag == Asn1Integer::TAG {
            let value = Asn1Integer::decode_inner_from_reader(reader, context)?;
            Ok(match u8::try_from(&value) {
                Ok(PICTURE) => Self::Picture,
                Ok(HANDWRITTEN_SIGNATURE) => Self::HandwrittenSignature,
                _ => return Err(Asn1Error::MalformedValue.into()),
            })
        } else if tag == Asn1Oid::TAG {
            Ok(Self::Oid(Asn1Oid::decode_inner_from_reader(
                reader, context,
            )?))
        } else {
            Err(Asn1Error::UnexpectedTag.into())
        }
    }
}

impl Decode for TypeOfBiometricData {}

// Each alternative writes its own tag: an INTEGER for the predefined types.
impl Encode for TypeOfBiometricData {
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Picture => Asn1Integer::from(PICTURE).encoded_len(rules),
            Self::HandwrittenSignature => {
                Asn1Integer::from(HANDWRITTEN_SIGNATURE).encoded_len(rules)
            }
            Self::Oid(oid) => oid.encoded_len(rules),
        }
    }

    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Picture => Asn1Integer::from(PICTURE).encode_to_writer(rules, out),
            Self::HandwrittenSignature => {
                Asn1Integer::from(HANDWRITTEN_SIGNATURE).encode_to_writer(rules, out)
            }
            Self::Oid(oid) => oid.encode_to_writer(rules, out),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::test_util::{Failure, failure};
    use tc_asn1::{Asn1Error, Decode, DecodingOptions, Encode, EncodingOptions};

    use super::TypeOfBiometricData;

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn every_alternative_round_trips_under_its_own_tag() {
        for (value, wire) in [
            (TypeOfBiometricData::Picture, &b"\x02\x01\x00"[..]),
            (TypeOfBiometricData::HandwrittenSignature, b"\x02\x01\x01"),
            (
                TypeOfBiometricData::Oid("1.2.3".parse().unwrap()),
                b"\x06\x02\x2a\x03",
            ),
        ] {
            assert_eq!(value.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
            assert_eq!(
                TypeOfBiometricData::decode_der(wire, &options()).unwrap().1,
                value
            );
        }
    }

    #[test]
    fn other_predefined_values_and_other_types_are_rejected() {
        for wire in [&b"\x02\x01\x02"[..], b"\x02\x01\xff", b"\x02\x02\x01\x00"] {
            assert_eq!(
                failure(TypeOfBiometricData::decode_der(wire, &options())),
                Err(Failure::Asn1(Asn1Error::MalformedValue))
            );
        }
        assert_eq!(
            failure(TypeOfBiometricData::decode_der(b"\x0a\x01\x00", &options())),
            Err(Failure::Asn1(Asn1Error::UnexpectedTag))
        );
    }
}
