//! X9.62 explicit elliptic-curve domain parameters.
//!
//! ```text
//! ECParameters ::= SEQUENCE {
//!     version INTEGER { ecpVer1(1) } (ecpVer1),
//!     fieldID FieldID, curve Curve, base ECPoint, order INTEGER,
//!     cofactor INTEGER OPTIONAL }
//! ECPoint ::= OCTET STRING
//! ```
//!
//! Known fields determine coefficient and point widths. Unknown fields skip
//! width checks, but still require a supported point prefix. No curve arithmetic,
//! primality, point membership or subgroup validation is performed.

use std::io::{self, Read, Write};
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{Asn1Reader, Asn1Writer};

use core::fmt;

use tc_asn1::{
    Asn1Error, Asn1Integer, Asn1OctetString, Decode, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::ec::{Curve, FieldId};

/// Explicit domain parameters with version one and structurally consistent widths.
///
/// ```
/// use tc_asn1::{Asn1OctetString, Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_x9::ec::{Curve, FieldId, X9EcParameters};
///
/// let value = X9EcParameters::new(
///     FieldId::prime_field(251)?,
///     Curve::new(Asn1OctetString::new(&[1]), Asn1OctetString::new(&[2])),
///     Asn1OctetString::new(&[4, 3, 4]), 17.into(),
/// )?.with_cofactor(1.into())?;
/// let der = value.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(X9EcParameters::decode_der(&der, &DecodingOptions::default())?.1, value);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct X9EcParameters {
    field_id: FieldId,
    curve: Curve,
    base: Asn1OctetString,
    order: Asn1Integer,
    cofactor: Option<Asn1Integer>,
}

impl X9EcParameters {
    /// Checks field-element widths, point encoding shape and a positive order.
    /// Violations return `MalformedValue`; no arithmetic validation is performed.
    /// Variable time: branches only on the encoding structure.
    pub fn new(
        field_id: FieldId,
        curve: Curve,
        base: Asn1OctetString,
        order: Asn1Integer,
    ) -> io::Result<Self> {
        field_id.validate()?;
        let width = field_id.field_size_bytes();
        if width.is_some_and(|n| curve.a().as_bytes().len() != n || curve.b().as_bytes().len() != n)
        {
            return Err(Asn1Error::MalformedValue.into());
        }
        let bytes = base.as_bytes();
        let expected = match bytes.first() {
            Some(0) => Some(1),
            Some(2 | 3) => width
                .map(|n| n.checked_add(1).ok_or(Asn1Error::LengthOverflow))
                .transpose()?,
            Some(4 | 6 | 7) => width
                .map(|n| {
                    n.checked_mul(2)
                        .and_then(|n| n.checked_add(1))
                        .ok_or(Asn1Error::LengthOverflow)
                })
                .transpose()?,
            _ => return Err(Asn1Error::MalformedValue.into()),
        };
        if expected.is_some_and(|n| n != bytes.len()) || !positive(&order) {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self {
            field_id,
            curve,
            base,
            order,
            cofactor: None,
        })
    }

    /// Sets a positive cofactor; zero or negative values return `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    pub fn with_cofactor(mut self, cofactor: Asn1Integer) -> io::Result<Self> {
        if !positive(&cofactor) {
            return Err(Asn1Error::MalformedValue.into());
        }
        self.cofactor = Some(cofactor);
        Ok(self)
    }

    /// Returns the field definition.
    /// Variable time: branches only on the encoding structure.
    pub fn field_id(&self) -> &FieldId {
        &self.field_id
    }

    /// Returns the coefficients and optional seed.
    /// Variable time: branches only on the encoding structure.
    pub fn curve(&self) -> &Curve {
        &self.curve
    }

    /// Returns the encoded base point.
    /// Variable time: branches only on the encoding structure.
    pub fn base(&self) -> &Asn1OctetString {
        &self.base
    }

    /// Returns the subgroup order.
    /// Variable time: branches only on the encoding structure.
    pub fn order(&self) -> &Asn1Integer {
        &self.order
    }

    /// Returns the optional cofactor.
    /// Variable time: branches only on the encoding structure.
    pub fn cofactor(&self) -> Option<&Asn1Integer> {
        self.cofactor.as_ref()
    }
}

fn positive(value: &Asn1Integer) -> bool {
    !value.is_negative() && value.as_bytes() != [0]
}

impl fmt::Display for X9EcParameters {
    /// Variable time: branches only on the encoding structure.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, order {}", self.field_id, self.order)
    }
}

impl DecodeInner for X9EcParameters {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::new(reader, Self::TAG, context);
        fields.init()?;
        if fields.field::<Asn1Integer>(context)?.as_bytes() != [1] {
            return Err(Asn1Error::MalformedValue.into());
        }
        let field_id = fields.field(context)?;
        let curve = fields.field(context)?;
        let base = fields.field(context)?;
        let order = fields.field(context)?;
        let cofactor = fields.field_opt(context)?;
        fields.finish()?;
        let mut value = Self::new(field_id, curve, base, order)?;
        if let Some(cofactor) = cofactor {
            value = value.with_cofactor(cofactor)?;
        }
        Ok(value)
    }
}

impl EncodeContent for X9EcParameters {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        3 + self.field_id.encoded_len(rules)
            + self.curve.encoded_len(rules)
            + self.base.encoded_len(rules)
            + self.order.encoded_len(rules)
            + self.cofactor.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        Asn1Integer::from(1).encode_to_writer(rules, out)?;
        self.field_id.encode_to_writer(rules, out)?;
        self.curve.encode_to_writer(rules, out)?;
        self.base.encode_to_writer(rules, out)?;
        self.order.encode_to_writer(rules, out)?;
        if let Some(value) = &self.cofactor {
            value.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for X9EcParameters {}

impl Tagged for X9EcParameters {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for X9EcParameters {}

impl Encode for X9EcParameters {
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
    use std::{vec, vec::Vec};

    use tc_asn1::{
        Asn1Error, Asn1Integer, Asn1Null, Asn1OctetString, Decode, DecodingOptions, Encode,
        EncodingOptions,
    };

    use super::X9EcParameters;
    use crate::ec::{Curve, FieldId};

    fn curve(a: &[u8], b: &[u8]) -> Curve {
        Curve::new(Asn1OctetString::new(a), Asn1OctetString::new(b))
    }

    fn unchecked_wire(curve: &Curve, base: &[u8], order: i32) -> Vec<u8> {
        let rules = EncodingOptions::DER;
        let mut contents = vec![2, 1, 1];
        contents.extend(
            FieldId::prime_field(251)
                .unwrap()
                .encode_to_vec(&rules)
                .unwrap(),
        );
        contents.extend(curve.encode_to_vec(&rules).unwrap());
        contents.extend(Asn1OctetString::new(base).encode_to_vec(&rules).unwrap());
        contents.extend(Asn1Integer::from(order).encode_to_vec(&rules).unwrap());
        let mut wire = vec![0x30, contents.len() as u8];
        wire.extend(contents);
        wire
    }

    #[test]
    fn the_synthetic_prime_field_has_the_correct_sign_octet_and_sequence_lengths() {
        let value = X9EcParameters::new(
            FieldId::prime_field(251).unwrap(),
            curve(&[1], &[2]),
            Asn1OctetString::new(&[4, 3, 4]),
            17.into(),
        )
        .unwrap()
        .with_cofactor(1.into())
        .unwrap();
        let wire = [
            0x30, 0x25, 2, 1, 1, 0x30, 0x0d, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 1, 1, 2, 2, 0,
            0xfb, 0x30, 6, 4, 1, 1, 4, 1, 2, 4, 3, 4, 3, 4, 2, 1, 17, 2, 1, 1,
        ];
        assert_eq!(value.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
        assert_eq!(
            X9EcParameters::decode_der(&wire, &DecodingOptions::default())
                .unwrap()
                .1,
            value
        );
        assert_eq!(
            X9EcParameters::decode(&wire, &DecodingOptions::default())
                .unwrap()
                .1,
            value
        );
    }

    #[test]
    fn both_coefficients_must_match_the_known_field_width() {
        for (a, b) in [
            (&[][..], &[2][..]),
            (&[1, 2][..], &[2][..]),
            (&[1][..], &[][..]),
            (&[1][..], &[2, 3][..]),
        ] {
            let c = curve(a, b);
            assert_eq!(
                failure(X9EcParameters::new(
                    FieldId::prime_field(251).unwrap(),
                    c.clone(),
                    Asn1OctetString::new(&[0]),
                    1.into()
                )),
                Err(Failure::Asn1(Asn1Error::MalformedValue))
            );
            assert_eq!(
                failure(X9EcParameters::decode_der(
                    &unchecked_wire(&c, &[0], 1),
                    &DecodingOptions::default()
                )),
                Err(Failure::Asn1(Asn1Error::MalformedValue))
            );
        }
    }

    #[test]
    fn each_point_prefix_requires_its_exact_length_and_unknown_prefixes_are_rejected() {
        for (prefix, length) in [
            (0, 1),
            (2, 2),
            (3, 2),
            (4, 3),
            (6, 3),
            (7, 3),
            (5, usize::MAX),
        ] {
            for size in 0..6 {
                let mut bytes = vec![0; size];
                if size != 0 {
                    bytes[0] = prefix;
                }
                let value = X9EcParameters::new(
                    FieldId::prime_field(251).unwrap(),
                    curve(&[1], &[2]),
                    Asn1OctetString::new(&bytes),
                    1.into(),
                );
                let decoded = X9EcParameters::decode_der(
                    &unchecked_wire(&curve(&[1], &[2]), &bytes, 1),
                    &DecodingOptions::default(),
                );
                if size == length {
                    assert_eq!(decoded.unwrap().1, value.unwrap());
                } else {
                    assert_eq!(
                        failure(value),
                        Err(Failure::Asn1(Asn1Error::MalformedValue))
                    );
                    assert_eq!(
                        failure(decoded),
                        Err(Failure::Asn1(Asn1Error::MalformedValue))
                    );
                }
            }
        }
    }

    #[test]
    fn version_order_and_cofactor_constraints_apply_to_decoding_too() {
        for n in [0i32, -1] {
            assert_eq!(
                failure(X9EcParameters::new(
                    FieldId::prime_field(251).unwrap(),
                    curve(&[1], &[2]),
                    Asn1OctetString::new(&[0]),
                    n.into()
                )),
                Err(Failure::Asn1(Asn1Error::MalformedValue))
            );
            assert_eq!(
                failure(X9EcParameters::decode_der(
                    &unchecked_wire(&curve(&[1], &[2]), &[0], n),
                    &DecodingOptions::default()
                )),
                Err(Failure::Asn1(Asn1Error::MalformedValue))
            );
            let wire = unchecked_wire(&curve(&[1], &[2]), &[0], 1);
            let value = X9EcParameters::decode_der(&wire, &DecodingOptions::default())
                .unwrap()
                .1;
            assert_eq!(
                failure(value.with_cofactor(n.into())),
                Err(Failure::Asn1(Asn1Error::MalformedValue))
            );
            let mut bad = wire.clone();
            bad.extend_from_slice(&[2, 1, n as u8]);
            bad[1] += 3;
            assert_eq!(
                failure(X9EcParameters::decode_der(
                    &bad,
                    &DecodingOptions::default()
                )),
                Err(Failure::Asn1(Asn1Error::MalformedValue))
            );
            let mut bad_version = wire;
            bad_version[4] = n as u8;
            assert_eq!(
                failure(X9EcParameters::decode_der(
                    &bad_version,
                    &DecodingOptions::default()
                )),
                Err(Failure::Asn1(Asn1Error::MalformedValue))
            );
        }
    }

    #[test]
    fn explicit_parameters_require_all_mandatory_fields_and_no_trailing_object() {
        assert_eq!(
            failure(X9EcParameters::decode_der(
                b"\x30\x03\x02\x01\x01",
                &DecodingOptions::default()
            )),
            Err(Failure::Kind(std::io::ErrorKind::UnexpectedEof))
        );
        let mut wrong = unchecked_wire(&curve(&[1], &[2]), &[0], 1);
        wrong[5] = 0x31;
        assert_eq!(
            failure(X9EcParameters::decode_der(
                &wrong,
                &DecodingOptions::default()
            )),
            Err(Failure::Asn1(Asn1Error::UnexpectedTag))
        );
        let mut extra = unchecked_wire(&curve(&[1], &[2]), &[0], 1);
        extra.extend_from_slice(&[5, 0]);
        extra[1] += 2;
        assert_eq!(
            failure(X9EcParameters::decode_der(
                &extra,
                &DecodingOptions::default()
            )),
            Err(Failure::Kind(std::io::ErrorKind::InvalidData))
        );
    }

    #[test]
    fn unknown_fields_skip_width_checks_but_still_check_point_prefixes() {
        for base in [&b"\x02"[..], &b"\x04\x01\x02\x03\x04"[..]] {
            let field = FieldId::other("1.2.3".parse().unwrap(), Asn1Null.into()).unwrap();
            let value = X9EcParameters::new(
                field,
                curve(&[], &[1, 2, 3]),
                Asn1OctetString::new(base),
                1.into(),
            )
            .unwrap();
            let wire = value.encode_to_vec(&EncodingOptions::DER).unwrap();
            assert_eq!(
                X9EcParameters::decode_der(&wire, &DecodingOptions::default())
                    .unwrap()
                    .1,
                value
            );
        }
        for base in [&b"\x05"[..], &b"\x00\x00"[..]] {
            let field = FieldId::other("1.2.3".parse().unwrap(), Asn1Null.into()).unwrap();
            assert_eq!(
                failure(X9EcParameters::new(
                    field,
                    curve(&[], &[]),
                    Asn1OctetString::new(base),
                    1.into()
                )),
                Err(Failure::Asn1(Asn1Error::MalformedValue))
            );
        }
    }
}
