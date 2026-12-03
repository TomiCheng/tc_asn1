//! A directory attribute with one or more ASN.1 values.
//!
//! ```text
//! Attribute ::= SEQUENCE {
//!     type   OBJECT IDENTIFIER,
//!     values SET SIZE (1..MAX) OF ANY }
//! ```
//!
//! Values are classified by tag through `AttributeValue`; unknown types remain
//! ASN.1 objects. DER encoding sorts the SET OF values.

use std::fmt;
use std::io::{self, Read, Write};

use tc_asn1::{
    Asn1Error, Asn1Oid, Asn1Reader, Asn1SetOf, Asn1Writer, Decode, DecodeInner, DecodingContext,
    Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::AttributeValue;
use crate::sequence;

/// An attribute OID and a non-empty set of values.
///
/// # Examples
///
/// ```
/// use tc_asn1::Asn1Oid;
/// use tc_asn1_x500::{Attribute, DirectoryString};
///
/// let attribute = Attribute::new("1.2.3".parse::<Asn1Oid>()?,
///     vec![DirectoryString::new("value")?.into()])?;
/// assert_eq!(attribute.values().len(), 1);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Attribute {
    attribute_type: Asn1Oid,
    values: Asn1SetOf<AttributeValue>,
}

impl Attribute {
    /// Creates an attribute. Empty values return `MalformedValue`.
    pub fn new(
        attribute_type: impl Into<Asn1Oid>,
        values: Vec<AttributeValue>,
    ) -> io::Result<Self> {
        if values.is_empty() {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self {
            attribute_type: attribute_type.into(),
            values: Asn1SetOf::new(values),
        })
    }

    /// Returns the attribute type OID.
    pub fn attribute_type(&self) -> &Asn1Oid {
        &self.attribute_type
    }

    /// Returns values in construction or wire order.
    pub fn values(&self) -> &[AttributeValue] {
        self.values.members()
    }
}

/// Displays the attribute OID; values remain available through `values()`.
impl fmt::Display for Attribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.attribute_type.fmt(f)
    }
}

impl DecodeInner for Attribute {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        sequence::begin(reader, Self::TAG, context)?;
        sequence::next(reader)?;
        let oid = Asn1Oid::decode_inner_from_reader(reader, context)?;
        sequence::next(reader)?;
        let values = Asn1SetOf::<AttributeValue>::decode_inner_from_reader(reader, context)?;
        sequence::end(reader)?;
        Self::new(oid, values.into_members())
    }
}

impl EncodeContent for Attribute {
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.attribute_type.encode_to_writer(rules, out)?;
        self.values.encode_to_writer(rules, out)
    }

    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.attribute_type
            .encoded_len(rules)
            .saturating_add(self.values.encoded_len(rules))
    }
}

impl Decode for Attribute {}

impl Tagged for Attribute {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Attribute {}

impl Encode for Attribute {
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
    use std::io::ErrorKind;

    use tc_asn1::{
        Asn1Error, Asn1Ia5String, Asn1Integer, Asn1Object, Asn1Oid, Decode, DecodingOptions,
        Encode, EncodingOptions,
    };

    use super::Attribute;
    use crate::test_util::asn1;
    use crate::{AttributeValue, DirectoryString};

    #[test]
    fn values_are_classified_by_tag_and_der_sorts_their_encodings() {
        let text = AttributeValue::from(DirectoryString::new("A").unwrap());
        let email = AttributeValue::from(Asn1Ia5String::new("a@b").unwrap());
        let number = AttributeValue::from(Asn1Object::from(Asn1Integer::from(7)));
        let attribute = Attribute::new(
            "1.2.3".parse::<Asn1Oid>().unwrap(),
            vec![email.clone(), text.clone(), number.clone()],
        )
        .unwrap();
        let der = attribute.encode_to_vec(&EncodingOptions::DER).unwrap();
        let decoded = Attribute::decode_der(&der, &DecodingOptions::default())
            .unwrap()
            .1;
        assert_eq!(decoded, attribute);
        assert_eq!(decoded.values(), &[number, text, email]);
        let ber = attribute.encode_to_vec(&EncodingOptions::BER).unwrap();
        assert_eq!(
            Attribute::decode(&ber, &DecodingOptions::default())
                .unwrap()
                .1
                .values(),
            attribute.values()
        );
    }

    #[test]
    fn single_and_multiple_attribute_values_round_trip_as_a_set() {
        for wire in [
            &b"\x30\x09\x06\x02\x2a\x03\x31\x03\x02\x01\x01"[..],
            &b"\x30\x0c\x06\x02\x2a\x03\x31\x06\x02\x01\x01\x02\x01\x02"[..],
        ] {
            let (used, value) = Attribute::decode_der(wire, &DecodingOptions::default()).unwrap();
            assert_eq!(used, wire.len());
            assert_eq!(value.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
            assert_eq!(
                Attribute::decode(wire, &DecodingOptions::default())
                    .unwrap()
                    .1,
                value
            );
        }
    }

    #[test]
    fn missing_values_empty_sets_wrong_tags_and_extra_fields_are_rejected() {
        let decode = |wire: &[u8]| Attribute::decode(wire, &DecodingOptions::default());
        assert!(matches!(
            asn1(decode(b"\x30\x06\x06\x02\x2a\x03\x31\x00")),
            Err(Asn1Error::MalformedValue)
        ));
        let error = decode(b"\x30\x04\x06\x02\x2a\x03").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        assert!(matches!(
            asn1(decode(b"\x30\x09\x06\x02\x2a\x03\x30\x03\x02\x01\x01")),
            Err(Asn1Error::UnexpectedTag)
        ));
        let error = decode(b"\x30\x0b\x06\x02\x2a\x03\x31\x03\x02\x01\x01\x05\x00").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn an_attribute_cannot_be_constructed_without_values() {
        let oid = "1.2.3".parse::<Asn1Oid>().unwrap();
        assert!(matches!(
            asn1(Attribute::new(oid, vec![])),
            Err(Asn1Error::MalformedValue)
        ));
    }
}
