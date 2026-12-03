use std::io::{self, Read, Write};

use crate::asn1_any::append_value;
use crate::decoding::{check_der_header, tag_len};
use crate::{
    Asn1Any, Asn1BitString, Asn1BmpString, Asn1Boolean, Asn1Constructed, Asn1Date, Asn1DateTime,
    Asn1Duration, Asn1Enumerated, Asn1GeneralizedTime, Asn1Ia5String, Asn1Integer, Asn1Null,
    Asn1NumericString, Asn1OctetString, Asn1Oid, Asn1OidIri, Asn1PrintableString, Asn1Reader,
    Asn1Real, Asn1RelativeOid, Asn1RelativeOidIri, Asn1SequenceOf, Asn1SetOf, Asn1Time,
    Asn1TimeOfDay, Asn1UniversalString, Asn1UtcTime, Asn1Utf8String, Asn1VisibleString, Asn1Writer,
    Decode, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged, EncodingOptions,
    Kind, tag,
};

mod dump;

/// A tree for reading and writing without a schema: each element becomes the
/// universal type of its tag, and what is not recognized stays an [`Asn1Any`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Asn1Object {
    /// A BOOLEAN (01).
    Boolean(Asn1Boolean),
    /// An INTEGER (02).
    Integer(Asn1Integer),
    /// A BIT STRING (03).
    BitString(Asn1BitString),
    /// An OCTET STRING (04).
    OctetString(Asn1OctetString),
    /// A NULL (05).
    Null(Asn1Null),
    /// An OBJECT IDENTIFIER (06).
    Oid(Asn1Oid),
    /// A REAL (09).
    Real(Asn1Real),
    /// An ENUMERATED (0A).
    Enumerated(Asn1Enumerated),
    /// A UTF8String (0C).
    Utf8String(Asn1Utf8String),
    /// A RELATIVE-OID (0D).
    RelativeOid(Asn1RelativeOid),
    /// A TIME (0E).
    Time(Asn1Time),
    /// A NumericString (12).
    NumericString(Asn1NumericString),
    /// A PrintableString (13).
    PrintableString(Asn1PrintableString),
    /// An IA5String (16).
    Ia5String(Asn1Ia5String),
    /// A UTCTime (17).
    UtcTime(Asn1UtcTime),
    /// A GeneralizedTime (18).
    GeneralizedTime(Asn1GeneralizedTime),
    /// A VisibleString (1A).
    VisibleString(Asn1VisibleString),
    /// A UniversalString (1C).
    UniversalString(Asn1UniversalString),
    /// A BMPString (1E).
    BmpString(Asn1BmpString),
    /// A DATE (1F 1F).
    Date(Asn1Date),
    /// A TIME-OF-DAY (1F 20).
    TimeOfDay(Asn1TimeOfDay),
    /// A DATE-TIME (1F 21).
    DateTime(Asn1DateTime),
    /// A DURATION (1F 22).
    Duration(Asn1Duration),
    /// An OID-IRI (1F 23).
    OidIri(Asn1OidIri),
    /// A RELATIVE-OID-IRI (1F 24).
    RelativeOidIri(Asn1RelativeOidIri),
    /// A universal SEQUENCE (30).
    SequenceOf(Asn1SequenceOf<Asn1Object>),
    /// A universal SET (31): sorted under CER and DER like a SET OF.
    SetOf(Asn1SetOf<Asn1Object>),
    /// A constructed value under any tag but SEQUENCE and SET, its
    /// elements decoded.
    Constructed(Asn1Constructed<Asn1Object>),
    /// A primitive value whose tag this crate does not interpret, kept as
    /// its octets.
    Unknown(Asn1Any),
}

macro_rules! from_variant {
    ($($variant:ident: $ty:ty),* $(,)?) => {$(
        impl From<$ty> for Asn1Object {
            fn from(value: $ty) -> Self {
                Self::$variant(value)
            }
        }
    )*};
}
from_variant! {
    Boolean: Asn1Boolean,
    Integer: Asn1Integer,
    BitString: Asn1BitString,
    OctetString: Asn1OctetString,
    Null: Asn1Null,
    Oid: Asn1Oid,
    Real: Asn1Real,
    Enumerated: Asn1Enumerated,
    Utf8String: Asn1Utf8String,
    RelativeOid: Asn1RelativeOid,
    Time: Asn1Time,
    NumericString: Asn1NumericString,
    PrintableString: Asn1PrintableString,
    Ia5String: Asn1Ia5String,
    UtcTime: Asn1UtcTime,
    GeneralizedTime: Asn1GeneralizedTime,
    VisibleString: Asn1VisibleString,
    UniversalString: Asn1UniversalString,
    BmpString: Asn1BmpString,
    Date: Asn1Date,
    TimeOfDay: Asn1TimeOfDay,
    DateTime: Asn1DateTime,
    Duration: Asn1Duration,
    OidIri: Asn1OidIri,
    RelativeOidIri: Asn1RelativeOidIri,
    SequenceOf: Asn1SequenceOf<Asn1Object>,
    SetOf: Asn1SetOf<Asn1Object>,
    Constructed: Asn1Constructed<Asn1Object>,
    Unknown: Asn1Any,
}

// Forwards every variant to the method of the same name on the inner value
macro_rules! each {
    ($self:expr, $inner:ident => $body:expr) => {
        match $self {
            Self::Boolean($inner) => $body,
            Self::Integer($inner) => $body,
            Self::BitString($inner) => $body,
            Self::OctetString($inner) => $body,
            Self::Null($inner) => $body,
            Self::Oid($inner) => $body,
            Self::Real($inner) => $body,
            Self::Enumerated($inner) => $body,
            Self::Utf8String($inner) => $body,
            Self::RelativeOid($inner) => $body,
            Self::Time($inner) => $body,
            Self::NumericString($inner) => $body,
            Self::PrintableString($inner) => $body,
            Self::Ia5String($inner) => $body,
            Self::UtcTime($inner) => $body,
            Self::GeneralizedTime($inner) => $body,
            Self::VisibleString($inner) => $body,
            Self::UniversalString($inner) => $body,
            Self::BmpString($inner) => $body,
            Self::Date($inner) => $body,
            Self::TimeOfDay($inner) => $body,
            Self::DateTime($inner) => $body,
            Self::Duration($inner) => $body,
            Self::OidIri($inner) => $body,
            Self::RelativeOidIri($inner) => $body,
            Self::SequenceOf($inner) => $body,
            Self::SetOf($inner) => $body,
            Self::Constructed($inner) => $body,
            Self::Unknown($inner) => $body,
        }
    };
}

impl Asn1Object {
    /// A SEQUENCE node; fixes the element type so `vec![a.into(), b.into()]` infers.
    pub fn sequence(elements: Vec<Asn1Object>) -> Self {
        Self::SequenceOf(Asn1SequenceOf::new(elements))
    }

    /// A SET node, sorted on CER and DER output.
    pub fn set(members: Vec<Asn1Object>) -> Self {
        Self::SetOf(Asn1SetOf::new(members))
    }

    fn primitive<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let header = reader.header();
        let tag = header[..tag_len(header)].to_vec();
        Ok(match tag.as_slice() {
            t if t == tag::BOOLEAN => {
                Self::Boolean(Asn1Boolean::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::INTEGER => {
                Self::Integer(Asn1Integer::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::BIT_STRING => {
                Self::BitString(Asn1BitString::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::OCTET_STRING => {
                Self::OctetString(Asn1OctetString::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::NULL => Self::Null(Asn1Null::decode_inner_from_reader(reader, context)?),
            t if t == tag::OBJECT_IDENTIFIER => {
                Self::Oid(Asn1Oid::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::REAL => Self::Real(Asn1Real::decode_inner_from_reader(reader, context)?),
            t if t == tag::ENUMERATED => {
                Self::Enumerated(Asn1Enumerated::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::UTF8_STRING => {
                Self::Utf8String(Asn1Utf8String::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::RELATIVE_OID => {
                Self::RelativeOid(Asn1RelativeOid::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::TIME => Self::Time(Asn1Time::decode_inner_from_reader(reader, context)?),
            t if t == tag::NUMERIC_STRING => Self::NumericString(
                Asn1NumericString::decode_inner_from_reader(reader, context)?,
            ),
            t if t == tag::PRINTABLE_STRING => Self::PrintableString(
                Asn1PrintableString::decode_inner_from_reader(reader, context)?,
            ),
            t if t == tag::IA5_STRING => {
                Self::Ia5String(Asn1Ia5String::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::UTC_TIME => {
                Self::UtcTime(Asn1UtcTime::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::GENERALIZED_TIME => Self::GeneralizedTime(
                Asn1GeneralizedTime::decode_inner_from_reader(reader, context)?,
            ),
            t if t == tag::VISIBLE_STRING => Self::VisibleString(
                Asn1VisibleString::decode_inner_from_reader(reader, context)?,
            ),
            t if t == tag::UNIVERSAL_STRING => Self::UniversalString(
                Asn1UniversalString::decode_inner_from_reader(reader, context)?,
            ),
            t if t == tag::BMP_STRING => {
                Self::BmpString(Asn1BmpString::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::DATE => Self::Date(Asn1Date::decode_inner_from_reader(reader, context)?),
            t if t == tag::TIME_OF_DAY => {
                Self::TimeOfDay(Asn1TimeOfDay::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::DATE_TIME => {
                Self::DateTime(Asn1DateTime::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::DURATION => {
                Self::Duration(Asn1Duration::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::OID_IRI => {
                Self::OidIri(Asn1OidIri::decode_inner_from_reader(reader, context)?)
            }
            t if t == tag::RELATIVE_OID_IRI => Self::RelativeOidIri(
                Asn1RelativeOidIri::decode_inner_from_reader(reader, context)?,
            ),
            _ => {
                if context.is_der() {
                    check_der_header(reader)?;
                }
                let mut value = Vec::new();
                append_value(reader, &mut value)?;
                Self::Unknown(Asn1Any::primitive(&tag, &value))
            }
        })
    }
}

impl DecodeInner for Asn1Object {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let kind = reader.kind();
        let header = reader.header();
        let constructed_tag = match kind {
            Some(Kind::Begin) => Some(header[..tag_len(header)].to_vec()),
            _ => None,
        };
        Ok(match (kind, constructed_tag.as_deref()) {
            (Some(Kind::Begin), Some(t)) if t == tag::SEQUENCE => {
                Self::SequenceOf(Asn1SequenceOf::decode_inner_from_reader(reader, context)?)
            }
            (Some(Kind::Begin), Some(t)) if t == tag::SET => {
                Self::SetOf(Asn1SetOf::decode_inner_from_reader(reader, context)?)
            }
            (Some(Kind::Begin), _) => {
                Self::Constructed(Asn1Constructed::decode_inner_from_reader(reader, context)?)
            }
            (Some(_), _) => Self::primitive(reader, context)?,
            (None, _) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "decode_inner_from_reader only after read gives Begin or Primitive",
                ));
            }
        })
    }
}

impl Decode for Asn1Object {}

impl EncodeContent for Asn1Object {
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        each!(self, inner => inner.encode_content_to_writer(rules, out))
    }

    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        each!(self, inner => inner.content_len(rules))
    }
}

impl EncodeTagged for Asn1Object {
    fn encoded_len_tagged(&self, tag: &[u8], rules: &EncodingOptions) -> u64 {
        each!(self, inner => inner.encoded_len_tagged(tag, rules))
    }

    fn encode_tagged_to_writer<W: Write>(
        &self,
        tag: &[u8],
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        each!(self, inner => inner.encode_tagged_to_writer(tag, rules, out))
    }
}

impl Encode for Asn1Object {
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        each!(self, inner => inner.encoded_len(rules))
    }

    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        each!(self, inner => inner.encode_to_writer(rules, out))
    }
}

#[cfg(feature = "zeroize")]
impl tc_zeroize::Zeroize for Asn1Object {
    fn zeroize(&mut self) {
        each!(self, inner => inner.zeroize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DecodingOptions;

    fn der() -> EncodingOptions {
        EncodingOptions::DER
    }

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn every_element_lands_in_the_variant_of_its_tag() {
        // SEQUENCE { UTF8String "abc", [0] { INTEGER 5 }, TeletexString "x", SET { INTEGER 2, INTEGER 1 } }
        let wire = [
            0x30, 0x15, 0x0C, 0x03, 0x61, 0x62, 0x63, 0xA0, 0x03, 0x02, 0x01, 0x05, 0x14, 0x01,
            0x78, 0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01,
        ];
        let (used, tree) = Asn1Object::decode(&wire, &options()).unwrap();
        assert_eq!(used, wire.len());
        let Asn1Object::SequenceOf(fields) = &tree else {
            panic!("not a SEQUENCE")
        };
        let [text, tagged, unknown, set] = fields.elements() else {
            panic!("four elements")
        };
        assert_eq!(text, &Asn1Object::from(Asn1Utf8String::new("abc")));
        let Asn1Object::Constructed(tagged) = tagged else {
            panic!("not constructed")
        };
        assert_eq!(tagged.tag(), [0xA0]);
        assert_eq!(tagged.items(), [Asn1Object::from(Asn1Integer::from(5))]);
        assert_eq!(
            unknown,
            &Asn1Object::from(Asn1Any::primitive(&[0x14], b"x"))
        );
        let Asn1Object::SetOf(set) = set else {
            panic!("not a SET")
        };
        assert_eq!(set.members().len(), 2);

        assert_eq!(
            tree.to_string(),
            "SEQUENCE\n  UTF8String \"abc\"\n  [CONTEXT 0]\n    INTEGER 5\n  [UNIVERSAL 20] (1 bytes) 78\n  SET\n    INTEGER 2\n    INTEGER 1\n"
        );
        assert_eq!(tree.encode_to_vec(&EncodingOptions::BER).unwrap(), wire);
    }

    #[test]
    fn re_encoding_under_der_sorts_the_sets_and_keeps_everything_else() {
        let (_, tree) = Asn1Object::decode(
            &[0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01],
            &options(),
        )
        .unwrap();
        assert_eq!(
            tree.encode_to_vec(&der()).unwrap(),
            [0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]
        );
        let built = Asn1Object::set(vec![
            Asn1Integer::from(2).into(),
            Asn1Integer::from(1).into(),
        ]);
        assert_eq!(built, tree);
    }

    #[test]
    fn the_contents_rules_of_each_type_apply_under_der() {
        let lenient_true = [0x01, 0x01, 0x01];
        assert_eq!(
            Asn1Object::decode(&lenient_true, &options()).unwrap().1,
            Asn1Object::from(Asn1Boolean::from(true))
        );
        let error = Asn1Object::decode_der(&lenient_true, &options()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let error = Asn1Object::decode(&[0x02, 0x00], &options()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn der_checks_the_header_of_unknown_and_constructed_elements() {
        let unknown = [0x14, 0x81, 0x01, 0x78];
        assert!(Asn1Object::decode(&unknown, &options()).is_ok());
        assert!(Asn1Object::decode_der(&unknown, &options()).is_err());
        let wrong_form = [0x24, 0x03, 0x04, 0x01, 0xAA];
        assert!(Asn1Object::decode(&wrong_form, &options()).is_ok());
        assert!(Asn1Object::decode_der(&wrong_form, &options()).is_err());
    }
}
