use std::fmt;
use std::str::FromStr;

use super::base128::{is_base128, push_base128, validate_base128};
use std::io::{self, Write};

use crate::asn1_error::Asn1Error;
use crate::{
    Asn1Writer, DecodeContent, DecodingContext, EncodeContent, EncodeTagged, EncodingOptions,
};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Asn1Oid {
    bytes: Vec<u8>,
}

impl Asn1Oid {
    pub const TAG: &'static [u8] = super::tag::OBJECT_IDENTIFIER;

    pub fn from_der_bytes(bytes: &[u8]) -> io::Result<Self> {
        validate_base128(bytes)?;
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    pub fn from_arcs(arcs: &[u64]) -> io::Result<Self> {
        let [first, second, rest @ ..] = arcs else {
            return Err(Asn1Error::MalformedValue.into());
        };
        if *first > 2 || (*first < 2 && *second >= 40) {
            return Err(Asn1Error::MalformedValue.into());
        }
        let head = first
            .checked_mul(40)
            .and_then(|v| v.checked_add(*second))
            .ok_or(Asn1Error::LengthOverflow)?;

        let mut bytes = Vec::new();
        push_base128(&mut bytes, head);
        for arc in rest {
            push_base128(&mut bytes, *arc);
        }
        Ok(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn arcs(&self) -> Arcs<'_> {
        Arcs {
            rest: &self.bytes,
            pending: None,
            first: true,
        }
    }
}

pub struct Arcs<'a> {
    rest: &'a [u8],
    pending: Option<u64>,
    first: bool,
}

impl Iterator for Arcs<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        if let Some(second) = self.pending.take() {
            return Some(second);
        }
        if self.rest.is_empty() {
            return None;
        }

        let mut value: u64 = 0;
        let mut consumed = 0;
        for byte in self.rest {
            consumed += 1;
            value = (value << 7) | u64::from(byte & 0x7F);
            if byte & 0x80 == 0 {
                break;
            }
        }
        let is_first = self.first;
        self.first = false;
        self.rest = &self.rest[consumed..];

        if is_first {
            let (first, second) = match value {
                0..=39 => (0, value),
                40..=79 => (1, value - 40),
                _ => (2, value - 80),
            };
            self.pending = Some(second);
            Some(first)
        } else {
            Some(value)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct NamedOid {
    der: &'static [u8],
    dotted: &'static str,
    name: &'static str,
}

impl NamedOid {
    pub const fn new(der: &'static [u8], dotted: &'static str, name: &'static str) -> Self {
        assert!(
            is_base128(der),
            "NamedOid: not the content octets of an OBJECT IDENTIFIER"
        );
        Self { der, dotted, name }
    }

    pub fn oid(&self) -> Asn1Oid {
        Asn1Oid {
            bytes: self.der.to_vec(),
        }
    }

    pub const fn as_der(&self) -> &'static [u8] {
        self.der
    }

    pub const fn dotted(&self) -> &'static str {
        self.dotted
    }

    pub const fn name(&self) -> &'static str {
        self.name
    }

    pub fn find(table: &[Self], oid: &Asn1Oid) -> Option<Self> {
        table
            .iter()
            .copied()
            .find(|entry| entry.der == oid.as_bytes())
    }

    pub fn find_by_name(table: &[Self], name: &str) -> Option<Self> {
        table
            .iter()
            .copied()
            .find(|entry| entry.name.eq_ignore_ascii_case(name))
    }
}

impl PartialEq<Asn1Oid> for NamedOid {
    fn eq(&self, other: &Asn1Oid) -> bool {
        self.der == other.as_bytes()
    }
}

impl PartialEq<NamedOid> for Asn1Oid {
    fn eq(&self, other: &NamedOid) -> bool {
        other == self
    }
}

impl From<NamedOid> for Asn1Oid {
    fn from(value: NamedOid) -> Self {
        value.oid()
    }
}

impl fmt::Display for NamedOid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

impl fmt::Display for Asn1Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, arc) in self.arcs().enumerate() {
            if index > 0 {
                f.write_str(".")?;
            }
            write!(f, "{arc}")?;
        }
        Ok(())
    }
}

impl FromStr for Asn1Oid {
    type Err = io::Error;

    fn from_str(s: &str) -> io::Result<Self> {
        let mut arcs = Vec::new();
        for part in s.split('.') {
            // An empty arc, a non-digit or a value over u64 is bad input
            let arc = part.parse::<u64>().map_err(|_| Asn1Error::MalformedValue)?;
            arcs.push(arc);
        }
        Self::from_arcs(&arcs)
    }
}

impl DecodeContent for Asn1Oid {
    fn decode_content(value: &[u8], _context: &mut DecodingContext) -> io::Result<Self> {
        Self::from_der_bytes(value)
    }
}

impl EncodeContent for Asn1Oid {
    fn encode_content_to_writer<W: Write>(
        &self,
        _rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        out.value(&self.bytes)
    }

    fn content_len(&self, _rules: &EncodingOptions) -> u64 {
        self.bytes.len() as u64
    }
}

impl EncodeTagged for Asn1Oid {}

#[cfg(feature = "zeroize")]
impl tc_zeroize::Zeroize for Asn1Oid {
    fn zeroize(&mut self) {
        crate::wipe::wipe_leaving(&mut self.bytes, &[0]);
    }
}

super::universal_type!(Asn1Oid);

#[cfg(test)]
mod tests {
    use crate::asn1_error::asn1_result;

    use super::{Asn1Oid, NamedOid};
    use crate::asn1_error::Asn1Error;
    use crate::{Decode, DecodingOptions, Encode, EncodingOptions};

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn the_first_two_arcs_share_a_subidentifier() {
        for (text, contents) in [
            ("0.0", &[0x00][..]),
            ("1.39", &[0x4F]),
            ("2.5.4.3", &[0x55, 0x04, 0x03]),
            ("2.48", &[0x81, 0x00]),
            ("2.999", &[0x88, 0x37]),
            ("1.2.840.113549", &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D]),
        ] {
            let oid: Asn1Oid = text.parse().unwrap();
            assert_eq!(oid.as_bytes(), contents, "{text}");
            assert_eq!(oid.to_string(), text);
            assert_eq!(Asn1Oid::from_der_bytes(contents).unwrap(), oid);
        }
    }

    #[test]
    fn arcs_outside_the_first_two_rules_are_rejected() {
        for arcs in [&[][..], &[1], &[3, 1], &[0, 40], &[1, 40]] {
            assert!(matches!(
                asn1_result(Asn1Oid::from_arcs(arcs)),
                Err(Asn1Error::MalformedValue)
            ));
        }
        assert!(Asn1Oid::from_arcs(&[2, 40]).is_ok());
        assert!(matches!(
            asn1_result(Asn1Oid::from_arcs(&[2, u64::MAX])),
            Err(Asn1Error::LengthOverflow)
        ));
    }

    #[test]
    fn the_text_form_must_be_dotted_decimals() {
        for text in [
            "",
            "1",
            "1..2",
            "1.2.",
            "a.b",
            "1.2.99999999999999999999",
            "1. 2",
        ] {
            assert!(
                matches!(
                    asn1_result(text.parse::<Asn1Oid>()),
                    Err(Asn1Error::MalformedValue)
                ),
                "{text:?}"
            );
        }
    }

    #[test]
    fn bad_subidentifiers_are_rejected_on_decode() {
        let wire = [0x06, 0x03, 0x55, 0x04, 0x03];
        let (used, oid) = Asn1Oid::decode(&wire, &options()).unwrap();
        assert_eq!((used, oid.to_string().as_str()), (5, "2.5.4.3"));
        assert_eq!(oid.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
        for wire in [
            &[0x06, 0x00][..],         // no arcs
            &[0x06, 0x02, 0x80, 0x01], // a subidentifier starting with 80
            &[0x06, 0x02, 0x55, 0x84], // an incomplete subidentifier
        ] {
            assert!(matches!(
                asn1_result(Asn1Oid::decode(wire, &options())),
                Err(Asn1Error::MalformedValue)
            ));
        }
        let mut huge = Vec::from([0x06, 0x0B, 0x55]);
        huge.extend_from_slice(&[0xFF; 9]);
        huge.push(0x7F); // ten octets: 70 bits
        assert!(matches!(
            asn1_result(Asn1Oid::decode(&huge, &options())),
            Err(Asn1Error::LengthOverflow)
        ));
        assert!(matches!(
            asn1_result(Asn1Oid::decode(&[0x0D, 0x01, 0x01], &options())),
            Err(Asn1Error::UnexpectedTag)
        ));
    }

    const CN: NamedOid = NamedOid::new(&[0x55, 0x04, 0x03], "2.5.4.3", "CN");
    const O: NamedOid = NamedOid::new(&[0x55, 0x04, 0x0A], "2.5.4.10", "O");
    const TABLE: &[NamedOid] = &[CN, O];

    #[test]
    fn a_named_oid_compares_with_a_decoded_one_and_is_found_by_either_key() {
        let decoded: Asn1Oid = "2.5.4.10".parse().unwrap();
        assert!(O == decoded);
        assert!(decoded == O);
        assert!(CN != decoded);
        assert_eq!(NamedOid::find(TABLE, &decoded), Some(O));
        assert_eq!(NamedOid::find(TABLE, &"2.5.4.4".parse().unwrap()), None);
        assert_eq!(NamedOid::find_by_name(TABLE, "cn"), Some(CN));
        assert_eq!(NamedOid::find_by_name(TABLE, "UID"), None);
        assert_eq!(Asn1Oid::from(CN), "2.5.4.3".parse::<Asn1Oid>().unwrap());
        assert_eq!(
            (CN.to_string(), CN.dotted(), CN.as_der()),
            ("CN".to_string(), "2.5.4.3", &[0x55, 0x04, 0x03][..])
        );
    }

    #[test]
    #[should_panic(expected = "not the content octets")]
    fn a_named_oid_with_bad_octets_panics_when_built() {
        NamedOid::new(&[0x80], "0.0", "bad");
    }
}
