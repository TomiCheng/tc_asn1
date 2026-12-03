use std::{fmt, str::FromStr};

use super::base128::{push_base128, validate_base128};
use std::io::{self, Read, Write};

use crate::asn1_error::Asn1Error;
use crate::traits::decode_content::read_primitive_contents;
use crate::{
    Asn1Reader, Asn1Writer, DecodeContent, DecodingContext, EncodeContent, EncodeTagged,
    EncodingOptions,
};

/// A RELATIVE-OID, kept as its content octets.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1RelativeOid, Encode, EncodingOptions};
///
/// let relative: Asn1RelativeOid = "8571.3.2".parse()?;
/// let der = relative.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der, [0x0D, 0x04, 0xC2, 0x7B, 0x03, 0x02]);
/// assert_eq!(relative.arcs().collect::<Vec<_>>(), [8571, 3, 2]);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Asn1RelativeOid {
    bytes: Vec<u8>,
}

impl Asn1RelativeOid {
    /// The identifier octets, [`tag::RELATIVE_OID`](crate::tag::RELATIVE_OID).
    pub const TAG: &'static [u8] = super::tag::RELATIVE_OID;

    /// From content octets, checked as for an OBJECT IDENTIFIER.
    pub fn from_der_bytes(bytes: &[u8]) -> io::Result<Self> {
        validate_base128(bytes)?;
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// From arcs, at least one; none is `MalformedValue`.
    pub fn from_arcs(arcs: &[u64]) -> io::Result<Self> {
        if arcs.is_empty() {
            return Err(Asn1Error::MalformedValue.into());
        }
        let mut bytes = Vec::new();
        for arc in arcs {
            push_base128(&mut bytes, *arc);
        }
        Ok(Self { bytes })
    }

    /// The content octets: the base-128 subidentifiers.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The arcs, one per subidentifier.
    pub fn arcs(&self) -> impl Iterator<Item = u64> + '_ {
        self.bytes
            .split_inclusive(|byte| byte & 0x80 == 0)
            .map(|bytes| {
                bytes
                    .iter()
                    .fold(0_u64, |n, b| (n << 7) | u64::from(b & 0x7F))
            })
    }
}
impl FromStr for Asn1RelativeOid {
    type Err = io::Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let arcs = text
            .split('.')
            .map(|part| {
                if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Asn1Error::MalformedValue);
                }
                part.parse::<u64>().map_err(|_| Asn1Error::LengthOverflow)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_arcs(&arcs)
    }
}
impl fmt::Display for Asn1RelativeOid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, arc) in self.arcs().enumerate() {
            if i != 0 {
                f.write_str(".")?;
            }
            write!(f, "{arc}")?;
        }
        Ok(())
    }
}

impl DecodeContent for Asn1RelativeOid {
    const CONSTRUCTED: bool = false;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Self::decode_content(&read_primitive_contents(reader)?, context)
    }

    fn decode_content(value: &[u8], _context: &mut DecodingContext) -> io::Result<Self> {
        Self::from_der_bytes(value)
    }
}

impl EncodeContent for Asn1RelativeOid {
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

impl EncodeTagged for Asn1RelativeOid {}

#[cfg(feature = "zeroize")]
impl tc_zeroize::Zeroize for Asn1RelativeOid {
    fn zeroize(&mut self) {
        crate::wipe::wipe_leaving(&mut self.bytes, &[0]);
    }
}

super::universal_type!(Asn1RelativeOid);

#[cfg(test)]
mod tests {
    use crate::asn1_error::asn1_result;

    use super::Asn1RelativeOid;
    use crate::asn1_error::Asn1Error;
    use crate::{Decode, DecodingOptions, Encode, EncodingOptions};

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn every_arc_is_its_own_subidentifier_and_one_is_enough() {
        for (text, contents) in [
            ("0", &[0x00][..]),
            ("999", &[0x87, 0x67]),
            ("1.2.999", &[0x01, 0x02, 0x87, 0x67]),
            ("8571.3.2", &[0xC2, 0x7B, 0x03, 0x02]),
        ] {
            let relative: Asn1RelativeOid = text.parse().unwrap();
            assert_eq!(relative.as_bytes(), contents, "{text}");
            assert_eq!(relative.to_string(), text);
            assert_eq!(Asn1RelativeOid::from_der_bytes(contents).unwrap(), relative);
        }
    }

    #[test]
    fn it_round_trips_under_tag_0d_and_rejects_bad_contents() {
        let wire = [0x0D, 0x04, 0x01, 0x02, 0x87, 0x67];
        let (used, relative) = Asn1RelativeOid::decode(&wire, &options()).unwrap();
        assert_eq!((used, relative.to_string().as_str()), (6, "1.2.999"));
        assert_eq!(relative.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
        for wire in [&[0x0D, 0x00][..], &[0x0D, 0x01, 0x80], &[0x0D, 0x01, 0x87]] {
            assert!(matches!(
                asn1_result(Asn1RelativeOid::decode(wire, &options())),
                Err(Asn1Error::MalformedValue)
            ));
        }
        assert!(matches!(
            asn1_result(Asn1RelativeOid::decode(&[0x06, 0x01, 0x01], &options())),
            Err(Asn1Error::UnexpectedTag)
        ));
    }

    #[test]
    fn the_text_form_needs_at_least_one_decimal_arc() {
        assert!(matches!(
            asn1_result(Asn1RelativeOid::from_arcs(&[])),
            Err(Asn1Error::MalformedValue)
        ));
        for text in ["", "1..2", "1.", "a"] {
            assert!(
                matches!(
                    asn1_result(text.parse::<Asn1RelativeOid>()),
                    Err(Asn1Error::MalformedValue)
                ),
                "{text:?}"
            );
        }
        assert!(matches!(
            asn1_result("99999999999999999999".parse::<Asn1RelativeOid>()),
            Err(Asn1Error::LengthOverflow)
        ));
    }
}
