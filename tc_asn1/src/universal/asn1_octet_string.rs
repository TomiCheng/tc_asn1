use super::cer_common::check_cer_primitive;
use std::io::{self, Read, Write};

use crate::traits::decode_content::read_primitive_contents;
use crate::traits::encode_tagged::default_encode_tagged_to_writer;
use crate::{
    Asn1Reader, Asn1Writer, DecodeContent, DecodingContext, EncodeContent, EncodeTagged,
    EncodingOptions,
};

/// Arbitrary octets, the carrier of every opaque value from a key
/// identifier to a whole encoded structure inside an extension.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1OctetString, Decode, DecodingOptions, Encode, EncodingOptions};
///
/// let value = Asn1OctetString::new(&[0xDE, 0xAD, 0xBE, 0xEF]);
/// let der = value.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der, [0x04, 0x04, 0xDE, 0xAD, 0xBE, 0xEF]);
///
/// let (_, back) = Asn1OctetString::decode(&der, &DecodingOptions::default())?;
/// assert_eq!(back.as_bytes(), [0xDE, 0xAD, 0xBE, 0xEF]);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct Asn1OctetString {
    bytes: Vec<u8>,
}

impl Asn1OctetString {
    /// The identifier octets, [`tag::OCTET_STRING`](crate::tag::OCTET_STRING).
    pub const TAG: &'static [u8] = super::tag::OCTET_STRING;

    /// Copies the octets; [`From<Vec<u8>>`](#impl-From<Vec<u8>>-for-Asn1OctetString)
    /// takes them without copying.
    pub fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
        }
    }

    /// The octets.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl From<Vec<u8>> for Asn1OctetString {
    fn from(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }
}

impl DecodeContent for Asn1OctetString {
    const CONSTRUCTED: bool = false;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Self::decode_content(&read_primitive_contents(reader)?, context)
    }

    fn decode_content(value: &[u8], _context: &mut DecodingContext) -> io::Result<Self> {
        Ok(Self::new(value))
    }
}

impl EncodeContent for Asn1OctetString {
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

impl EncodeTagged for Asn1OctetString {
    fn encode_tagged_to_writer<W: Write>(
        &self,
        tag: &[u8],
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        check_cer_primitive(self.bytes.len(), rules)?;
        default_encode_tagged_to_writer(self, tag, rules, out)
    }
}

#[cfg(feature = "zeroize")]
impl tc_zeroize::Zeroize for Asn1OctetString {
    fn zeroize(&mut self) {
        tc_zeroize::Zeroize::zeroize(&mut self.bytes);
    }
}

super::universal_type!(Asn1OctetString);

#[cfg(test)]
mod tests {
    use crate::asn1_error::asn1_result;

    use super::Asn1OctetString;
    use crate::asn1_error::Asn1Error;
    use crate::{Decode, DecodingOptions, Encode, EncodingOptions};

    fn der() -> EncodingOptions {
        EncodingOptions::DER
    }

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn the_octets_round_trip_unchanged_including_none() {
        for (bytes, wire) in [
            (&[][..], &[0x04, 0x00][..]),
            (&[0x00], &[0x04, 0x01, 0x00]),
            (&[0x01, 0x02, 0x03], &[0x04, 0x03, 0x01, 0x02, 0x03]),
        ] {
            let value = Asn1OctetString::new(bytes);
            assert_eq!(value.encode_to_vec(&der()).unwrap(), wire);
            let (used, back) = Asn1OctetString::decode(wire, &options()).unwrap();
            assert_eq!((used, back.as_bytes()), (wire.len(), bytes));
            assert_eq!(
                Asn1OctetString::decode_der(wire, &options()).unwrap().1,
                value
            );
        }
    }

    #[test]
    fn a_long_value_gets_the_long_length_form() {
        let value = Asn1OctetString::from(vec![0xAB; 300]);
        let wire = value.encode_to_vec(&der()).unwrap();
        assert_eq!(wire[..4], [0x04, 0x82, 0x01, 0x2C]);
        assert_eq!(wire.len(), 304);
        let (used, back) = Asn1OctetString::decode(&wire, &options()).unwrap();
        assert_eq!((used, back), (304, value));
    }

    #[test]
    fn from_vec_keeps_the_buffer_and_new_copies_the_slice() {
        let bytes = vec![1, 2, 3];
        assert_eq!(
            Asn1OctetString::from(bytes.clone()),
            Asn1OctetString::new(&bytes)
        );
        assert_eq!(Asn1OctetString::default().as_bytes(), &[] as &[u8]);
    }

    #[test]
    fn cer_refuses_the_primitive_form_over_1000_octets() {
        let cer = EncodingOptions::CER;
        assert!(
            Asn1OctetString::from(vec![0; 1000])
                .encode_to_vec(&cer)
                .is_ok()
        );
        assert!(matches!(
            asn1_result(Asn1OctetString::from(vec![0; 1001]).encode_to_vec(&cer)),
            Err(Asn1Error::PrimitiveTooLong)
        ));
        // no limit under the other rules
        assert_eq!(
            Asn1OctetString::from(vec![0; 1001])
                .encode_to_vec(&der())
                .unwrap()
                .len(),
            1005
        );
    }

    #[test]
    fn the_constructed_form_and_other_tags_are_unexpected() {
        assert!(matches!(
            asn1_result(Asn1OctetString::decode(
                &[0x24, 0x02, 0x04, 0x00],
                &options()
            )),
            Err(Asn1Error::UnexpectedTag)
        ));
        assert!(matches!(
            asn1_result(Asn1OctetString::decode(&[0x03, 0x01, 0x00], &options())),
            Err(Asn1Error::UnexpectedTag)
        ));
    }

    #[test]
    fn the_content_length_limit_applies_before_the_octets_are_copied() {
        let mut wire = Vec::from([0x04, 0x05]);
        wire.extend_from_slice(&[0; 5]);
        assert!(Asn1OctetString::decode(&wire, &DecodingOptions::new(8, 5, 8)).is_ok());
        let error = Asn1OctetString::decode(&wire, &DecodingOptions::new(8, 4, 8)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_short_output_buffer_is_reported_not_truncated() {
        let value = Asn1OctetString::new(&[1, 2, 3]);
        let mut out = [0u8; 4];
        let error = value.encode(&der(), &mut out).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WriteZero);
        let mut out = [0u8; 5];
        assert_eq!(value.encode(&der(), &mut out).unwrap(), 5);
    }
}
