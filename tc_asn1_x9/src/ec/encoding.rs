//! Allocation-free adapters for already-validated public encoding values.

use std::io::{self, Write};
use tc_asn1::Asn1Writer;

use tc_asn1::{Encode, EncodeContent, EncodeTagged, EncodingOptions, tag};

/// A borrowed OID content encoding, validated by Asn1Oid or NamedOid.
pub(crate) struct OidRef<'a>(pub(crate) &'a [u8]);

impl EncodeContent for OidRef<'_> {
    fn content_len(&self, _rules: &EncodingOptions) -> u64 {
        self.0.len() as u64
    }

    fn encode_content_to_writer<W: Write>(
        &self,
        _rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        out.value(self.0)
    }
}

impl EncodeTagged for OidRef<'_> {}

impl Encode for OidRef<'_> {
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        self.encoded_len_tagged(tag::OBJECT_IDENTIFIER, rules)
    }

    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.encode_tagged_to_writer(tag::OBJECT_IDENTIFIER, rules, out)
    }
}

/// A nonnegative INTEGER encoded directly from a stack-sized exponent.
pub(crate) struct Exponent(pub(crate) u32);

impl Exponent {
    fn first(&self) -> usize {
        (self.0.leading_zeros() as usize / 8).min(3)
    }
}

impl EncodeContent for Exponent {
    fn content_len(&self, _rules: &EncodingOptions) -> u64 {
        let bytes = self.0.to_be_bytes();
        let first = self.first();
        4 - first as u64 + u64::from(bytes[first] & 0x80 != 0)
    }

    fn encode_content_to_writer<W: Write>(
        &self,
        _rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        let bytes = self.0.to_be_bytes();
        let first = self.first();
        if bytes[first] & 0x80 != 0 {
            out.value(&[0])?;
        }
        out.value(&bytes[first..])
    }
}

impl EncodeTagged for Exponent {}

impl Encode for Exponent {
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        self.encoded_len_tagged(tag::INTEGER, rules)
    }

    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.encode_tagged_to_writer(tag::INTEGER, rules, out)
    }
}

#[cfg(test)]
mod tests {
    use crate::test_util::{Failure, failure};
    use tc_asn1::{
        Asn1Integer, Asn1Length, Asn1Oid, Asn1Writer, Encode, EncodeContent, EncodingOptions,
    };

    use super::{Exponent, OidRef};

    #[test]
    fn stack_exponents_match_asn1_integers_at_every_byte_and_sign_boundary() {
        for value in [
            0,
            1,
            127,
            128,
            255,
            256,
            32767,
            32768,
            65535,
            65536,
            0x7fffff,
            0x800000,
            0xffffff,
            0x1000000,
            0x7fffffff,
            0x80000000,
            u32::MAX,
        ] {
            for rules in [
                EncodingOptions::BER,
                EncodingOptions::CER,
                EncodingOptions::DER,
            ] {
                let exponent = Exponent(value);
                let expected = Asn1Integer::from(value);
                assert_eq!(
                    exponent.encode_to_vec(&rules).unwrap(),
                    expected.encode_to_vec(&rules).unwrap()
                );
                assert_eq!(exponent.encoded_len(&rules), expected.encoded_len(&rules));
                let mut short = [0u8; 7];
                let len = exponent.content_len(&rules);
                let mut writer = Asn1Writer::new(&mut short[..len as usize + 1]);
                writer
                    .primitive(tc_asn1::tag::INTEGER, Asn1Length::Definite(len))
                    .unwrap();
                assert_eq!(
                    failure(exponent.encode_content_to_writer(&rules, &mut writer)),
                    Err(Failure::Kind(std::io::ErrorKind::WriteZero))
                );
            }
        }
    }

    #[test]
    fn borrowed_oids_match_owned_encodings_without_copying_their_contents() {
        let oid: Asn1Oid = "1.2.840.10045.1.1".parse().unwrap();
        let borrowed = OidRef(oid.as_bytes());
        for rules in [
            EncodingOptions::BER,
            EncodingOptions::CER,
            EncodingOptions::DER,
        ] {
            assert_eq!(
                borrowed.encode_to_vec(&rules).unwrap(),
                oid.encode_to_vec(&rules).unwrap()
            );
            assert_eq!(borrowed.encoded_len(&rules), oid.encoded_len(&rules));
        }
        let mut short = [0; 2];
        let mut writer = Asn1Writer::new(&mut short[..]);
        writer
            .primitive(
                tc_asn1::tag::OBJECT_IDENTIFIER,
                Asn1Length::Definite(borrowed.content_len(&EncodingOptions::DER)),
            )
            .unwrap();
        assert_eq!(
            failure(borrowed.encode_content_to_writer(&EncodingOptions::DER, &mut writer)),
            Err(Failure::Kind(std::io::ErrorKind::WriteZero))
        );
    }
}
