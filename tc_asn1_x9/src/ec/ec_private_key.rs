//! SEC 1 C.4 elliptic-curve private keys, using the RFC 5915 version-one shape.
//!
//! ```text
//! ECPrivateKey ::= SEQUENCE {
//!     version INTEGER { ecPrivkeyVer1(1) } (ecPrivkeyVer1),
//!     privateKey OCTET STRING,
//!     parameters [0] Parameters OPTIONAL, -- EXPLICIT
//!     publicKey [1] BIT STRING OPTIONAL } -- EXPLICIT
//! ```
//!
//! The general SEC 1 parameter choices are retained. RFC 5915's named-curve
//! and parameter-presence requirements belong to the consuming profile.

use std::io::{self, Read, Write};
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{Asn1Reader, Asn1Writer};

use core::fmt;

use tc_asn1::{
    Asn1BitString, Asn1Error, Asn1Integer, Asn1OctetString, Decode, DecodeInner, DecodingContext,
    Encode, EncodeContent, EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};
use tc_zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ec::X962Parameters;

/// A private-key encoding container.
///
/// The private key octets are wiped when the value is dropped, including when
/// decoding fails after reading them. Other copies are the caller's to protect:
/// the input and encoded output buffers, and clones until they are dropped.
/// Debug redaction is a logging convenience, not a security boundary. Equality
/// and hashing are not constant-time operations.
/// Private key octets are copied without branching on their values; only their
/// public length affects construction and encoding control flow.
///
/// ```
/// use tc_asn1::{Asn1OctetString, Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_x9::ec::{EcNamedCurve, EcPrivateKey};
///
/// let key = EcPrivateKey::new(Asn1OctetString::new(&[0x11; 32]))?
///     .with_parameters(EcNamedCurve::PRIME256V1.oid().into());
/// let der = key.encode_to_vec(&EncodingOptions::DER)?;
/// let decoded = EcPrivateKey::decode_der(&der, &DecodingOptions::default())?.1;
/// assert_eq!(decoded, key);
/// let octets = decoded.into_private_key();
/// assert_eq!(octets.as_bytes().len(), 32);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct EcPrivateKey {
    private_key: Asn1OctetString,
    parameters: Option<X962Parameters>,
    public_key: Option<Asn1BitString>,
}

impl EcPrivateKey {
    /// Requires non-empty private key octets; no scalar range check is performed.
    /// Variable time: branches only on the encoding structure.
    /// Control flow does not depend on private-key octet values.
    pub fn new(private_key: Asn1OctetString) -> io::Result<Self> {
        if private_key.as_bytes().is_empty() {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self {
            private_key,
            parameters: None,
            public_key: None,
        })
    }

    /// Attaches parameters without checking their relationship to the key.
    /// Variable time: branches only on the encoding structure.
    /// Control flow does not depend on private-key octet values.
    pub fn with_parameters(mut self, parameters: X962Parameters) -> Self {
        self.parameters = Some(parameters);
        self
    }

    /// Attaches public key bits without checking their relationship to the private key.
    /// Variable time: branches only on the encoding structure.
    /// Control flow does not depend on private-key octet values.
    pub fn with_public_key(mut self, public_key: Asn1BitString) -> Self {
        self.public_key = Some(public_key);
        self
    }

    /// Borrows the private key octets; the caller must protect them.
    /// Variable time: branches only on the encoding structure.
    /// Control flow does not depend on private-key octet values.
    pub fn private_key(&self) -> &Asn1OctetString {
        &self.private_key
    }

    /// Moves the private key octets out without cloning them, still wiped on drop.
    /// Variable time: branches only on the encoding structure.
    /// Control flow does not depend on private-key octet values.
    pub fn into_private_key(mut self) -> Zeroizing<Asn1OctetString> {
        Zeroizing::new(core::mem::take(&mut self.private_key))
    }

    /// Returns the optional domain parameters.
    /// Variable time: branches only on the encoding structure.
    /// Control flow does not depend on private-key octet values.
    pub fn parameters(&self) -> Option<&X962Parameters> {
        self.parameters.as_ref()
    }

    /// Returns the optional public key.
    /// Variable time: branches only on the encoding structure.
    /// Control flow does not depend on private-key octet values.
    pub fn public_key(&self) -> Option<&Asn1BitString> {
        self.public_key.as_ref()
    }
}

impl Zeroize for EcPrivateKey {
    /// Wipes the private key octets; the parameters and public key are public.
    /// Constant time with respect to the octets: the work depends only on the capacity.
    fn zeroize(&mut self) {
        self.private_key.zeroize();
    }
}

impl Drop for EcPrivateKey {
    /// Constant time with respect to the octets: the work depends only on the capacity.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for EcPrivateKey {}

struct RedactedKeyLength(usize);

impl fmt::Debug for RedactedKeyLength {
    /// Variable time: branches only on the encoding structure.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted, {} octets>", self.0)
    }
}

impl fmt::Debug for EcPrivateKey {
    /// Variable time: branches only on the encoding structure.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcPrivateKey")
            .field(
                "private_key",
                &RedactedKeyLength(self.private_key.as_bytes().len()),
            )
            .field("parameters", &self.parameters)
            .field("public_key", &self.public_key)
            .finish()
    }
}

impl DecodeInner for EcPrivateKey {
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
        // The key lives in the container from here on, so an error below drops
        // and wipes it.
        let mut value = Self::new(fields.field(context)?)?;
        value.parameters = fields.field_explicit_opt::<X962Parameters>([0xa0], context)?;
        value.public_key = fields.field_explicit_opt::<Asn1BitString>([0xa1], context)?;
        fields.finish()?;
        Ok(value)
    }
}

impl EncodeContent for EcPrivateKey {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        3 + self.private_key.encoded_len(rules)
            + self
                .parameters
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
            + self
                .public_key
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa1], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        Asn1Integer::from(1).encode_to_writer(rules, out)?;
        self.private_key.encode_to_writer(rules, out)?;
        if let Some(v) = &self.parameters {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.public_key {
            Explicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for EcPrivateKey {}

impl Tagged for EcPrivateKey {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for EcPrivateKey {}

impl Encode for EcPrivateKey {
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
    use std::{format, vec};

    use tc_asn1::{
        Asn1BitString, Asn1Error, Asn1OctetString, Decode, DecodingOptions, Encode, EncodingOptions,
    };

    use super::EcPrivateKey;
    use crate::ec::{EcNamedCurve, X962Parameters};

    #[test]
    fn the_rfc_5915_shaped_fixture_round_trips_with_explicit_optional_fields() {
        let mut point = vec![0x04];
        point.extend_from_slice(&[0x22; 64]);
        let value = EcPrivateKey::new(Asn1OctetString::new(&[0x11; 32]))
            .unwrap()
            .with_parameters(EcNamedCurve::PRIME256V1.oid().into())
            .with_public_key(Asn1BitString::from_bytes(&point));
        let mut wire = vec![0x30, 0x77, 2, 1, 1, 4, 0x20];
        wire.extend_from_slice(&[0x11; 32]);
        wire.extend_from_slice(&[
            0xa0, 0x0a, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7, 0xa1, 0x44, 3, 0x42, 0,
        ]);
        wire.extend_from_slice(&point);
        assert_eq!(value.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
        assert_eq!(
            EcPrivateKey::decode_der(&wire, &DecodingOptions::default())
                .unwrap()
                .1,
            value
        );
        assert_eq!(
            EcPrivateKey::decode(&wire, &DecodingOptions::default())
                .unwrap()
                .1,
            value
        );
    }

    #[test]
    fn every_combination_of_private_key_optional_fields_round_trips() {
        for parameters in [false, true] {
            for public in [false, true] {
                let mut value = EcPrivateKey::new(Asn1OctetString::new(&[1])).unwrap();
                if parameters {
                    value = value.with_parameters(X962Parameters::ImplicitlyCa);
                }
                if public {
                    value = value.with_public_key(Asn1BitString::from_bytes(&[4, 1, 2]));
                }
                for rules in [
                    EncodingOptions::BER,
                    EncodingOptions::DER,
                    EncodingOptions::CER,
                ] {
                    let wire = value.encode_to_vec(&rules).unwrap();
                    assert_eq!(
                        EcPrivateKey::decode(&wire, &DecodingOptions::default())
                            .unwrap()
                            .1,
                        value
                    );
                }
            }
        }
    }

    #[test]
    fn empty_private_keys_wrong_versions_and_wrong_optional_order_are_rejected() {
        assert_eq!(
            failure(EcPrivateKey::new(Asn1OctetString::new(&[]))),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        );
        for (wire, error) in [
            (
                &b"\x30\x05\x02\x01\x01\x04\x00"[..],
                Failure::Asn1(Asn1Error::MalformedValue),
            ),
            (
                &b"\x30\x06\x02\x01\x00\x04\x01\x01"[..],
                Failure::Asn1(Asn1Error::MalformedValue),
            ),
            (
                &b"\x30\x0f\x02\x01\x01\x04\x01\x01\xa1\x03\x03\x01\x00\xa0\x02\x05\x00"[..],
                Failure::Kind(std::io::ErrorKind::InvalidData),
            ),
            // Raw OID contents for 0.4.0, rather than an OID TLV inside [0].
            (
                &b"\x30\x0a\x02\x01\x01\x04\x01\x01\xa0\x02\x04\x00"[..],
                Failure::Asn1(Asn1Error::UnexpectedTag),
            ),
            (
                &b"\x30\x03\x02\x01\x01"[..],
                Failure::Kind(std::io::ErrorKind::UnexpectedEof),
            ),
        ] {
            assert_eq!(
                failure(EcPrivateKey::decode_der(wire, &DecodingOptions::default())),
                Err(error)
            );
        }
    }

    #[test]
    fn large_private_octet_strings_round_trip_under_ber_and_der() {
        let value = EcPrivateKey::new(Asn1OctetString::new(&[0xaa; 1001])).unwrap();
        for rules in [EncodingOptions::BER, EncodingOptions::DER] {
            let wire = value.encode_to_vec(&rules).unwrap();
            assert_eq!(
                EcPrivateKey::decode(&wire, &DecodingOptions::default())
                    .unwrap()
                    .1,
                value,
            );
        }
    }

    #[test]
    fn zeroizing_empties_the_private_key_and_keeps_the_public_fields() {
        use tc_zeroize::Zeroize;
        let mut value = EcPrivateKey::new(Asn1OctetString::new(&[0x11; 32]))
            .unwrap()
            .with_parameters(EcNamedCurve::PRIME256V1.oid().into())
            .with_public_key(Asn1BitString::from_bytes(&[4, 1, 2]));
        value.zeroize();
        assert!(value.private_key().as_bytes().is_empty());
        assert!(value.parameters().is_some());
        assert!(value.public_key().is_some());
    }

    #[test]
    fn debug_redacts_key_octets_and_extraction_moves_the_original_buffer() {
        let value = EcPrivateKey::new(Asn1OctetString::new(&[0x11; 32])).unwrap();
        assert_eq!(
            format!("{value:?}"),
            "EcPrivateKey { private_key: <redacted, 32 octets>, parameters: None, public_key: None }"
        );
        assert!(!format!("{value:#?}").contains("17,"));
        let pointer = value.private_key().as_bytes().as_ptr();
        let key = value.into_private_key();
        assert_eq!(key.as_bytes().as_ptr(), pointer);
    }
}
