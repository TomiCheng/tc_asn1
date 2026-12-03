//! RFC 5280 certificatePolicies: a non-empty list with distinct policy OIDs.
//!
//! ```text
//! CertificatePolicies ::= SEQUENCE SIZE (1..MAX) OF PolicyInformation
//! ```
use std::fmt;
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::{
    Asn1Error, Asn1Reader, Asn1SequenceOf, Asn1Writer, Decode, DecodeContent, DecodeInner,
    DecodingContext, Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::ext::PolicyInformation;

/// Certificate policies in wire order. Duplicate policy identifiers are rejected.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1Oid, Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_x509::ext::{CertificatePolicies, PolicyInformation, PolicyQualifierInfo};
///
/// let policy = PolicyInformation::new("1.2.3".parse::<Asn1Oid>()?)
///     .with_qualifiers(vec![PolicyQualifierInfo::cps("https://example.com/cps")?]);
/// let policies = CertificatePolicies::new(vec![policy])?;
/// let der = policies.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(CertificatePolicies::decode_der(&der, &DecodingOptions::default())?.1, policies);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertificatePolicies {
    policies: Asn1SequenceOf<PolicyInformation>,
}

impl CertificatePolicies {
    /// Creates a non-empty list with unique policy OIDs.
    /// Empty lists or repeated OIDs return `MalformedValue`.
    pub fn new(policies: Vec<PolicyInformation>) -> io::Result<Self> {
        if policies.is_empty()
            || policies.iter().enumerate().any(|(i, p)| {
                policies[..i]
                    .iter()
                    .any(|q| p.policy_identifier() == q.policy_identifier())
            })
        {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self {
            policies: Asn1SequenceOf::new(policies),
        })
    }

    /// Returns the policies in wire order.
    pub fn policies(&self) -> &[PolicyInformation] {
        self.policies.elements()
    }
}

impl fmt::Display for CertificatePolicies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, p) in self.policies().iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{p}")?;
        }
        Ok(())
    }
}

impl DecodeContent for CertificatePolicies {
    const CONSTRUCTED: bool = true;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Self::new(
            Asn1SequenceOf::<PolicyInformation>::decode_content_from_reader(reader, context)?
                .into_elements(),
        )
    }
}

impl DecodeInner for CertificatePolicies {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertificatePolicies {
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.policies.content_len(rules)
    }

    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.policies.encode_content_to_writer(rules, out)
    }
}

impl Decode for CertificatePolicies {}

impl Tagged for CertificatePolicies {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertificatePolicies {}

impl Encode for CertificatePolicies {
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
    use super::CertificatePolicies;
    use crate::ext::{PolicyInformation, PolicyQualifierInfo};
    use crate::test_util::{Failure, failure};
    use tc_asn1::{Asn1Error, Asn1Oid, Decode, DecodingOptions, Encode, EncodingOptions};

    #[test]
    fn policies_preserve_order_and_reject_repeated_oids_even_with_different_qualifiers() {
        let a = PolicyInformation::new(PolicyInformation::ANY_POLICY);
        let b = PolicyInformation::new("1.2.3".parse::<Asn1Oid>().unwrap());
        let value = CertificatePolicies::new(vec![a.clone(), b.clone()]).unwrap();
        let der = value.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(
            CertificatePolicies::decode_der(&der, &DecodingOptions::default()).unwrap(),
            (der.len(), value.clone())
        );
        assert_eq!(value.policies(), &[a.clone(), b]);
        assert!(matches!(
            failure(CertificatePolicies::new(vec![
                a.clone(),
                a.with_qualifiers(vec![PolicyQualifierInfo::cps("x").unwrap()])
            ])),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        ));
        assert!(matches!(
            failure(CertificatePolicies::new(vec![])),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        ));
        for wire in [
            &b"\x30\x00"[..],
            b"\x30\x10\x30\x06\x06\x04\x55\x1d\x20\x00\x30\x06\x06\x04\x55\x1d\x20\x00",
        ] {
            assert!(matches!(
                failure(CertificatePolicies::decode(
                    wire,
                    &DecodingOptions::default()
                )),
                Err(Failure::Asn1(Asn1Error::MalformedValue))
            ));
        }
    }
}
