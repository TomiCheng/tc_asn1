//! RFC 5280 §4.2.1.11 policy processing constraints.
//!
//! ```text
//! PolicyConstraints ::= SEQUENCE {
//!     requireExplicitPolicy [0] SkipCerts OPTIONAL,
//!     inhibitPolicyMapping  [1] SkipCerts OPTIONAL }
//! SkipCerts ::= INTEGER (0..MAX)
//! ```
//!
//! Both fields are IMPLICIT. At least one must be present.
//! Criticality and path processing are left to the validator.
use std::fmt;
use std::io::{self, Read, Write};

use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1Error, Asn1Integer, Asn1Reader, Asn1Writer, Decode, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Implicit, Tagged, tag,
};

/// Non-negative policy skip counts; either or both may be specified.
///
/// # Examples
///
/// ```
/// use tc_asn1_x509::ext::PolicyConstraints;
///
/// let constraints = PolicyConstraints::new(Some(0.into()), None)?;
/// assert!(constraints.require_explicit_policy().is_some());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PolicyConstraints {
    require_explicit_policy: Option<Asn1Integer>,
    inhibit_policy_mapping: Option<Asn1Integer>,
}

impl PolicyConstraints {
    /// Rejects two absent fields or a negative count with `MalformedValue`.
    pub fn new(
        require_explicit_policy: Option<Asn1Integer>,
        inhibit_policy_mapping: Option<Asn1Integer>,
    ) -> io::Result<Self> {
        if (require_explicit_policy.is_none() && inhibit_policy_mapping.is_none())
            || require_explicit_policy
                .as_ref()
                .is_some_and(Asn1Integer::is_negative)
            || inhibit_policy_mapping
                .as_ref()
                .is_some_and(Asn1Integer::is_negative)
        {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self {
            require_explicit_policy,
            inhibit_policy_mapping,
        })
    }

    /// Returns the count before an explicit policy is required.
    pub fn require_explicit_policy(&self) -> Option<&Asn1Integer> {
        self.require_explicit_policy.as_ref()
    }

    /// Returns the count before policy mapping is inhibited.
    pub fn inhibit_policy_mapping(&self) -> Option<&Asn1Integer> {
        self.inhibit_policy_mapping.as_ref()
    }
}

impl fmt::Display for PolicyConstraints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(n) = &self.require_explicit_policy {
            write!(f, "requireExplicitPolicy: {n}")?;
        }
        if let Some(n) = &self.inhibit_policy_mapping {
            if self.require_explicit_policy.is_some() {
                f.write_str(", ")?;
            }
            write!(f, "inhibitPolicyMapping: {n}")?;
        }
        Ok(())
    }
}

impl DecodeInner for PolicyConstraints {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::new(reader, Self::TAG, context);
        fields.init()?;
        let explicit = fields.field_implicit_opt::<Asn1Integer>([0x80], context)?;
        let mapping = fields.field_implicit_opt::<Asn1Integer>([0x81], context)?;
        fields.finish()?;
        Self::new(explicit, mapping)
    }
}

impl EncodeContent for PolicyConstraints {
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.require_explicit_policy
            .as_ref()
            .map_or(0, |v| Implicit::new(&[0x80], v).encoded_len(rules))
            + self
                .inhibit_policy_mapping
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0x81], v).encoded_len(rules))
    }

    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.require_explicit_policy {
            Implicit::new(&[0x80], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.inhibit_policy_mapping {
            Implicit::new(&[0x81], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for PolicyConstraints {}

impl Tagged for PolicyConstraints {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PolicyConstraints {}

impl Encode for PolicyConstraints {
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

    use crate::test_util::{Failure, failure};
    use tc_asn1::{Asn1Error, Decode, DecodingOptions, Encode, EncodingOptions};

    use super::PolicyConstraints;

    #[test]
    fn either_or_both_implicit_skip_counts_round_trip() {
        for wire in [
            &b"\x30\x03\x80\x01\x00"[..],
            &b"\x30\x03\x81\x01\x01"[..],
            &b"\x30\x06\x80\x01\x00\x81\x01\x02"[..],
        ] {
            let (used, value) =
                PolicyConstraints::decode_der(wire, &DecodingOptions::default()).unwrap();
            assert_eq!(used, wire.len());
            assert_eq!(value.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
            assert_eq!(
                PolicyConstraints::decode(wire, &DecodingOptions::default())
                    .unwrap()
                    .1,
                value
            );
        }
    }

    #[test]
    fn empty_negative_repeated_and_out_of_order_constraints_are_rejected() {
        assert!(matches!(
            failure(PolicyConstraints::decode(
                b"\x30\x00",
                &DecodingOptions::default()
            )),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        ));
        assert!(matches!(
            failure(PolicyConstraints::decode(
                b"\x30\x03\x80\x01\xff",
                &DecodingOptions::default()
            )),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        ));
        assert!(matches!(
            failure(PolicyConstraints::decode(
                b"\x30\x06\x81\x01\x00\x80\x01\x01",
                &DecodingOptions::default()
            )),
            Err(Failure::Kind(ErrorKind::InvalidData))
        ));
        assert!(matches!(
            failure(PolicyConstraints::decode(
                b"\x30\x06\x80\x01\x00\x80\x01\x01",
                &DecodingOptions::default()
            )),
            Err(Failure::Kind(ErrorKind::InvalidData))
        ));
        assert!(matches!(
            failure(PolicyConstraints::decode(
                b"\x31\x00",
                &DecodingOptions::default()
            )),
            Err(Failure::Asn1(Asn1Error::UnexpectedTag))
        ));
    }

    #[test]
    fn constraints_require_at_least_one_non_negative_skip_count() {
        assert!(matches!(
            failure(PolicyConstraints::new(None, None)),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        ));
        assert!(matches!(
            failure(PolicyConstraints::new(None, Some((-1).into()))),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        ));
    }
}
