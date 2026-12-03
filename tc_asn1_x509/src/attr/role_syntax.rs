//! RFC 5755 §4.4.5 role attribute of an attribute certificate.
//!
//! ```text
//! RoleSyntax ::= SEQUENCE {
//!     roleAuthority [0] GeneralNames OPTIONAL,
//!     roleName      [1] GeneralName }
//! ```
//!
//! `roleAuthority` is IMPLICIT. `roleName` is a CHOICE, so its tag is EXPLICIT.
//! What a role grants belongs to the application.
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Implicit, Tagged, tag,
};

use crate::name::{GeneralName, GeneralNames};

const ROLE_AUTHORITY: &[u8] = &[0xa0];
const ROLE_NAME: &[u8] = &[0xa1];

/// A role name, optionally with the authorities that issue it.
///
/// ```
/// use tc_asn1_x509::{attr::RoleSyntax, name::GeneralName};
///
/// let role = RoleSyntax::new(None, GeneralName::uri("urn:role:admin")?);
/// assert!(role.role_authority().is_none());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct RoleSyntax {
    role_authority: Option<GeneralNames>,
    role_name: GeneralName,
}

impl RoleSyntax {
    /// Creates a role; the name forms are not checked against the RFC 5755 profile.
    pub fn new(role_authority: Option<GeneralNames>, role_name: GeneralName) -> Self {
        Self {
            role_authority,
            role_name,
        }
    }

    /// Returns `roleAuthority`, if supplied.
    pub fn role_authority(&self) -> Option<&GeneralNames> {
        self.role_authority.as_ref()
    }

    /// Returns `roleName`.
    pub fn role_name(&self) -> &GeneralName {
        &self.role_name
    }
}

impl DecodeContent for RoleSyntax {
    const CONSTRUCTED: bool = true;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let role_authority = fields.field_implicit_opt::<GeneralNames>(ROLE_AUTHORITY, context)?;
        let role_name = fields.field_explicit::<GeneralName>(ROLE_NAME, context)?;
        fields.finish()?;
        Ok(Self::new(role_authority, role_name))
    }
}

impl DecodeInner for RoleSyntax {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for RoleSyntax {
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.role_authority.as_ref().map_or(0, |value| {
            Implicit::new(ROLE_AUTHORITY, value).encoded_len(rules)
        }) + Explicit::new(ROLE_NAME, &self.role_name).encoded_len(rules)
    }

    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(value) = &self.role_authority {
            Implicit::new(ROLE_AUTHORITY, value).encode_to_writer(rules, out)?;
        }
        Explicit::new(ROLE_NAME, &self.role_name).encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for RoleSyntax {}

impl Tagged for RoleSyntax {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for RoleSyntax {}

impl Encode for RoleSyntax {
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
    use crate::test_util::{Failure, failure};

    use tc_asn1::{Asn1Error, Decode, DecodingOptions, Encode, EncodingOptions};

    use super::RoleSyntax;
    use crate::name::{GeneralName, GeneralNames};

    #[test]
    fn a_role_without_authority_wraps_the_name_in_an_explicit_a1() {
        // [1] { [6] "a" }: the uniformResourceIdentifier keeps its own tag inside
        let role = RoleSyntax::new(None, GeneralName::uri("a").unwrap());
        let wire = b"\x30\x05\xa1\x03\x86\x01a";
        assert_eq!(role.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
        assert_eq!(
            RoleSyntax::decode_der(wire, &DecodingOptions::default())
                .unwrap()
                .1,
            role
        );
    }

    #[test]
    fn the_authority_uses_an_implicit_a0_before_the_name() {
        let authority = GeneralNames::new(vec![GeneralName::dns_name("b").unwrap()]).unwrap();
        let role = RoleSyntax::new(Some(authority.clone()), GeneralName::uri("a").unwrap());
        // [0] replaces the SEQUENCE tag of GeneralNames: a0 03 82 01 'b'
        let wire = b"\x30\x0a\xa0\x03\x82\x01b\xa1\x03\x86\x01a";
        assert_eq!(role.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
        let back = RoleSyntax::decode_der(wire, &DecodingOptions::default())
            .unwrap()
            .1;
        assert_eq!(back.role_authority(), Some(&authority));
    }

    #[test]
    fn a_missing_role_name_is_rejected() {
        assert!(RoleSyntax::decode_der(b"\x30\x00", &DecodingOptions::default()).is_err());
        assert!(matches!(
            failure(RoleSyntax::decode_der(
                b"\x31\x00",
                &DecodingOptions::default()
            )),
            Err(Failure::Asn1(Asn1Error::UnexpectedTag))
        ));
    }
}
