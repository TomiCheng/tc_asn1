//! RFC 5280 §4.2.2 information access syntax, shared by the authority
//! information access and subject information access extensions.
//!
//! ```text
//! AuthorityInfoAccessSyntax ::= SEQUENCE SIZE (1..MAX) OF AccessDescription
//! SubjectInfoAccessSyntax   ::= SEQUENCE SIZE (1..MAX) OF AccessDescription
//! ```
//!
//! The entries describe services and information available about either the
//! certificate issuer or subject, as selected by the surrounding extension
//! OID. The list is never empty. RFC 5280 requires both extensions to be
//! non-critical; that property belongs to the surrounding `Extension` and is
//! left to the certificate profile validator.
use std::fmt;
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::{
    Asn1Error, Asn1Reader, Asn1SequenceOf, Asn1Writer, Decode, DecodeContent, DecodeInner,
    DecodingContext, Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged,
};

use crate::ext::AccessDescription;

/// A non-empty list of ways to obtain information about a certificate's
/// issuer or subject.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_x509::{
///     ext::{AccessDescription, AccessMethod, InformationAccess},
///     name::GeneralName,
/// };
///
/// let access = InformationAccess::new(vec![AccessDescription::new(
///     AccessMethod::OCSP,
///     GeneralName::uri("http://ocsp.example.com")?,
/// )])?;
/// assert_eq!(access.to_string(), "OCSP: URI:http://ocsp.example.com");
///
/// let der = access.encode_to_vec(&EncodingOptions::DER)?;
/// let (_, back) = InformationAccess::decode(&der, &DecodingOptions::default())?;
/// assert_eq!(back, access);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct InformationAccess {
    descriptions: Asn1SequenceOf<AccessDescription>,
}

impl InformationAccess {
    /// An empty list violates `SIZE (1..MAX)` and is `MalformedValue`.
    pub fn new(descriptions: Vec<AccessDescription>) -> io::Result<Self> {
        if descriptions.is_empty() {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self {
            descriptions: Asn1SequenceOf::new(descriptions),
        })
    }

    /// The access descriptions in wire order, never empty.
    pub fn descriptions(&self) -> &[AccessDescription] {
        self.descriptions.elements()
    }
}

/// The descriptions joined with `, `, each as [`AccessDescription`] prints it.
impl fmt::Display for InformationAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, description) in self.descriptions().iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{description}")?;
        }
        Ok(())
    }
}

impl DecodeContent for InformationAccess {
    const CONSTRUCTED: bool = true;

    /// The descriptions back to back; none is `MalformedValue`.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let descriptions =
            Asn1SequenceOf::<AccessDescription>::decode_content_from_reader(reader, context)?;
        Self::new(descriptions.into_elements())
    }
}

impl DecodeInner for InformationAccess {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl Decode for InformationAccess {}

impl Tagged for InformationAccess {
    const TAG: &'static [u8] = Asn1SequenceOf::<AccessDescription>::TAG;
}

impl EncodeContent for InformationAccess {
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.descriptions.content_len(rules)
    }

    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.descriptions.encode_content_to_writer(rules, out)
    }
}

impl EncodeTagged for InformationAccess {}

impl Encode for InformationAccess {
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

    use super::InformationAccess;
    use crate::{
        ext::{AccessDescription, AccessMethod},
        name::GeneralName,
    };

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    fn description(method: tc_asn1::NamedOid, uri: &str) -> AccessDescription {
        AccessDescription::new(method, GeneralName::uri(uri).unwrap())
    }

    #[test]
    fn descriptions_round_trip_in_order_with_a_fixed_der_encoding() {
        let access = InformationAccess::new(Vec::from([
            description(AccessMethod::OCSP, "http://ocsp.x"),
            description(AccessMethod::CA_ISSUERS, "http://ca.x"),
        ]))
        .unwrap();
        let der = access.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(
            der,
            b"\x30\x34\x30\x19\x06\x08\x2b\x06\x01\x05\x05\x07\x30\x01\x86\x0dhttp://ocsp.x\x30\x17\x06\x08\x2b\x06\x01\x05\x05\x07\x30\x02\x86\x0bhttp://ca.x"
        );
        let (used, back) = InformationAccess::decode(&der, &options()).unwrap();
        assert_eq!((used, &back), (der.len(), &access));
        assert_eq!(
            InformationAccess::decode_der(&der, &options()).unwrap().1,
            access
        );
        assert_eq!(
            back.to_string(),
            "OCSP: URI:http://ocsp.x, caIssuers: URI:http://ca.x"
        );
    }

    #[test]
    fn an_empty_list_is_rejected_when_built_or_decoded() {
        assert!(matches!(
            failure(InformationAccess::new(Vec::new())),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        ));
        assert!(matches!(
            failure(InformationAccess::decode(b"\x30\x00", &options())),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        ));
    }

    #[test]
    fn a_bare_access_method_or_a_set_is_rejected() {
        assert!(matches!(
            failure(InformationAccess::decode(
                b"\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x30\x01",
                &options()
            )),
            Err(Failure::Asn1(Asn1Error::UnexpectedTag))
        ));
        assert!(matches!(
            failure(InformationAccess::decode(
                b"\x31\x1b\x30\x19\x06\x08\x2b\x06\x01\x05\x05\x07\x30\x01\x86\x0dhttp://ocsp.x",
                &options()
            )),
            Err(Failure::Asn1(Asn1Error::UnexpectedTag))
        ));
    }
}
