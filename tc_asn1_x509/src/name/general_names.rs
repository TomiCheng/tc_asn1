//! RFC 5280 §4.2.1.6 `GeneralNames`.
//!
//! ```text
//! GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName
//! ```
//!
//! The value of subjectAltName and issuerAltName, and a field of
//! authorityKeyIdentifier and cRLDistributionPoints. Never empty; the
//! kinds may be mixed and repeated, in the order given.
use std::fmt;
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::{
    Asn1Error, Asn1Reader, Asn1SequenceOf, Asn1Writer, Decode, DecodeContent, DecodeInner,
    DecodingContext, Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged,
};

use crate::name::GeneralName;

/// A non-empty list of names.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_x509::name::{GeneralName, GeneralNames};
///
/// // A subjectAltName covering two hosts and an address.
/// let names = GeneralNames::new(vec![
///     GeneralName::dns_name("example.com")?,
///     GeneralName::dns_name("www.example.com")?,
///     GeneralName::ip_address(&[192, 0, 2, 1]),
/// ])?;
/// assert_eq!(names.to_string(), "DNS:example.com, DNS:www.example.com, IP:192.0.2.1");
///
/// let der = names.encode_to_vec(&EncodingOptions::DER)?;
/// let (_, back) = GeneralNames::decode(&der, &DecodingOptions::default())?;
/// assert_eq!(back.names().len(), 3);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct GeneralNames {
    names: Asn1SequenceOf<GeneralName>,
}

impl GeneralNames {
    /// An empty list violates `SIZE (1..MAX)` and is `MalformedValue`.
    pub fn new(names: Vec<GeneralName>) -> io::Result<Self> {
        if names.is_empty() {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self {
            names: Asn1SequenceOf::new(names),
        })
    }

    /// The names in wire order, never empty.
    pub fn names(&self) -> &[GeneralName] {
        self.names.elements()
    }
}

/// The names joined with `, `, each as [`GeneralName`] prints it.
impl fmt::Display for GeneralNames {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, name) in self.names().iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{name}")?;
        }
        Ok(())
    }
}

impl DecodeContent for GeneralNames {
    const CONSTRUCTED: bool = true;

    /// The names back to back, as under an IMPLICIT tag such as
    /// authorityKeyIdentifier's `[1]`; none is `MalformedValue`.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let names = Asn1SequenceOf::<GeneralName>::decode_content_from_reader(reader, context)?;
        Self::new(names.into_elements())
    }
}

impl DecodeInner for GeneralNames {
    /// An empty SEQUENCE is `MalformedValue`. Variable time: branches only
    /// on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl Decode for GeneralNames {}

impl Tagged for GeneralNames {
    const TAG: &'static [u8] = Asn1SequenceOf::<GeneralName>::TAG;
}

impl EncodeContent for GeneralNames {
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.names.content_len(rules)
    }

    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.names.encode_content_to_writer(rules, out)
    }
}

impl EncodeTagged for GeneralNames {}

impl Encode for GeneralNames {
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

    use super::GeneralNames;
    use crate::name::GeneralName;

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn mixed_kinds_round_trip_in_order_and_print_joined() {
        let names = GeneralNames::new(Vec::from([
            GeneralName::dns_name("x.tw").unwrap(),
            GeneralName::rfc822_name("a@x.tw").unwrap(),
            GeneralName::ip_address(&[10, 0, 0, 1]),
        ]))
        .unwrap();
        let der = names.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(
            der,
            b"\x30\x14\x82\x04x.tw\x81\x06a@x.tw\x87\x04\x0a\x00\x00\x01"
        );
        let (used, back) = GeneralNames::decode(&der, &options()).unwrap();
        assert_eq!((used, &back), (der.len(), &names));
        assert_eq!(back.names()[1].to_string(), "email:a@x.tw");
        assert_eq!(names.to_string(), "DNS:x.tw, email:a@x.tw, IP:10.0.0.1");
        assert_eq!(GeneralNames::decode_der(&der, &options()).unwrap().1, names);
    }

    #[test]
    fn an_empty_list_is_rejected_when_built_or_decoded() {
        assert!(matches!(
            failure(GeneralNames::new(Vec::new())),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        ));
        assert!(matches!(
            failure(GeneralNames::decode(b"\x30\x00", &options())),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        ));
    }

    #[test]
    fn a_universal_string_among_the_names_is_unexpected() {
        assert!(matches!(
            failure(GeneralNames::decode(b"\x30\x06\x16\x04x.tw", &options())),
            Err(Failure::Asn1(Asn1Error::UnexpectedTag))
        ));
    }
}
