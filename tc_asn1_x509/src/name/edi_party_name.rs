//! RFC 5280 §4.2.1.6 `EDIPartyName`, the `[5]` alternative of `GeneralName`.
//!
//! ```text
//! EDIPartyName ::= SEQUENCE {
//!     nameAssigner  [0] DirectoryString OPTIONAL,
//!     partyName     [1] DirectoryString }
//! ```
//!
//! A party in an electronic data interchange, named by the party that
//! assigned the name and the name itself. `DirectoryString` is a CHOICE, so
//! both tags are EXPLICIT despite the module's IMPLICIT TAGS: `A0 { string }`
//! and `A1 { string }`. Rare in practice; here for completeness of the
//! GeneralName CHOICE. Inside a GeneralName the SEQUENCE tag is replaced by
//! `A5`, on its own it is `30`.
use std::fmt;
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};
use tc_asn1_x500::DirectoryString;

const NAME_ASSIGNER: &[u8] = &[0xA0];
const PARTY_NAME: &[u8] = &[0xA1];

/// A party name with an optional name assigner.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_x500::DirectoryString;
/// use tc_asn1_x509::name::EdiPartyName;
///
/// let party = EdiPartyName::new(DirectoryString::new("Acme")?)
///     .with_name_assigner(DirectoryString::new("Registry")?);
/// assert_eq!(party.to_string(), "Registry/Acme");
///
/// let der = party.encode_to_vec(&EncodingOptions::DER)?;
/// let (_, back) = EdiPartyName::decode(&der, &DecodingOptions::default())?;
/// assert_eq!(back.party_name().as_str(), Some("Acme"));
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct EdiPartyName {
    name_assigner: Option<DirectoryString>,
    party_name: DirectoryString,
}

impl EdiPartyName {
    /// A party name with no name assigner.
    pub fn new(party_name: DirectoryString) -> Self {
        Self {
            name_assigner: None,
            party_name,
        }
    }

    /// Adds the authority that assigned the party name.
    pub fn with_name_assigner(mut self, name_assigner: DirectoryString) -> Self {
        self.name_assigner = Some(name_assigner);
        self
    }

    /// The authority that assigned the party name, if any.
    pub fn name_assigner(&self) -> Option<&DirectoryString> {
        self.name_assigner.as_ref()
    }

    /// The party's name.
    pub fn party_name(&self) -> &DirectoryString {
        &self.party_name
    }
}

/// `assigner/party`, or the party name alone.
impl fmt::Display for EdiPartyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(assigner) = &self.name_assigner {
            write!(f, "{assigner}/")?;
        }
        write!(f, "{}", self.party_name)
    }
}

impl DecodeContent for EdiPartyName {
    const CONSTRUCTED: bool = true;

    /// The two fields, as under `30` on its own or `A5` inside a
    /// GeneralName.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let name_assigner = fields.field_explicit_opt(NAME_ASSIGNER, context)?;
        let party_name = fields.field_explicit(PARTY_NAME, context)?;
        fields.finish()?;
        Ok(Self {
            name_assigner,
            party_name,
        })
    }
}

impl DecodeInner for EdiPartyName {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl Decode for EdiPartyName {}

impl Tagged for EdiPartyName {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeContent for EdiPartyName {
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.name_assigner.as_ref().map_or(0, |assigner| {
            Explicit::new(NAME_ASSIGNER, assigner).encoded_len(rules)
        }) + Explicit::new(PARTY_NAME, &self.party_name).encoded_len(rules)
    }

    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(assigner) = &self.name_assigner {
            Explicit::new(NAME_ASSIGNER, assigner).encode_to_writer(rules, out)?;
        }
        Explicit::new(PARTY_NAME, &self.party_name).encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl EncodeTagged for EdiPartyName {}

impl Encode for EdiPartyName {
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
    use tc_asn1_x500::DirectoryString;

    use super::EdiPartyName;

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn the_party_name_alone_is_one_explicit_field() {
        let party = EdiPartyName::new(DirectoryString::new("Acme").unwrap());
        let der = party.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(der, b"\x30\x08\xa1\x06\x13\x04Acme");
        let (used, back) = EdiPartyName::decode(&der, &options()).unwrap();
        assert_eq!((used, &back), (der.len(), &party));
        assert!(back.name_assigner().is_none());
        assert_eq!(back.party_name().as_str(), Some("Acme"));
        assert_eq!(back.to_string(), "Acme");
        assert_eq!(EdiPartyName::decode_der(&der, &options()).unwrap().1, party);
    }

    #[test]
    fn the_name_assigner_comes_first_and_may_use_another_string_type() {
        let party = EdiPartyName::new(DirectoryString::new("Acme").unwrap())
            .with_name_assigner(DirectoryString::new("caf\u{e9}").unwrap());
        let der = party.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(
            der,
            b"\x30\x11\xa0\x07\x0c\x05caf\xc3\xa9\xa1\x06\x13\x04Acme"
        );
        let (_, back) = EdiPartyName::decode(&der, &options()).unwrap();
        assert_eq!(back, party);
        assert_eq!(back.to_string(), "caf\u{e9}/Acme");
    }

    #[test]
    fn a_missing_party_name_or_a_bare_string_is_rejected() {
        for (wire, error) in [
            (&b"\x30\x00"[..], Failure::Kind(ErrorKind::UnexpectedEof)),
            (
                b"\x30\x06\xa0\x04\x13\x02Ab",
                Failure::Kind(ErrorKind::UnexpectedEof),
            ), // assigner only
            (
                b"\x30\x04\x13\x02Ab",
                Failure::Asn1(Asn1Error::UnexpectedTag),
            ), // no wrapper
        ] {
            assert_eq!(
                failure(EdiPartyName::decode(wire, &options())).unwrap_err(),
                error,
                "{wire:02X?}"
            );
        }
    }
}
