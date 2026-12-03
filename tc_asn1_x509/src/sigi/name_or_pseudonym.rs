//! Common PKI (SigI) name or pseudonym, the first field of [`PersonalData`](crate::sigi::PersonalData).
//!
//! ```text
//! NameOrPseudonym ::= CHOICE {
//!     surAndGivenName SEQUENCE {
//!         surName   DirectoryString,
//!         givenName SEQUENCE OF DirectoryString },
//!     pseudonym DirectoryString }
//! ```
//!
//! `givenName` has no size constraint, so an empty list is kept.

use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1Reader, Asn1SequenceOf, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext,
    Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x500::DirectoryString;

/// A surname with the given names, in order.
///
/// ```
/// use tc_asn1_x500::DirectoryString;
/// use tc_asn1_x509::sigi::SurAndGivenName;
///
/// let name = SurAndGivenName::new(
///     DirectoryString::new("Mustermann")?,
///     vec![DirectoryString::new("Erika")?],
/// );
/// assert_eq!(name.given_name().len(), 1);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SurAndGivenName {
    surname: DirectoryString,
    given_name: Asn1SequenceOf<DirectoryString>,
}

impl SurAndGivenName {
    /// Keeps the given names in the given order; an empty list is allowed.
    pub fn new(surname: DirectoryString, given_name: Vec<DirectoryString>) -> Self {
        Self {
            surname,
            given_name: Asn1SequenceOf::new(given_name),
        }
    }

    /// Returns `surName`.
    pub fn surname(&self) -> &DirectoryString {
        &self.surname
    }

    /// The given names in wire order.
    pub fn given_name(&self) -> &[DirectoryString] {
        self.given_name.elements()
    }
}

impl DecodeContent for SurAndGivenName {
    const CONSTRUCTED: bool = true;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let surname = fields.field(context)?;
        let given_name = fields.field(context)?;
        fields.finish()?;
        Ok(Self {
            surname,
            given_name,
        })
    }
}

impl DecodeInner for SurAndGivenName {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for SurAndGivenName {
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.surname.encoded_len(rules) + self.given_name.encoded_len(rules)
    }

    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.surname.encode_to_writer(rules, out)?;
        self.given_name.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for SurAndGivenName {}

impl Tagged for SurAndGivenName {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for SurAndGivenName {}

impl Encode for SurAndGivenName {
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

/// A real name split into surname and given names, or a pseudonym.
///
/// ```
/// use tc_asn1::{Encode, EncodingOptions};
/// use tc_asn1_x500::DirectoryString;
/// use tc_asn1_x509::sigi::NameOrPseudonym;
///
/// let pseudonym = NameOrPseudonym::Pseudonym(DirectoryString::new("Tux")?);
/// assert_eq!(pseudonym.encode_to_vec(&EncodingOptions::DER)?, b"\x13\x03Tux");
/// # Ok::<(), std::io::Error>(())
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum NameOrPseudonym {
    /// `surAndGivenName`.
    SurAndGivenName(SurAndGivenName),
    /// `pseudonym`.
    Pseudonym(DirectoryString),
}

impl DecodeInner for NameOrPseudonym {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        if reader.tag() == SurAndGivenName::TAG {
            Ok(Self::SurAndGivenName(
                SurAndGivenName::decode_inner_from_reader(reader, context)?,
            ))
        } else {
            Ok(Self::Pseudonym(DirectoryString::decode_inner_from_reader(
                reader, context,
            )?))
        }
    }
}

impl Decode for NameOrPseudonym {}

// Each alternative writes its own tag.
impl Encode for NameOrPseudonym {
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::SurAndGivenName(value) => value.encoded_len(rules),
            Self::Pseudonym(value) => value.encoded_len(rules),
        }
    }

    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::SurAndGivenName(value) => value.encode_to_writer(rules, out),
            Self::Pseudonym(value) => value.encode_to_writer(rules, out),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::test_util::{Failure, failure};

    use tc_asn1::{Asn1Error, Decode, DecodingOptions, Encode, EncodingOptions};
    use tc_asn1_x500::DirectoryString;

    use super::{NameOrPseudonym, SurAndGivenName};

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    fn text(value: &str) -> DirectoryString {
        DirectoryString::new(value).unwrap()
    }

    #[test]
    fn a_surname_with_given_names_round_trips_in_order() {
        let name = NameOrPseudonym::SurAndGivenName(SurAndGivenName::new(
            text("M"),
            vec![text("E"), text("A")],
        ));
        let wire = b"\x30\x0b\x13\x01M\x30\x06\x13\x01E\x13\x01A";
        assert_eq!(name.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
        let back = NameOrPseudonym::decode_der(wire, &options()).unwrap().1;
        let NameOrPseudonym::SurAndGivenName(back) = back else {
            panic!("expected surAndGivenName");
        };
        assert_eq!(back.surname(), &text("M"));
        assert_eq!(back.given_name(), &[text("E"), text("A")]);
    }

    #[test]
    fn a_pseudonym_is_the_bare_directory_string() {
        let wire = b"\x0c\x02\xc3\xa9";
        let back = NameOrPseudonym::decode_der(wire, &options()).unwrap().1;
        assert_eq!(back, NameOrPseudonym::Pseudonym(text("\u{e9}")));
        assert_eq!(back.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
    }

    #[test]
    fn empty_given_names_are_kept_but_a_missing_list_is_rejected() {
        let back = NameOrPseudonym::decode_der(b"\x30\x05\x13\x01M\x30\x00", &options())
            .unwrap()
            .1;
        assert!(matches!(
            back,
            NameOrPseudonym::SurAndGivenName(ref name) if name.given_name().is_empty()
        ));
        assert!(NameOrPseudonym::decode_der(b"\x30\x03\x13\x01M", &options()).is_err());
        assert!(matches!(
            failure(NameOrPseudonym::decode_der(b"\x02\x01\x00", &options())),
            Err(Failure::Asn1(Asn1Error::UnexpectedTag))
        ));
    }
}
