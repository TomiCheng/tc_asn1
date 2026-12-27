//! RFC 2986 §4.1 `CertificationRequestInfo`, the signed part of a PKCS #10
//! certification request.
//!
//! ```text
//! CertificationRequestInfo ::= SEQUENCE {
//!     version       INTEGER { v1(0) } (v1,...),
//!     subject       Name,
//!     subjectPKInfo SubjectPublicKeyInfo{{ PKInfoAlgorithms }},
//!     attributes    [0] Attributes{{ CRIAttributes }} }
//! ```
//!
//! RFC 2986 requires `attributes`, possibly empty; Bouncy Castle also reads it
//! absent, and so does this type. RFC 2985 §5.4.1 gives a `challengePassword`
//! attribute a single value; as in Bouncy Castle, decoding rejects more.

use std::io::{self, Read, Write};
use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1::{
    Asn1Error, Asn1Integer, Asn1SetOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Implicit, Tagged, tag,
};
use tc_asn1_x500::{Attribute, Name};
use tc_asn1_x509::cert::SubjectPublicKeyInfo;

use crate::Pkcs9Attribute;

/// The subject, its public key and attributes such as `extensionRequest`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertificationRequestInfo {
    version: Option<Asn1Integer>,
    subject: Name,
    subject_pk_info: SubjectPublicKeyInfo,
    attributes: Option<Asn1SetOf<Attribute>>,
}

impl CertificationRequestInfo {
    /// The subject and its public key, without attributes.
    /// Variable time: branches only on the encoding structure.
    pub fn new(subject: Name, subject_pk_info: SubjectPublicKeyInfo) -> Self {
        Self {
            version: None,
            subject,
            subject_pk_info,
            attributes: None,
        }
    }

    /// Sets the attributes without checking them; an empty list writes the empty
    /// set RFC 2986 calls for. Decoding rejects a `challengePassword` with more
    /// than one value.
    /// Variable time: branches only on the encoding structure.
    pub fn with_attributes(mut self, attributes: Vec<Attribute>) -> Self {
        self.attributes = Some(Asn1SetOf::new(attributes));
        self
    }

    /// Returns the decoded version, or the one RFC 2986 calls for.
    /// Variable time: branches only on the encoding structure.
    pub fn version(&self) -> Asn1Integer {
        self.version
            .clone()
            .unwrap_or_else(|| self.derived_version())
    }

    /// Always 0.
    fn derived_version(&self) -> Asn1Integer {
        0.into()
    }

    /// Returns the subject.
    /// Variable time: branches only on the encoding structure.
    pub fn subject(&self) -> &Name {
        &self.subject
    }

    /// Returns the subject public key.
    /// Variable time: branches only on the encoding structure.
    pub fn subject_pk_info(&self) -> &SubjectPublicKeyInfo {
        &self.subject_pk_info
    }

    /// Returns the attributes in construction or wire order, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn attributes(&self) -> Option<&[Attribute]> {
        self.attributes.as_ref().map(Asn1SetOf::members)
    }
}

impl DecodeContent for CertificationRequestInfo {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let version: Asn1Integer = fields.field(context)?;
        let subject = fields.field(context)?;
        let subject_pk_info = fields.field(context)?;
        let attributes: Option<Asn1SetOf<Attribute>> =
            fields.field_implicit_opt([0xa0], context)?;
        fields.finish()?;
        // An attribute without values does not decode, so more than one is what is left to reject.
        let challenge_password = Pkcs9Attribute::CHALLENGE_PASSWORD.oid();
        if attributes
            .iter()
            .flat_map(Asn1SetOf::members)
            .any(|v| *v.attribute_type() == challenge_password && v.values().len() != 1)
        {
            return Err(Asn1Error::MalformedValue.into());
        }
        let mut value = Self {
            version: None,
            subject,
            subject_pk_info,
            attributes,
        };
        if version != value.derived_version() {
            value.version = Some(version);
        }
        Ok(value)
    }
}

impl DecodeInner for CertificationRequestInfo {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertificationRequestInfo {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.version().encoded_len(rules)
            + self.subject.encoded_len(rules)
            + self.subject_pk_info.encoded_len(rules)
            + self
                .attributes
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0xa0], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.version().encode_to_writer(rules, out)?;
        self.subject.encode_to_writer(rules, out)?;
        self.subject_pk_info.encode_to_writer(rules, out)?;
        if let Some(v) = &self.attributes {
            Implicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for CertificationRequestInfo {}

impl Tagged for CertificationRequestInfo {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertificationRequestInfo {}

impl Encode for CertificationRequestInfo {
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
