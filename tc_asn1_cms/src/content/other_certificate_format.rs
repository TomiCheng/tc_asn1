//! RFC 5652 §10.2.2 `OtherCertificateFormat`.
//!
//! ```text
//! OtherCertificateFormat ::= SEQUENCE {
//!     otherCertFormat OBJECT IDENTIFIER,
//!     otherCert ANY DEFINED BY otherCertFormat }
//! ```
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1Any, Asn1Oid, Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext,
    Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

/// A certificate in a format CMS does not name, kept as the octets it was read
/// with.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct OtherCertificateFormat {
    format: Asn1Oid,
    certificate: Asn1Any,
}

impl OtherCertificateFormat {
    /// Stores the format identifier and the certificate.
    /// Variable time: branches only on the encoding structure.
    pub fn new(format: Asn1Oid, certificate: Asn1Any) -> Self {
        Self {
            format,
            certificate,
        }
    }

    /// Returns the format identifier.
    /// Variable time: branches only on the encoding structure.
    pub fn format(&self) -> &Asn1Oid {
        &self.format
    }

    /// Returns the certificate.
    /// Variable time: branches only on the encoding structure.
    pub fn certificate(&self) -> &Asn1Any {
        &self.certificate
    }
}

impl DecodeContent for OtherCertificateFormat {
    const CONSTRUCTED: bool = true;

    /// The two fields, as under `30` on its own or `A3` in `CertificateChoices`.
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let format = fields.field(context)?;
        let certificate = fields.field(context)?;
        fields.finish()?;
        Ok(Self::new(format, certificate))
    }
}

impl DecodeInner for OtherCertificateFormat {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for OtherCertificateFormat {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.format.encoded_len(rules) + self.certificate.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.format.encode_to_writer(rules, out)?;
        self.certificate.encode_to_writer(rules, out)
    }
}

impl Decode for OtherCertificateFormat {}

impl Tagged for OtherCertificateFormat {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for OtherCertificateFormat {}

impl Encode for OtherCertificateFormat {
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
