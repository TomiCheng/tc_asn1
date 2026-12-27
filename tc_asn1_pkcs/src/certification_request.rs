//! RFC 2986 §4.2 `CertificationRequest`, a PKCS #10 request signed with the
//! subject's key.
//!
//! ```text
//! CertificationRequest ::= SEQUENCE {
//!     certificationRequestInfo CertificationRequestInfo,
//!     signatureAlgorithm       AlgorithmIdentifier{{ SignatureAlgorithms }},
//!     signature                BIT STRING }
//! ```

use std::io::{self, Read, Write};
use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{Asn1Reader, Asn1Writer};

use tc_asn1::{
    Asn1BitString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use crate::CertificationRequestInfo;

/// The request, the algorithm it was signed with and the signature.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertificationRequest {
    certification_request_info: CertificationRequestInfo,
    signature_algorithm: AlgorithmIdentifier,
    signature: Asn1BitString,
}

impl CertificationRequest {
    /// The request, its signature algorithm and the signature.
    /// Variable time: branches only on the encoding structure.
    pub fn new(
        certification_request_info: CertificationRequestInfo,
        signature_algorithm: AlgorithmIdentifier,
        signature: Asn1BitString,
    ) -> Self {
        Self {
            certification_request_info,
            signature_algorithm,
            signature,
        }
    }

    /// Returns the signed part of the request.
    /// Variable time: branches only on the encoding structure.
    pub fn certification_request_info(&self) -> &CertificationRequestInfo {
        &self.certification_request_info
    }

    /// Returns the signature algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn signature_algorithm(&self) -> &AlgorithmIdentifier {
        &self.signature_algorithm
    }

    /// Returns the signature.
    /// Variable time: branches only on the encoding structure.
    pub fn signature(&self) -> &Asn1BitString {
        &self.signature
    }
}

impl DecodeContent for CertificationRequest {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let certification_request_info = fields.field(context)?;
        let signature_algorithm = fields.field(context)?;
        let signature = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            certification_request_info,
            signature_algorithm,
            signature,
        };
        Ok(value)
    }
}

impl DecodeInner for CertificationRequest {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertificationRequest {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.certification_request_info.encoded_len(rules)
            + self.signature_algorithm.encoded_len(rules)
            + self.signature.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.certification_request_info
            .encode_to_writer(rules, out)?;
        self.signature_algorithm.encode_to_writer(rules, out)?;
        self.signature.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for CertificationRequest {}

impl Tagged for CertificationRequest {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertificationRequest {}

impl Encode for CertificationRequest {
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
