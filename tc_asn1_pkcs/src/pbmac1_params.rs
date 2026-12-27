//! RFC 8018 A.5 `PBMAC1-params`, a password-based MAC: the key derivation and the
//! MAC it keys.
//!
//! ```text
//! PBMAC1-params ::= SEQUENCE {
//!     keyDerivationFunc AlgorithmIdentifier {{PBMAC1-KDFs}},
//!     messageAuthScheme AlgorithmIdentifier {{PBMAC1-MACs}} }
//! ```

use std::io::{self, Read, Write};
use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{Asn1Reader, Asn1Writer};

use tc_asn1::{
    Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged,
    EncodingOptions, Tagged, tag,
};
use tc_asn1_x509::alg::AlgorithmIdentifier;

/// The key derivation, such as PBKDF2, and the MAC, such as HMAC-SHA256.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Pbmac1Params {
    key_derivation_func: AlgorithmIdentifier,
    message_auth_scheme: AlgorithmIdentifier,
}

impl Pbmac1Params {
    /// The key derivation and the MAC scheme.
    /// Variable time: branches only on the encoding structure.
    pub fn new(
        key_derivation_func: AlgorithmIdentifier,
        message_auth_scheme: AlgorithmIdentifier,
    ) -> Self {
        Self {
            key_derivation_func,
            message_auth_scheme,
        }
    }

    /// Returns the key derivation and its parameters.
    /// Variable time: branches only on the encoding structure.
    pub fn key_derivation_func(&self) -> &AlgorithmIdentifier {
        &self.key_derivation_func
    }

    /// Returns the MAC scheme.
    /// Variable time: branches only on the encoding structure.
    pub fn message_auth_scheme(&self) -> &AlgorithmIdentifier {
        &self.message_auth_scheme
    }
}

impl DecodeContent for Pbmac1Params {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let key_derivation_func = fields.field(context)?;
        let message_auth_scheme = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            key_derivation_func,
            message_auth_scheme,
        };
        Ok(value)
    }
}

impl DecodeInner for Pbmac1Params {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Pbmac1Params {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.key_derivation_func.encoded_len(rules) + self.message_auth_scheme.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.key_derivation_func.encode_to_writer(rules, out)?;
        self.message_auth_scheme.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for Pbmac1Params {}

impl Tagged for Pbmac1Params {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Pbmac1Params {}

impl Encode for Pbmac1Params {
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
