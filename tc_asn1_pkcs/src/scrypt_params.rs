//! RFC 7914 §7 `scrypt-params`, scrypt as a PBES2 key derivation, Bouncy Castle's
//! `Asn1.Misc.ScryptParams`.
//!
//! ```text
//! scrypt-params ::= SEQUENCE {
//!     salt                     OCTET STRING,
//!     costParameter            INTEGER (1..MAX),
//!     blockSize                INTEGER (1..MAX),
//!     parallelizationParameter INTEGER (1..MAX),
//!     keyLength                INTEGER (1..MAX) OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{Asn1Reader, Asn1Writer};

use tc_asn1::{
    Asn1Integer, Asn1OctetString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

/// A salt, the cost N, the block size r, the parallelization p and an optional
/// key length in octets, unchecked as in Bouncy Castle.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ScryptParams {
    salt: Asn1OctetString,
    cost_parameter: Asn1Integer,
    block_size: Asn1Integer,
    parallelization_parameter: Asn1Integer,
    key_length: Option<Asn1Integer>,
}

impl ScryptParams {
    /// The salt and the three cost parameters, without a key length.
    /// Variable time: branches only on the encoding structure.
    pub fn new(
        salt: Asn1OctetString,
        cost_parameter: Asn1Integer,
        block_size: Asn1Integer,
        parallelization_parameter: Asn1Integer,
    ) -> Self {
        Self {
            salt,
            cost_parameter,
            block_size,
            parallelization_parameter,
            key_length: None,
        }
    }

    /// Adds the key length in octets.
    /// Variable time: branches only on the encoding structure.
    pub fn with_key_length(mut self, key_length: Asn1Integer) -> Self {
        self.key_length = Some(key_length);
        self
    }

    /// Returns the salt.
    /// Variable time: branches only on the encoding structure.
    pub fn salt(&self) -> &Asn1OctetString {
        &self.salt
    }

    /// Returns the cost N.
    /// Variable time: branches only on the encoding structure.
    pub fn cost_parameter(&self) -> &Asn1Integer {
        &self.cost_parameter
    }

    /// Returns the block size r.
    /// Variable time: branches only on the encoding structure.
    pub fn block_size(&self) -> &Asn1Integer {
        &self.block_size
    }

    /// Returns the parallelization p.
    /// Variable time: branches only on the encoding structure.
    pub fn parallelization_parameter(&self) -> &Asn1Integer {
        &self.parallelization_parameter
    }

    /// Returns the key length in octets, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn key_length(&self) -> Option<&Asn1Integer> {
        self.key_length.as_ref()
    }
}

impl DecodeContent for ScryptParams {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let salt = fields.field(context)?;
        let cost_parameter = fields.field(context)?;
        let block_size = fields.field(context)?;
        let parallelization_parameter = fields.field(context)?;
        let key_length = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            salt,
            cost_parameter,
            block_size,
            parallelization_parameter,
            key_length,
        };
        Ok(value)
    }
}

impl DecodeInner for ScryptParams {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for ScryptParams {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.salt.encoded_len(rules)
            + self.cost_parameter.encoded_len(rules)
            + self.block_size.encoded_len(rules)
            + self.parallelization_parameter.encoded_len(rules)
            + self.key_length.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.salt.encode_to_writer(rules, out)?;
        self.cost_parameter.encode_to_writer(rules, out)?;
        self.block_size.encode_to_writer(rules, out)?;
        self.parallelization_parameter
            .encode_to_writer(rules, out)?;
        if let Some(v) = &self.key_length {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for ScryptParams {}

impl Tagged for ScryptParams {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for ScryptParams {}

impl Encode for ScryptParams {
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
