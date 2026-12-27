//! PKCS #3 `DHParameter`, the Diffie-Hellman group of the PKCS #3 key-agreement
//! algorithm.
//!
//! ```text
//! DHParameter ::= SEQUENCE {
//!     prime              INTEGER, -- p
//!     base               INTEGER, -- g
//!     privateValueLength INTEGER OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{Asn1Reader, Asn1Writer};

use tc_asn1::{
    Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};

/// A prime, a base and an optional private-value length in bits.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct DhParameter {
    p: Asn1Integer,
    g: Asn1Integer,
    l: Option<Asn1Integer>,
}

impl DhParameter {
    /// The prime and base, without a private-value length.
    /// Variable time: branches only on the encoding structure.
    pub fn new(p: Asn1Integer, g: Asn1Integer) -> Self {
        Self { p, g, l: None }
    }

    /// Adds the private-value length in bits.
    /// Variable time: branches only on the encoding structure.
    pub fn with_l(mut self, l: Asn1Integer) -> Self {
        self.l = Some(l);
        self
    }

    /// Returns the prime p.
    /// Variable time: branches only on the encoding structure.
    pub fn p(&self) -> &Asn1Integer {
        &self.p
    }

    /// Returns the base g.
    /// Variable time: branches only on the encoding structure.
    pub fn g(&self) -> &Asn1Integer {
        &self.g
    }

    /// Returns the private-value length in bits, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn l(&self) -> Option<&Asn1Integer> {
        self.l.as_ref()
    }
}

impl DecodeContent for DhParameter {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let p = fields.field(context)?;
        let g = fields.field(context)?;
        let l = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self { p, g, l };
        Ok(value)
    }
}

impl DecodeInner for DhParameter {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for DhParameter {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.p.encoded_len(rules)
            + self.g.encoded_len(rules)
            + self.l.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.p.encode_to_writer(rules, out)?;
        self.g.encode_to_writer(rules, out)?;
        if let Some(v) = &self.l {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for DhParameter {}

impl Tagged for DhParameter {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for DhParameter {}

impl Encode for DhParameter {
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
