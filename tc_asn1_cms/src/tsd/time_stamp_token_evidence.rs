//! RFC 5544 `TimeStampTokenEvidence`, the time-stamp chain of time-stamped data.
//!
//! ```text
//! TimeStampTokenEvidence ::= SEQUENCE SIZE(1..MAX) OF TimeStampAndCRL
//! ```

use std::io::{self, Read, Write};

use tc_asn1::{
    Asn1Error, Asn1Reader, Asn1SequenceOf, Asn1Writer, Decode, DecodeContent, DecodeInner,
    DecodingContext, Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::tsd::TimeStampAndCrl;

/// One or more time stamps, each with an optional CRL; an empty list is
/// `MalformedValue`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct TimeStampTokenEvidence {
    tokens: Asn1SequenceOf<TimeStampAndCrl>,
}

impl TimeStampTokenEvidence {
    /// Rejects an empty list with `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    pub fn new(tokens: Vec<TimeStampAndCrl>) -> io::Result<Self> {
        if tokens.is_empty() {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self {
            tokens: Asn1SequenceOf::new(tokens),
        })
    }

    /// Returns the time stamps, oldest first.
    /// Variable time: branches only on the encoding structure.
    pub fn tokens(&self) -> &[TimeStampAndCrl] {
        self.tokens.elements()
    }
}

impl DecodeContent for TimeStampTokenEvidence {
    const CONSTRUCTED: bool = true;

    /// The elements, as under `30` on its own or `A0` in `Evidence`.
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let tokens =
            Asn1SequenceOf::<TimeStampAndCrl>::decode_content_from_reader(reader, context)?;
        Self::new(tokens.into_elements())
    }
}

impl DecodeInner for TimeStampTokenEvidence {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let tokens = Asn1SequenceOf::<TimeStampAndCrl>::decode_inner_from_reader(reader, context)?;
        Self::new(tokens.into_elements())
    }
}

impl EncodeContent for TimeStampTokenEvidence {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.tokens.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.tokens.encode_content_to_writer(rules, out)
    }
}

impl Decode for TimeStampTokenEvidence {}

impl Tagged for TimeStampTokenEvidence {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for TimeStampTokenEvidence {}

impl Encode for TimeStampTokenEvidence {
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
