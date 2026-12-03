//! RFC 5544 `Evidence`, what proves when time-stamped data existed.
//!
//! ```text
//! Evidence ::= CHOICE {
//!     tstEvidence    [0] TimeStampTokenEvidence,   -- see RFC 3161
//!     ersEvidence    [1] EvidenceRecord,           -- see RFC 4998
//!     otherEvidence  [2] OtherEvidence }
//! ```
//!
//! The module uses IMPLICIT tags. Evidence records (RFC 4998) and other
//! evidence are kept as the octets they were read with.
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::{
    Asn1Any, Asn1Error, Asn1Reader, Asn1Writer, Decode, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Implicit,
};

use crate::tsd::TimeStampTokenEvidence;

/// The evidence of time-stamped data.
///
/// A CHOICE has no tag of its own, so this type does not implement `Tagged`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Evidence {
    /// `[0]`, RFC 3161 time-stamp tokens.
    Tst(TimeStampTokenEvidence),
    /// `[1]`, an RFC 4998 evidence record, kept whole with its tag.
    Ers(Asn1Any),
    /// `[2]`, other evidence, kept whole with its tag.
    Other(Asn1Any),
}

impl From<TimeStampTokenEvidence> for Evidence {
    /// Variable time: branches only on the encoding structure.
    fn from(value: TimeStampTokenEvidence) -> Self {
        Self::Tst(value)
    }
}

impl DecodeInner for Evidence {
    /// The identifier picks the alternative; any other is `UnexpectedTag`.
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let value = match reader.tag() {
            [0xa0] => Self::Tst(reader.decode_contents::<TimeStampTokenEvidence>(context)?),
            [0xa1] => Self::Ers(DecodeInner::decode_inner_from_reader(reader, context)?),
            [0xa2] => Self::Other(DecodeInner::decode_inner_from_reader(reader, context)?),
            _ => return Err(Asn1Error::UnexpectedTag.into()),
        };
        Ok(value)
    }
}

impl Decode for Evidence {}

impl EncodeContent for Evidence {
    /// The contents under the alternative's identifier.
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Tst(inner) => inner.content_len(rules),
            Self::Ers(inner) | Self::Other(inner) => inner.content_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Tst(inner) => inner.encode_content_to_writer(rules, out),
            Self::Ers(inner) | Self::Other(inner) => inner.encode_content_to_writer(rules, out),
        }
    }
}

impl EncodeTagged for Evidence {}

impl Encode for Evidence {
    /// The kept alternatives are written back as read.
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        match self {
            Self::Tst(inner) => Implicit::new(&[0xa0], inner).encoded_len(rules),
            Self::Ers(inner) | Self::Other(inner) => inner.encoded_len(rules),
        }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        match self {
            Self::Tst(inner) => Implicit::new(&[0xa0], inner).encode_to_writer(rules, out),
            Self::Ers(inner) | Self::Other(inner) => inner.encode_to_writer(rules, out),
        }
    }
}
