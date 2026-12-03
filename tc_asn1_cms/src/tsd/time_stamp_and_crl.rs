//! RFC 5544 `TimeStampAndCRL`, one time stamp and the CRL that shows its
//! authority's certificate was valid.
//!
//! ```text
//! TimeStampAndCRL ::= SEQUENCE {
//!     timeStamp   TimeStampToken,          -- according to RFC 3161
//!     crl         CertificateList OPTIONAL -- according to RFC 5280 }
//! TimeStampToken ::= ContentInfo
//! ```
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x509::crl::CertificateList;

use crate::content::ContentInfo;

/// A time-stamp token, a signed-data `ContentInfo`, with an optional CRL.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct TimeStampAndCrl {
    time_stamp: ContentInfo,
    crl: Option<CertificateList>,
}

impl TimeStampAndCrl {
    /// A time-stamp token without a CRL.
    /// Variable time: branches only on the encoding structure.
    pub fn new(time_stamp: ContentInfo) -> Self {
        Self {
            time_stamp,
            crl: None,
        }
    }

    /// Adds the CRL that covers the time-stamp authority.
    /// Variable time: branches only on the encoding structure.
    pub fn with_crl(mut self, crl: CertificateList) -> Self {
        self.crl = Some(crl);
        self
    }

    /// Returns the time-stamp token.
    /// Variable time: branches only on the encoding structure.
    pub fn time_stamp(&self) -> &ContentInfo {
        &self.time_stamp
    }

    /// Returns the CRL, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn crl(&self) -> Option<&CertificateList> {
        self.crl.as_ref()
    }
}

impl DecodeContent for TimeStampAndCrl {
    const CONSTRUCTED: bool = true;

    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let time_stamp = fields.field(context)?;
        let crl = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self { time_stamp, crl };
        Ok(value)
    }
}

impl DecodeInner for TimeStampAndCrl {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for TimeStampAndCrl {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.time_stamp.encoded_len(rules) + self.crl.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.time_stamp.encode_to_writer(rules, out)?;
        if let Some(v) = &self.crl {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for TimeStampAndCrl {}

impl Tagged for TimeStampAndCrl {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for TimeStampAndCrl {}

impl Encode for TimeStampAndCrl {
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
