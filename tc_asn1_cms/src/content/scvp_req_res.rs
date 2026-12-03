//! RFC 5940 `SCVPReqRes`, an SCVP request and response carried as revocation
//! information of type [`OtherRevocationInfoFormat::SCVP`].
//!
//! ```text
//! SCVPReqRes ::= SEQUENCE {
//!     request  [0] EXPLICIT ContentInfo OPTIONAL,
//!     response     ContentInfo }
//! ```
//!
//! [`OtherRevocationInfoFormat::SCVP`]: crate::content::OtherRevocationInfoFormat::SCVP
use std::io::{self, Read, Write};

use crate::content::ContentInfo;
use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};

/// An SCVP response and, optionally, the request it answers.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ScvpReqRes {
    request: Option<ContentInfo>,
    response: ContentInfo,
}

impl ScvpReqRes {
    /// A response without its request.
    /// Variable time: branches only on the encoding structure.
    pub fn new(response: ContentInfo) -> Self {
        Self {
            request: None,
            response,
        }
    }

    /// Adds the request the response answers.
    /// Variable time: branches only on the encoding structure.
    pub fn with_request(mut self, request: ContentInfo) -> Self {
        self.request = Some(request);
        self
    }

    /// Returns the request, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn request(&self) -> Option<&ContentInfo> {
        self.request.as_ref()
    }

    /// Returns the response.
    /// Variable time: branches only on the encoding structure.
    pub fn response(&self) -> &ContentInfo {
        &self.response
    }
}

impl DecodeContent for ScvpReqRes {
    const CONSTRUCTED: bool = true;

    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let request = fields.field_explicit_opt::<ContentInfo>([0xa0], context)?;
        let response = fields.field(context)?;
        fields.finish()?;
        let value = Self { request, response };
        Ok(value)
    }
}

impl DecodeInner for ScvpReqRes {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for ScvpReqRes {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.request
            .as_ref()
            .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
            + self.response.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.request {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        self.response.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for ScvpReqRes {}

impl Tagged for ScvpReqRes {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for ScvpReqRes {}

impl Encode for ScvpReqRes {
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

#[cfg(test)]
mod tests {
    use tc_asn1::{Decode, DecodingOptions, Encode, EncodingOptions};

    use super::ScvpReqRes;
    use crate::content::{ContentInfo, ContentType};

    #[test]
    fn the_request_is_explicitly_tagged_before_the_response() {
        let response = || ContentInfo::new(ContentType::SIGNED_DATA.oid());
        let bare = ScvpReqRes::new(response());
        let with_request = ScvpReqRes::new(response()).with_request(response());
        let wire = with_request.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(wire[2], 0xa0);
        for value in [bare, with_request] {
            let wire = value.encode_to_vec(&EncodingOptions::DER).unwrap();
            assert_eq!(
                ScvpReqRes::decode_der(&wire, &DecodingOptions::default())
                    .unwrap()
                    .1,
                value
            );
        }
    }
}
