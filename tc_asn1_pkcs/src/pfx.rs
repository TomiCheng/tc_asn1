//! RFC 7292 §4 `PFX`, the outer structure of a PKCS #12 file.
//!
//! ```text
//! PFX ::= SEQUENCE {
//!     version  INTEGER {v3(3)}(v3,...),
//!     authSafe ContentInfo,
//!     macData  MacData OPTIONAL }
//! ```
//!
//! As in Bouncy Castle, a version other than 3 is rejected.

use std::io::{self, Read, Write};
use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{Asn1Reader, Asn1Writer};

use tc_asn1::{
    Asn1Error, Asn1Integer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_cms::content::ContentInfo;

use crate::MacData;

/// The authenticated safe, data or signed data holding an `AuthenticatedSafe`,
/// and the MAC over it in password integrity mode.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Pfx {
    version: Option<Asn1Integer>,
    auth_safe: ContentInfo,
    mac_data: Option<MacData>,
}

impl Pfx {
    /// The authenticated safe, without a MAC, as in public-key integrity mode.
    /// Variable time: branches only on the encoding structure.
    pub fn new(auth_safe: ContentInfo) -> Self {
        Self {
            version: None,
            auth_safe,
            mac_data: None,
        }
    }

    /// Adds the MAC data of password integrity mode.
    /// Variable time: branches only on the encoding structure.
    pub fn with_mac_data(mut self, mac_data: MacData) -> Self {
        self.mac_data = Some(mac_data);
        self
    }

    /// Returns the decoded version, or the one RFC 7292 calls for.
    /// Variable time: branches only on the encoding structure.
    pub fn version(&self) -> Asn1Integer {
        self.version
            .clone()
            .unwrap_or_else(|| self.derived_version())
    }

    /// Always 3.
    fn derived_version(&self) -> Asn1Integer {
        3.into()
    }

    /// Returns the authenticated safe.
    /// Variable time: branches only on the encoding structure.
    pub fn auth_safe(&self) -> &ContentInfo {
        &self.auth_safe
    }

    /// Returns the MAC data, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn mac_data(&self) -> Option<&MacData> {
        self.mac_data.as_ref()
    }
}

impl DecodeContent for Pfx {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let version: Asn1Integer = fields.field(context)?;
        let auth_safe = fields.field(context)?;
        let mac_data = fields.field_opt(context)?;
        fields.finish()?;
        if version != Asn1Integer::from(3) {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self {
            version: None,
            auth_safe,
            mac_data,
        })
    }
}

impl DecodeInner for Pfx {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for Pfx {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.version().encoded_len(rules)
            + self.auth_safe.encoded_len(rules)
            + self.mac_data.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.version().encode_to_writer(rules, out)?;
        self.auth_safe.encode_to_writer(rules, out)?;
        if let Some(v) = &self.mac_data {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for Pfx {}

impl Tagged for Pfx {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for Pfx {}

impl Encode for Pfx {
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
