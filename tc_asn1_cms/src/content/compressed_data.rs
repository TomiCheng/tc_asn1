//! RFC 3274 `CompressedData`.
//!
//! ```text
//! CompressedData ::= SEQUENCE {
//!     version CMSVersion,       -- Always set to 0
//!     compressionAlgorithm CompressionAlgorithmIdentifier,
//!     encapContentInfo EncapsulatedContentInfo }
//! ```
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1Integer, Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext,
    Encode, EncodeContent, EncodeTagged, EncodingOptions, NamedOid, Tagged, tag,
};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use crate::content::ContentInfo;

/// Compressed content.
///
/// The version is always 0; a decoded version that differs is kept.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CompressedData {
    version: Option<Asn1Integer>,
    compression_algorithm: AlgorithmIdentifier,
    encap_content_info: ContentInfo,
}

impl CompressedData {
    /// ZLIB compression (RFC 3274), `id-alg-zlibCompress`.
    pub const ZLIB_COMPRESS: NamedOid = NamedOid::new(
        &[
            0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x08,
        ],
        "1.2.840.113549.1.9.16.3.8",
        "id-alg-zlibCompress",
    );

    /// The compression algorithm and the compressed content.
    /// Variable time: branches only on the encoding structure.
    pub fn new(
        compression_algorithm: AlgorithmIdentifier,
        encap_content_info: ContentInfo,
    ) -> Self {
        Self {
            version: None,
            compression_algorithm,
            encap_content_info,
        }
    }

    /// Returns the decoded version, or the one RFC 3274 calls for.
    /// Variable time: branches only on the encoding structure.
    pub fn version(&self) -> Asn1Integer {
        self.version
            .clone()
            .unwrap_or_else(|| self.derived_version())
    }

    /// Always 0.
    fn derived_version(&self) -> Asn1Integer {
        0.into()
    }

    /// Returns the compression algorithm.
    /// Variable time: branches only on the encoding structure.
    pub fn compression_algorithm(&self) -> &AlgorithmIdentifier {
        &self.compression_algorithm
    }

    /// Returns the compressed content.
    /// Variable time: branches only on the encoding structure.
    pub fn encap_content_info(&self) -> &ContentInfo {
        &self.encap_content_info
    }
}

impl DecodeContent for CompressedData {
    const CONSTRUCTED: bool = true;

    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let version: Asn1Integer = fields.field(context)?;
        let compression_algorithm = fields.field(context)?;
        let encap_content_info = fields.field(context)?;
        fields.finish()?;
        let mut value = Self {
            version: None,
            compression_algorithm,
            encap_content_info,
        };
        if version != value.derived_version() {
            value.version = Some(version);
        }
        Ok(value)
    }
}

impl DecodeInner for CompressedData {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CompressedData {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.version().encoded_len(rules)
            + self.compression_algorithm.encoded_len(rules)
            + self.encap_content_info.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.version().encode_to_writer(rules, out)?;
        self.compression_algorithm.encode_to_writer(rules, out)?;
        self.encap_content_info.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for CompressedData {}

impl Tagged for CompressedData {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CompressedData {}

impl Encode for CompressedData {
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

    use tc_asn1::{Asn1Any, Asn1Oid, Decode, DecodingOptions, Encode, EncodingOptions, tag};
    use tc_asn1_x509::alg::AlgorithmIdentifier;

    use super::CompressedData;
    use crate::content::{ContentInfo, ContentType};

    #[test]
    fn zlib_compressed_data_is_version_zero_and_round_trips() {
        let zlib: Asn1Oid = CompressedData::ZLIB_COMPRESS.dotted().parse().unwrap();
        assert_eq!(CompressedData::ZLIB_COMPRESS.oid(), zlib);
        assert_eq!(zlib.to_string(), "1.2.840.113549.1.9.16.3.8");
        let value = CompressedData::new(
            AlgorithmIdentifier::new(zlib),
            ContentInfo::new(ContentType::DATA.oid()).with_content(Asn1Any::primitive(
                tag::OCTET_STRING,
                &[0x78, 0x9c, 3, 0, 0, 0, 0, 1],
            )),
        );
        assert_eq!(value.version(), 0.into());
        let wire = value.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(
            CompressedData::decode_der(&wire, &DecodingOptions::default())
                .unwrap()
                .1,
            value
        );
    }
}
