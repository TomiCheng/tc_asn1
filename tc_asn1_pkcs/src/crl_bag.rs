//! RFC 7292 4.2.4 `CRLBag`, a CRL in a PKCS #12 safe bag.
//!
//! ```text
//! CRLBag ::= SEQUENCE {
//!     crlId    BAG-TYPE.&id ({CRLTypes}),
//!     crlValue [0] EXPLICIT BAG-TYPE.&Type ({CRLTypes}{@crlId}) }
//! ```

use std::io::{self, Read, Write};
use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{Asn1Reader, Asn1Writer};

use tc_asn1::{
    Asn1Any, Asn1Oid, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};

/// The CRL type and the CRL, kept as the octets it was read with: an
/// X.509 CRL is an OCTET STRING holding its DER.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CrlBag {
    crl_id: Asn1Oid,
    crl_value: Asn1Any,
}

impl CrlBag {
    /// The CRL type and the CRL.
    /// Variable time: branches only on the encoding structure.
    pub fn new(crl_id: Asn1Oid, crl_value: Asn1Any) -> Self {
        Self { crl_id, crl_value }
    }

    /// Returns the CRL type, such as `x509CRL`.
    /// Variable time: branches only on the encoding structure.
    pub fn crl_id(&self) -> &Asn1Oid {
        &self.crl_id
    }

    /// Returns the CRL.
    /// Variable time: branches only on the encoding structure.
    pub fn crl_value(&self) -> &Asn1Any {
        &self.crl_value
    }
}

impl DecodeContent for CrlBag {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let crl_id = fields.field(context)?;
        let crl_value = fields.field_explicit::<Asn1Any>([0xa0], context)?;
        fields.finish()?;
        let value = Self { crl_id, crl_value };
        Ok(value)
    }
}

impl DecodeInner for CrlBag {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CrlBag {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.crl_id.encoded_len(rules) + Explicit::new(&[0xa0], &self.crl_value).encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.crl_id.encode_to_writer(rules, out)?;
        Explicit::new(&[0xa0], &self.crl_value).encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for CrlBag {}

impl Tagged for CrlBag {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CrlBag {}

impl Encode for CrlBag {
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
