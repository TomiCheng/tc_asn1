//! RFC 7292 4.2.3 `CertBag`, a certificate in a PKCS #12 safe bag.
//!
//! ```text
//! CertBag ::= SEQUENCE {
//!     certId    BAG-TYPE.&id ({CertTypes}),
//!     certValue [0] EXPLICIT BAG-TYPE.&Type ({CertTypes}{@certId}) }
//! ```

use std::io::{self, Read, Write};
use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{Asn1Reader, Asn1Writer};

use tc_asn1::{
    Asn1Any, Asn1Oid, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};

/// The certificate type and the certificate, kept as the octets it was read with: an
/// X.509 certificate is an OCTET STRING holding its DER.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CertBag {
    cert_id: Asn1Oid,
    cert_value: Asn1Any,
}

impl CertBag {
    /// The certificate type and the certificate.
    /// Variable time: branches only on the encoding structure.
    pub fn new(cert_id: Asn1Oid, cert_value: Asn1Any) -> Self {
        Self {
            cert_id,
            cert_value,
        }
    }

    /// Returns the certificate type, such as `x509Certificate`.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_id(&self) -> &Asn1Oid {
        &self.cert_id
    }

    /// Returns the certificate.
    /// Variable time: branches only on the encoding structure.
    pub fn cert_value(&self) -> &Asn1Any {
        &self.cert_value
    }
}

impl DecodeContent for CertBag {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let cert_id = fields.field(context)?;
        let cert_value = fields.field_explicit::<Asn1Any>([0xa0], context)?;
        fields.finish()?;
        let value = Self {
            cert_id,
            cert_value,
        };
        Ok(value)
    }
}

impl DecodeInner for CertBag {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CertBag {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.cert_id.encoded_len(rules)
            + Explicit::new(&[0xa0], &self.cert_value).encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.cert_id.encode_to_writer(rules, out)?;
        Explicit::new(&[0xa0], &self.cert_value).encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for CertBag {}

impl Tagged for CertBag {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CertBag {}

impl Encode for CertBag {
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
