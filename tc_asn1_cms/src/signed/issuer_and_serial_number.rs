//! RFC 5652 §10.2.4 `IssuerAndSerialNumber`, which names a certificate by its
//! issuer and serial number.
//!
//! ```text
//! IssuerAndSerialNumber ::= SEQUENCE {
//!     issuer Name,
//!     serialNumber CertificateSerialNumber }
//! CertificateSerialNumber ::= INTEGER
//! ```
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1Integer, Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext,
    Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x500::Name;
use tc_asn1_x509::cert::Certificate;

/// A certificate named by its issuer and serial number.
///
/// ```
/// use tc_asn1::{Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_cms::signed::IssuerAndSerialNumber;
///
/// let id = IssuerAndSerialNumber::new("CN=Example CA".parse()?, 4660.into());
/// let der = id.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(IssuerAndSerialNumber::decode_der(&der, &DecodingOptions::default())?.1, id);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct IssuerAndSerialNumber {
    issuer: Name,
    serial_number: Asn1Integer,
}

impl IssuerAndSerialNumber {
    /// Stores the issuer and serial number without checking them.
    /// Variable time: branches only on the encoding structure.
    pub fn new(issuer: Name, serial_number: Asn1Integer) -> Self {
        Self {
            issuer,
            serial_number,
        }
    }

    /// Copies the issuer and serial number of `certificate`.
    /// Variable time: branches only on the encoding structure.
    pub fn of(certificate: &Certificate) -> Self {
        Self::new(
            certificate.issuer().clone(),
            certificate.serial_number().clone(),
        )
    }

    /// Returns the issuer.
    /// Variable time: branches only on the encoding structure.
    pub fn issuer(&self) -> &Name {
        &self.issuer
    }

    /// Returns the serial number.
    /// Variable time: branches only on the encoding structure.
    pub fn serial_number(&self) -> &Asn1Integer {
        &self.serial_number
    }
}

impl DecodeContent for IssuerAndSerialNumber {
    const CONSTRUCTED: bool = true;

    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let issuer = fields.field(context)?;
        let serial_number = fields.field(context)?;
        fields.finish()?;
        Ok(Self::new(issuer, serial_number))
    }
}

impl DecodeInner for IssuerAndSerialNumber {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for IssuerAndSerialNumber {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.issuer.encoded_len(rules) + self.serial_number.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.issuer.encode_to_writer(rules, out)?;
        self.serial_number.encode_to_writer(rules, out)
    }
}

impl Decode for IssuerAndSerialNumber {}

impl Tagged for IssuerAndSerialNumber {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for IssuerAndSerialNumber {}

impl Encode for IssuerAndSerialNumber {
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

    use tc_asn1::{Asn1Error, Decode, DecodingOptions, Encode, EncodingOptions};
    use tc_asn1_x509::cert::Certificate;

    use super::IssuerAndSerialNumber;

    const RFC_8410: &[u8] = include_bytes!("../../tests/data/rfc8410.der");

    #[test]
    fn a_certificate_is_named_by_its_issuer_and_serial_number() {
        let certificate = Certificate::decode(RFC_8410, &DecodingOptions::default())
            .unwrap()
            .1;
        let id = IssuerAndSerialNumber::of(&certificate);
        assert_eq!(id.issuer().to_string(), "CN=IETF Test Demo");
        assert_eq!(id.serial_number(), certificate.serial_number());
        let der = id.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(
            IssuerAndSerialNumber::decode_der(&der, &DecodingOptions::default())
                .unwrap()
                .1,
            id
        );
    }

    #[test]
    fn a_missing_serial_number_or_swapped_fields_are_rejected() {
        for (wire, error) in [
            (
                &b"\x30\x02\x30\x00"[..],
                crate::test_util::Failure::Kind(std::io::ErrorKind::UnexpectedEof),
            ),
            (
                &b"\x30\x05\x02\x01\x01\x30\x00"[..],
                crate::test_util::Failure::Asn1(Asn1Error::UnexpectedTag),
            ),
        ] {
            assert_eq!(
                crate::test_util::failure(IssuerAndSerialNumber::decode_der(
                    wire,
                    &DecodingOptions::default()
                )),
                Err(error)
            );
        }
    }
}
