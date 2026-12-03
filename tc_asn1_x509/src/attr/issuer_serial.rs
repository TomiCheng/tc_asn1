//! RFC 5755 §4.1 issuer names, serial number and optional issuer identifier.
//!
//! ```text
//! IssuerSerial ::= SEQUENCE {
//!     issuer    GeneralNames,
//!     serial    CertificateSerialNumber,
//!     issuerUID UniqueIdentifier OPTIONAL }
//! ```
//!
//! Serial numbers and issuer identifiers are retained without profile checks.
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1BitString, Asn1Integer, Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner,
    DecodingContext, Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::name::GeneralNames;

/// Identifies a certificate by its issuer and serial number.
///
/// ```
/// use tc_asn1_x509::{attr::IssuerSerial, name::{GeneralName, GeneralNames}};
///
/// let issuer = GeneralNames::new(vec![GeneralName::DirectoryName("CN=CA".parse()?)])?;
/// let reference = IssuerSerial::new(issuer, 42.into());
/// assert_eq!(reference.serial(), &42.into());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct IssuerSerial {
    issuer: GeneralNames,
    serial: Asn1Integer,
    issuer_uid: Option<Asn1BitString>,
}

impl IssuerSerial {
    /// Creates a certificate reference without an issuer unique identifier.
    pub fn new(issuer: GeneralNames, serial: Asn1Integer) -> Self {
        Self {
            issuer,
            serial,
            issuer_uid: None,
        }
    }

    /// Sets the issuer unique identifier without interpreting its bits.
    pub fn with_issuer_uid(mut self, issuer_uid: Asn1BitString) -> Self {
        self.issuer_uid = Some(issuer_uid);
        self
    }

    /// Returns the issuer names in wire order.
    pub fn issuer(&self) -> &GeneralNames {
        &self.issuer
    }

    /// Returns the full, arbitrary-precision serial number.
    pub fn serial(&self) -> &Asn1Integer {
        &self.serial
    }

    /// Returns the optional issuer unique identifier.
    pub fn issuer_uid(&self) -> Option<&Asn1BitString> {
        self.issuer_uid.as_ref()
    }
}

impl DecodeContent for IssuerSerial {
    const CONSTRUCTED: bool = true;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let issuer = fields.field(context)?;
        let serial = fields.field(context)?;
        let issuer_uid = fields.field_opt(context)?;
        fields.finish()?;
        Ok(Self {
            issuer,
            serial,
            issuer_uid,
        })
    }
}

impl DecodeInner for IssuerSerial {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for IssuerSerial {
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.issuer.encoded_len(rules)
            + self.serial.encoded_len(rules)
            + self.issuer_uid.as_ref().map_or(0, |v| v.encoded_len(rules))
    }

    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.issuer.encode_to_writer(rules, out)?;
        self.serial.encode_to_writer(rules, out)?;
        if let Some(value) = &self.issuer_uid {
            value.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for IssuerSerial {}

impl Tagged for IssuerSerial {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for IssuerSerial {}

impl Encode for IssuerSerial {
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        self.encoded_len_tagged(Self::TAG, rules)
    }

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
    use std::io::ErrorKind;

    use crate::test_util::{Failure, failure};

    use tc_asn1::{Asn1BitString, Asn1Error, Decode, DecodingOptions, Encode, EncodingOptions};

    use super::IssuerSerial;
    use crate::name::{GeneralName, GeneralNames};

    #[test]
    fn issuer_names_and_serial_have_no_extra_context_wrappers() {
        let value = IssuerSerial::new(
            GeneralNames::new(vec![GeneralName::dns_name("a").unwrap()]).unwrap(),
            42.into(),
        );
        let wire = b"\x30\x08\x30\x03\x82\x01a\x02\x01\x2a";
        assert_eq!(value.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
        assert_eq!(
            IssuerSerial::decode_der(wire, &DecodingOptions::default())
                .unwrap()
                .1,
            value
        );
    }

    #[test]
    fn issuer_identifiers_and_serials_larger_than_u32_round_trip() {
        let value = IssuerSerial::new(
            GeneralNames::new(vec![GeneralName::dns_name("a").unwrap()]).unwrap(),
            (1u64 << 40).into(),
        )
        .with_issuer_uid(Asn1BitString::from_bytes(&[0xab]));
        let wire = value.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(
            IssuerSerial::decode_der(&wire, &DecodingOptions::default())
                .unwrap()
                .1,
            value
        );
    }

    #[test]
    fn absent_serials_wrong_issuer_tags_and_extra_fields_are_rejected() {
        for (wire, error) in [
            (
                &b"\x30\x05\x30\x03\x82\x01a"[..],
                Failure::Kind(ErrorKind::UnexpectedEof),
            ),
            (
                &b"\x30\x02\x05\x00"[..],
                Failure::Asn1(Asn1Error::UnexpectedTag),
            ),
            (
                &b"\x30\x0a\x30\x03\x82\x01a\x02\x01\x01\x05\x00"[..],
                Failure::Kind(ErrorKind::InvalidData),
            ),
        ] {
            assert_eq!(
                failure(IssuerSerial::decode_der(wire, &DecodingOptions::default())),
                Err(error)
            );
        }
    }
}
