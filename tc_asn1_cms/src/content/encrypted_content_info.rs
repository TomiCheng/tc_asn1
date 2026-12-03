//! RFC 5652 §6.1 `EncryptedContentInfo`, the encrypted content of enveloped,
//! encrypted and authenticated-enveloped data.
//!
//! ```text
//! EncryptedContentInfo ::= SEQUENCE {
//!     contentType ContentType,
//!     contentEncryptionAlgorithm ContentEncryptionAlgorithmIdentifier,
//!     encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL }
//! EncryptedContent ::= OCTET STRING
//! ```
//!
//! Streaming encoders write `encryptedContent` in the constructed BER form,
//! `A0` with OCTET STRING segments inside. It is accepted under BER and joined
//! into one string, and written back in the primitive form `80`.
use std::io::{self, Read, Write};

use crate::octet_string::Octets;
use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1OctetString, Asn1Oid, Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner,
    DecodingContext, Encode, EncodeContent, EncodeTagged, EncodingOptions, Implicit, Tagged, tag,
};
use tc_asn1_x509::alg::AlgorithmIdentifier;

/// The type of the content, how it was encrypted, and the ciphertext, which is
/// absent when it travels separately.
///
/// ```
/// use tc_asn1::{Asn1OctetString, Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_cms::content::{ContentType, EncryptedContentInfo};
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// let aes128_cbc = AlgorithmIdentifier::with_parameters(
///     "2.16.840.1.101.3.4.1.2".parse()?,
///     Asn1OctetString::new(&[0; 16]),
/// );
/// let info = EncryptedContentInfo::new(ContentType::DATA.oid(), aes128_cbc)
///     .with_encrypted_content(Asn1OctetString::new(&[0xc1; 32]));
/// let der = info.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(EncryptedContentInfo::decode_der(&der, &DecodingOptions::default())?.1, info);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct EncryptedContentInfo {
    content_type: Asn1Oid,
    content_encryption_algorithm: AlgorithmIdentifier,
    encrypted_content: Option<Asn1OctetString>,
}

impl EncryptedContentInfo {
    /// The content type and encryption algorithm, without the ciphertext.
    /// Variable time: branches only on the encoding structure.
    pub fn new(content_type: Asn1Oid, content_encryption_algorithm: AlgorithmIdentifier) -> Self {
        Self {
            content_type,
            content_encryption_algorithm,
            encrypted_content: None,
        }
    }

    /// Adds the ciphertext.
    /// Variable time: branches only on the encoding structure.
    pub fn with_encrypted_content(mut self, encrypted_content: Asn1OctetString) -> Self {
        self.encrypted_content = Some(encrypted_content);
        self
    }

    /// Returns the type of the content before encryption.
    /// Variable time: branches only on the encoding structure.
    pub fn content_type(&self) -> &Asn1Oid {
        &self.content_type
    }

    /// Returns the content-encryption algorithm and its parameters.
    /// Variable time: branches only on the encoding structure.
    pub fn content_encryption_algorithm(&self) -> &AlgorithmIdentifier {
        &self.content_encryption_algorithm
    }

    /// Returns the ciphertext, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn encrypted_content(&self) -> Option<&Asn1OctetString> {
        self.encrypted_content.as_ref()
    }
}

impl DecodeContent for EncryptedContentInfo {
    const CONSTRUCTED: bool = true;

    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let content_type = fields.field(context)?;
        let content_encryption_algorithm = fields.field(context)?;
        let encrypted_content = match fields.field_implicit_opt::<Octets>([0x80], context)? {
            Some(octets) => Some(octets),
            None => fields.field_implicit_opt::<Octets>([0xa0], context)?,
        }
        .map(Octets::into_inner);
        fields.finish()?;
        Ok(Self {
            content_type,
            content_encryption_algorithm,
            encrypted_content,
        })
    }
}

impl DecodeInner for EncryptedContentInfo {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for EncryptedContentInfo {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.content_type.encoded_len(rules)
            + self.content_encryption_algorithm.encoded_len(rules)
            + self
                .encrypted_content
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0x80], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.content_type.encode_to_writer(rules, out)?;
        self.content_encryption_algorithm
            .encode_to_writer(rules, out)?;
        if let Some(v) = &self.encrypted_content {
            Implicit::new(&[0x80], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for EncryptedContentInfo {}

impl Tagged for EncryptedContentInfo {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for EncryptedContentInfo {}

impl Encode for EncryptedContentInfo {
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

    use tc_asn1::{Asn1Error, Asn1OctetString, Decode, DecodingOptions, Encode, EncodingOptions};

    use super::EncryptedContentInfo;
    use crate::content::ContentType;
    use crate::fixtures::alg;

    fn head() -> Vec<u8> {
        let info =
            EncryptedContentInfo::new(ContentType::DATA.oid(), alg("2.16.840.1.101.3.4.1.2"));
        let wire = info.encode_to_vec(&EncodingOptions::DER).unwrap();
        wire[2..].to_vec()
    }

    fn sequence(body: &[u8]) -> Vec<u8> {
        [&[0x30, body.len() as u8][..], body].concat()
    }

    #[test]
    fn the_ciphertext_is_a_primitive_implicit_zero_and_may_be_absent() {
        let detached =
            EncryptedContentInfo::new(ContentType::DATA.oid(), alg("2.16.840.1.101.3.4.1.2"));
        let with = detached
            .clone()
            .with_encrypted_content(Asn1OctetString::new(&[1, 2, 3]));
        let wire = with.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(wire[wire.len() - 5..], [0x80, 0x03, 1, 2, 3]);
        for value in [detached, with] {
            let wire = value.encode_to_vec(&EncodingOptions::DER).unwrap();
            assert_eq!(
                EncryptedContentInfo::decode_der(&wire, &DecodingOptions::default())
                    .unwrap()
                    .1,
                value
            );
        }
    }

    #[test]
    fn constructed_ber_ciphertext_segments_are_joined_but_rejected_under_der() {
        let wire = sequence(
            &[
                head(),
                // A0 80 | 04 02 01 02 | 24 80 04 01 03 00 00 | 00 00
                Vec::from([
                    0xa0, 0x80, 0x04, 0x02, 1, 2, 0x24, 0x80, 0x04, 0x01, 3, 0, 0, 0, 0,
                ]),
            ]
            .concat(),
        );
        let value = EncryptedContentInfo::decode(&wire, &DecodingOptions::default())
            .unwrap()
            .1;
        assert_eq!(value.encrypted_content().unwrap().as_bytes(), [1, 2, 3]);
        let der = value.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(der[der.len() - 5..], [0x80, 0x03, 1, 2, 3]);
        assert_eq!(
            crate::test_util::failure(EncryptedContentInfo::decode_der(
                &wire,
                &DecodingOptions::default()
            )),
            Err(crate::test_util::Failure::Asn1(Asn1Error::NotDer))
        );
    }

    #[test]
    fn segments_that_are_not_octet_strings_and_trailing_fields_are_rejected() {
        let bad_segment = sequence(&[head(), Vec::from([0xa0, 0x03, 0x02, 0x01, 0x01])].concat());
        assert_eq!(
            crate::test_util::failure(EncryptedContentInfo::decode(
                &bad_segment,
                &DecodingOptions::default()
            )),
            Err(crate::test_util::Failure::Asn1(Asn1Error::UnexpectedTag))
        );
        let trailing = sequence(&[head(), Vec::from([0x81, 0x01, 0x01])].concat());
        assert_eq!(
            crate::test_util::failure(EncryptedContentInfo::decode_der(
                &trailing,
                &DecodingOptions::default()
            )),
            Err(crate::test_util::Failure::Kind(
                std::io::ErrorKind::InvalidData
            ))
        );
    }
}
