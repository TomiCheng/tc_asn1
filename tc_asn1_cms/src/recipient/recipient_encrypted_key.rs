//! RFC 5652 §6.2.2 `RecipientEncryptedKey`, one key-agreement recipient and the
//! content-encryption key wrapped for it.
//!
//! ```text
//! RecipientEncryptedKey ::= SEQUENCE {
//!     rid KeyAgreeRecipientIdentifier,
//!     encryptedKey EncryptedKey }
//! ```
use std::io::{self, Read, Write};

use crate::recipient::KeyAgreeRecipientIdentifier;
use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1OctetString, Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext,
    Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

/// A recipient of a key agreement and its wrapped key.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct RecipientEncryptedKey {
    rid: KeyAgreeRecipientIdentifier,
    encrypted_key: Asn1OctetString,
}

impl RecipientEncryptedKey {
    /// Stores the recipient identifier and the wrapped key.
    /// Variable time: branches only on the encoding structure.
    pub fn new(rid: KeyAgreeRecipientIdentifier, encrypted_key: Asn1OctetString) -> Self {
        Self { rid, encrypted_key }
    }

    /// Returns the recipient identifier.
    /// Variable time: branches only on the encoding structure.
    pub fn rid(&self) -> &KeyAgreeRecipientIdentifier {
        &self.rid
    }

    /// Returns the wrapped content-encryption key.
    /// Variable time: branches only on the encoding structure.
    pub fn encrypted_key(&self) -> &Asn1OctetString {
        &self.encrypted_key
    }
}

impl DecodeContent for RecipientEncryptedKey {
    const CONSTRUCTED: bool = true;

    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let rid = fields.field(context)?;
        let encrypted_key = fields.field(context)?;
        fields.finish()?;
        let value = Self { rid, encrypted_key };
        Ok(value)
    }
}

impl DecodeInner for RecipientEncryptedKey {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for RecipientEncryptedKey {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.rid.encoded_len(rules) + self.encrypted_key.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.rid.encode_to_writer(rules, out)?;
        self.encrypted_key.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for RecipientEncryptedKey {}

impl Tagged for RecipientEncryptedKey {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for RecipientEncryptedKey {}

impl Encode for RecipientEncryptedKey {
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

    use super::RecipientEncryptedKey;
    use crate::signed::IssuerAndSerialNumber;

    #[test]
    fn the_identifier_and_wrapped_key_round_trip() {
        let value = RecipientEncryptedKey::new(
            IssuerAndSerialNumber::new("CN=R".parse().unwrap(), 3.into()).into(),
            Asn1OctetString::new(&[8; 24]),
        );
        let wire = value.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(
            RecipientEncryptedKey::decode_der(&wire, &DecodingOptions::default())
                .unwrap()
                .1,
            value
        );
        assert_eq!(
            crate::test_util::failure(RecipientEncryptedKey::decode_der(
                &[0x30, 0x02, 0x04, 0x00],
                &DecodingOptions::default()
            )),
            Err(crate::test_util::Failure::Asn1(Asn1Error::UnexpectedTag))
        );
    }
}
