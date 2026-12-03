//! RFC 5084 `GCMParameters`, the parameters of AES-GCM content encryption.
//!
//! ```text
//! GCMParameters ::= SEQUENCE {
//!     aes-nonce        OCTET STRING, -- recommended size is 12 octets
//!     aes-ICVlen       AES-GCM-ICVlen DEFAULT 12 }
//! AES-GCM-ICVlen ::= INTEGER (12 | 13 | 14 | 15 | 16)
//! ```
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1Error, Asn1Integer, Asn1OctetString, Asn1Reader, Asn1Writer, Decode, DecodeContent,
    DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged,
    tag,
};

/// The default and most common tag length, which is not written.
const DEFAULT_ICV_LEN: u8 = 12;

/// The nonce and tag length of AES-GCM.
///
/// The tag length is checked against 12-16, as Bouncy Castle does; anything else
/// is `MalformedValue`. The default 12 is left out on output, and under DER an
/// explicit 12 is `NotDer`.
///
/// ```
/// use tc_asn1::{Asn1OctetString, Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_cms::params::GcmParameters;
///
/// let params = GcmParameters::new(Asn1OctetString::new(&[0x24; 12]), 16)?;
/// let der = params.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(GcmParameters::decode_der(&der, &DecodingOptions::default())?.1, params);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct GcmParameters {
    nonce: Asn1OctetString,
    icv_len: u8,
}

impl GcmParameters {
    /// The nonce and the tag length in octets, 12-16.
    /// Variable time: branches only on the encoding structure.
    pub fn new(nonce: Asn1OctetString, icv_len: u8) -> io::Result<Self> {
        if !(12..=16).contains(&icv_len) {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self { nonce, icv_len })
    }

    /// Returns the nonce.
    /// Variable time: branches only on the encoding structure.
    pub fn nonce(&self) -> &Asn1OctetString {
        &self.nonce
    }

    /// Returns the tag length in octets.
    /// Variable time: branches only on the encoding structure.
    pub fn icv_len(&self) -> u8 {
        self.icv_len
    }
}

impl DecodeContent for GcmParameters {
    const CONSTRUCTED: bool = true;

    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let nonce = fields.field(context)?;
        let icv_len = fields.field_default(Asn1Integer::from(DEFAULT_ICV_LEN), context)?;
        fields.finish()?;
        let icv_len = u8::try_from(&icv_len).map_err(|_| Asn1Error::MalformedValue)?;
        Self::new(nonce, icv_len)
    }
}

impl DecodeInner for GcmParameters {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for GcmParameters {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.nonce.encoded_len(rules)
            + if self.icv_len == DEFAULT_ICV_LEN {
                0
            } else {
                Asn1Integer::from(self.icv_len).encoded_len(rules)
            }
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.nonce.encode_to_writer(rules, out)?;
        if self.icv_len != DEFAULT_ICV_LEN {
            Asn1Integer::from(self.icv_len).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for GcmParameters {}

impl Tagged for GcmParameters {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for GcmParameters {}

impl Encode for GcmParameters {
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

    use super::GcmParameters;

    #[test]
    fn the_default_tag_length_is_left_out_and_others_are_written() {
        let default = GcmParameters::new(Asn1OctetString::new(&[1; 12]), 12).unwrap();
        let wire = default.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(wire[..4], [0x30, 0x0e, 0x04, 0x0c]);
        assert_eq!(wire.len(), 16);
        let sixteen = GcmParameters::new(Asn1OctetString::new(&[1; 12]), 16).unwrap();
        let wire16 = sixteen.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(wire16[wire16.len() - 3..], [0x02, 0x01, 0x10]);
        for (value, wire) in [(default, wire), (sixteen, wire16)] {
            assert_eq!(
                GcmParameters::decode_der(&wire, &DecodingOptions::default())
                    .unwrap()
                    .1,
                value
            );
        }
    }

    #[test]
    fn tag_lengths_outside_12_to_16_and_an_explicit_default_under_der_are_rejected() {
        for bad in [11, 17] {
            assert_eq!(
                crate::test_util::failure(GcmParameters::new(Asn1OctetString::new(&[1; 12]), bad)),
                Err(crate::test_util::Failure::Asn1(Asn1Error::MalformedValue))
            );
        }
        let mut explicit_default = std::vec![0x30, 0x11, 0x04, 0x0c];
        explicit_default.extend_from_slice(&[1; 12]);
        explicit_default.extend_from_slice(&[0x02, 0x01, 0x0c]);
        assert_eq!(
            crate::test_util::failure(GcmParameters::decode_der(
                &explicit_default,
                &DecodingOptions::default()
            )),
            Err(crate::test_util::Failure::Asn1(Asn1Error::NotDer))
        );
        assert_eq!(
            GcmParameters::decode(&explicit_default, &DecodingOptions::default())
                .unwrap()
                .1
                .icv_len(),
            12
        );
        explicit_default[18] = 0x08;
        assert_eq!(
            crate::test_util::failure(GcmParameters::decode(
                &explicit_default,
                &DecodingOptions::default()
            )),
            Err(crate::test_util::Failure::Asn1(Asn1Error::MalformedValue))
        );
    }
}
