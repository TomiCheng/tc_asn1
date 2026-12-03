//! RFC 5084 `CCMParameters`, the parameters of AES-CCM content encryption.
//!
//! ```text
//! CCMParameters ::= SEQUENCE {
//!     aes-nonce         OCTET STRING (SIZE(7..13)),
//!     aes-ICVlen        AES-CCM-ICVlen DEFAULT 12 }
//! AES-CCM-ICVlen ::= INTEGER (4 | 6 | 8 | 10 | 12 | 14 | 16)
//! ```
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1Error, Asn1Integer, Asn1OctetString, Asn1Reader, Asn1Writer, Decode, DecodeContent,
    DecodeInner, DecodingContext, Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged,
    tag,
};

/// The default tag length, which is not written.
const DEFAULT_ICV_LEN: u8 = 12;

/// The nonce and tag length of AES-CCM.
///
/// The tag length is checked against the even values 4-16, as Bouncy Castle
/// does; anything else is `MalformedValue`. The nonce length is left to the
/// cipher. The default 12 is left out on output, and under DER an explicit 12
/// is `NotDer`.
///
/// ```
/// use tc_asn1::{Asn1OctetString, Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_cms::params::CcmParameters;
///
/// let params = CcmParameters::new(Asn1OctetString::new(&[0x24; 13]), 8)?;
/// let der = params.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(CcmParameters::decode_der(&der, &DecodingOptions::default())?.1, params);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CcmParameters {
    nonce: Asn1OctetString,
    icv_len: u8,
}

impl CcmParameters {
    /// The nonce and the tag length in octets, an even number from 4 to 16.
    /// Variable time: branches only on the encoding structure.
    pub fn new(nonce: Asn1OctetString, icv_len: u8) -> io::Result<Self> {
        if !(4..=16).contains(&icv_len) || icv_len % 2 != 0 {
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

impl DecodeContent for CcmParameters {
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

impl DecodeInner for CcmParameters {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for CcmParameters {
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

impl Decode for CcmParameters {}

impl Tagged for CcmParameters {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for CcmParameters {}

impl Encode for CcmParameters {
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

    use super::CcmParameters;

    #[test]
    fn even_tag_lengths_from_4_to_16_are_accepted_and_others_rejected() {
        for good in [4, 6, 8, 10, 12, 14, 16] {
            let value = CcmParameters::new(Asn1OctetString::new(&[1; 13]), good).unwrap();
            let wire = value.encode_to_vec(&EncodingOptions::DER).unwrap();
            assert_eq!(wire.len(), if good == 12 { 17 } else { 20 });
            assert_eq!(
                CcmParameters::decode_der(&wire, &DecodingOptions::default())
                    .unwrap()
                    .1,
                value
            );
        }
        for bad in [2, 5, 13, 18] {
            assert_eq!(
                crate::test_util::failure(CcmParameters::new(Asn1OctetString::new(&[1; 13]), bad)),
                Err(crate::test_util::Failure::Asn1(Asn1Error::MalformedValue))
            );
        }
    }
}
