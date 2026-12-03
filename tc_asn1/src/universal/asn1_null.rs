use std::fmt::{Display, Formatter};
use std::io::{self, Read, Write};

use crate::traits::decode_content::read_primitive_contents;
use crate::{
    Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged,
};

/// The one NULL value.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1Null, Decode, DecodingOptions, Encode, EncodingOptions};
///
/// let der = Asn1Null.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der, [0x05, 0x00]);
/// let (used, _) = Asn1Null::decode(&der, &DecodingOptions::default())?;
/// assert_eq!(used, 2);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct Asn1Null;

impl Asn1Null {
    /// The identifier octets, [`tag::NULL`](crate::tag::NULL).
    pub const TAG: &'static [u8] = super::tag::NULL;
}

impl EncodeContent for Asn1Null {
    fn encode_content_to_writer<W: Write>(
        &self,
        _rules: &EncodingOptions,
        _out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        Ok(())
    }

    fn content_len(&self, _rules: &EncodingOptions) -> u64 {
        0
    }
}

impl DecodeContent for Asn1Null {
    const CONSTRUCTED: bool = false;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Self::decode_content(&read_primitive_contents(reader)?, context)
    }

    fn decode_content(value: &[u8], _context: &mut DecodingContext) -> io::Result<Self> {
        if value.is_empty() {
            Ok(Asn1Null)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NULL with contents",
            ))
        }
    }
}

impl DecodeInner for Asn1Null {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        crate::traits::decode_inner::expect_tag(reader, Self::TAG, context)?;
        Self::decode_content_from_reader(reader, context)
    }
}

impl Decode for Asn1Null {}

impl Tagged for Asn1Null {
    const TAG: &'static [u8] = Self::TAG;
}

impl EncodeTagged for Asn1Null {}

impl Encode for Asn1Null {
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

impl Display for Asn1Null {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("NULL")
    }
}

#[cfg(feature = "zeroize")]
impl tc_zeroize::Zeroize for Asn1Null {
    fn zeroize(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_encodes_as_its_own_tag_and_an_empty_value() {
        let out = Asn1Null.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(out, [0x05, 0x00]);
        assert_eq!(Asn1Null.encoded_len(&EncodingOptions::DER), 2);
        assert_eq!(Asn1Null.to_string(), "NULL");
    }
}
