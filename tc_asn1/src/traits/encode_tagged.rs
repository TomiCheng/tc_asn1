use std::io::{self, Write};

use crate::{Asn1Length, Asn1Writer, EncodeContent, EncodingOptions, EncodingType, LengthForm};

/// Writes a complete TLV under a tag the caller chooses.
///
/// This is the layer IMPLICIT tagging works at: the tagged-field helpers pass
/// a context-specific tag in place of the type's own. The defaults write an
/// ordinary header (definite length, or indefinite under CER and indefinite
/// BER when the tag is constructed) followed by the contents, and most types
/// take them as they are: `impl EncodeTagged for T {}`. The overrides are the
/// constructed types, which force the constructed bit on whatever tag they
/// are given, and the string types, which refuse a value over 1000 octets
/// under CER with [`Asn1Error::PrimitiveTooLong`](crate::Asn1Error::PrimitiveTooLong) because CER requires the
/// constructed form there.
pub trait EncodeTagged: EncodeContent {
    /// The total TLV length under `tag`.
    fn encoded_len_tagged(&self, tag: &[u8], rules: &EncodingOptions) -> u64 {
        default_encoded_len_tagged(self, tag, rules)
    }

    /// Writes the TLV at the start of `out` and returns the count; `out` too
    /// short is `io::ErrorKind::WriteZero`.
    fn encode_tagged(
        &self,
        tag: &[u8],
        rules: &EncodingOptions,
        out: &mut [u8],
    ) -> io::Result<usize> {
        let total = out.len();
        let mut rest = out;
        let mut writer = Asn1Writer::new(&mut rest);
        self.encode_tagged_to_writer(tag, rules, &mut writer)?;
        drop(writer);
        Ok(total - rest.len())
    }

    /// Writes the whole TLV under `tag` through `out`.
    fn encode_tagged_to_writer<W: Write>(
        &self,
        tag: &[u8],
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        default_encode_tagged_to_writer(self, tag, rules, out)
    }
}

pub(crate) fn default_encoded_len_tagged<T: EncodeContent + ?Sized>(
    value: &T,
    tag: &[u8],
    rules: &EncodingOptions,
) -> u64 {
    let content = value.content_len(rules);
    let (len, end) = if indefinite(tag, rules) {
        (1, 2)
    } else {
        (length_octets(content), 0)
    };
    (tag.len() as u64 + len)
        .saturating_add(content)
        .saturating_add(end)
}

pub(crate) fn default_encode_tagged_to_writer<T: EncodeContent + ?Sized, W: Write>(
    value: &T,
    tag: &[u8],
    rules: &EncodingOptions,
    out: &mut Asn1Writer<W>,
) -> io::Result<()> {
    let constructed = tag.first().is_some_and(|first| first & 0x20 != 0);
    let len = if indefinite(tag, rules) {
        Asn1Length::Indefinite
    } else {
        Asn1Length::Definite(value.content_len(rules))
    };
    if constructed {
        out.begin(tag, len)?;
        value.encode_content_to_writer(rules, out)?;
        out.end()
    } else {
        out.primitive(tag, len)?;
        value.encode_content_to_writer(rules, out)
    }
}

pub(crate) fn constructed_tag(tag: &[u8]) -> Vec<u8> {
    let mut tag = tag.to_vec();
    if let Some(first) = tag.first_mut() {
        *first |= 0x20;
    }
    tag
}

fn indefinite(tag: &[u8], rules: &EncodingOptions) -> bool {
    tag.first().is_some_and(|first| first & 0x20 != 0)
        && matches!(
            rules.encoding_type(),
            EncodingType::Cer | EncodingType::Ber(LengthForm::Indefinite)
        )
}

pub(crate) fn length_octets(len: u64) -> u64 {
    if len < 0x80 {
        1
    } else {
        1 + u64::from(64 - len.leading_zeros()).div_ceil(8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::universal::Asn1Null;

    fn encode(tag: &[u8], rules: &EncodingOptions) -> Vec<u8> {
        let mut writer = Asn1Writer::new(Vec::new());
        Asn1Null
            .encode_tagged_to_writer(tag, rules, &mut writer)
            .unwrap();
        let out = writer.into_inner();
        assert_eq!(Asn1Null.encoded_len_tagged(tag, rules), out.len() as u64);
        out
    }

    #[test]
    fn a_value_is_written_under_its_own_tag_or_an_implicit_one() {
        assert_eq!(encode(Asn1Null::TAG, &EncodingOptions::DER), [0x05, 0x00]);
        assert_eq!(encode(&[0x80], &EncodingOptions::DER), [0x80, 0x00]);
    }

    #[test]
    fn a_constructed_tag_is_indefinite_under_cer_and_definite_under_der() {
        assert_eq!(encode(&[0xA0], &EncodingOptions::DER), [0xA0, 0x00]);
        assert_eq!(
            encode(&[0xA0], &EncodingOptions::CER),
            [0xA0, 0x80, 0x00, 0x00]
        );
    }

    #[test]
    fn encode_tagged_fills_the_front_of_the_buffer() {
        let mut buf = [0xEE; 3];
        let count = Asn1Null
            .encode_tagged(&[0x80], &EncodingOptions::DER, &mut buf)
            .unwrap();
        assert_eq!((count, buf), (2, [0x80, 0x00, 0xEE]));
    }

    #[test]
    fn length_octets_are_the_minimal_form() {
        assert_eq!(length_octets(0x7F), 1);
        assert_eq!(length_octets(0x80), 2);
        assert_eq!(length_octets(0xFFFF), 3);
        assert_eq!(length_octets(u64::MAX), 9);
    }
}
