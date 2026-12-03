use std::io::{self, Write};

use crate::{Asn1Writer, Encode, EncodeContent, EncodeTagged, EncodingOptions};

/// `[tag] { the whole TLV of inner }`: the encoding side of an EXPLICIT tag.
pub struct Explicit<'a, T> {
    tag: &'a [u8],
    inner: &'a T,
}

impl<'a, T: Encode> Explicit<'a, T> {
    /// `tag` must have the constructed bit set, since the wrapper holds a TLV.
    pub fn new(tag: &'a [u8], inner: &'a T) -> Self {
        debug_assert!(
            tag.first().is_some_and(|b| b & 0x20 != 0),
            "an EXPLICIT tag must be constructed"
        );
        Self { tag, inner }
    }
}

impl<T: Encode> EncodeContent for Explicit<'_, T> {
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.inner.encode_to_writer(rules, out)
    }

    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.inner.encoded_len(rules)
    }
}

impl<T: Encode> EncodeTagged for Explicit<'_, T> {}

impl<T: Encode> Encode for Explicit<'_, T> {
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        self.encoded_len_tagged(self.tag, rules)
    }

    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.encode_tagged_to_writer(self.tag, rules, out)
    }
}

/// `inner` under `tag` instead of its own, contents unchanged: the encoding
/// side of an IMPLICIT tag.
pub struct Implicit<'a, T> {
    tag: &'a [u8],
    inner: &'a T,
}

impl<'a, T: EncodeTagged> Implicit<'a, T> {
    /// `tag` must have the constructed bit set, since the wrapper holds a TLV.
    pub fn new(tag: &'a [u8], inner: &'a T) -> Self {
        Self { tag, inner }
    }
}

impl<T: EncodeTagged> EncodeContent for Implicit<'_, T> {
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.inner.encode_content_to_writer(rules, out)
    }

    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.inner.content_len(rules)
    }
}

impl<T: EncodeTagged> EncodeTagged for Implicit<'_, T> {
    fn encoded_len_tagged(&self, tag: &[u8], rules: &EncodingOptions) -> u64 {
        self.inner.encoded_len_tagged(tag, rules)
    }

    fn encode_tagged_to_writer<W: Write>(
        &self,
        tag: &[u8],
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.inner.encode_tagged_to_writer(tag, rules, out)
    }
}

impl<T: EncodeTagged> Encode for Implicit<'_, T> {
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        self.encoded_len_tagged(self.tag, rules)
    }

    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.encode_tagged_to_writer(self.tag, rules, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Asn1Integer, Asn1OctetString, Asn1SequenceOf, Asn1SetOf, EncodingType, LengthForm,
    };

    fn rules(encoding: EncodingType) -> EncodingOptions {
        EncodingOptions::new(encoding)
    }

    #[test]
    fn explicit_wraps_the_whole_tlv_and_follows_the_length_form() {
        let list = Asn1SequenceOf::new(vec![Asn1Integer::from(1)]);
        let wrapped = Explicit::new(&[0xA3], &list);
        assert_eq!(wrapped.encoded_len(&rules(EncodingType::Der)), 7);
        assert_eq!(
            wrapped.encode_to_vec(&rules(EncodingType::Der)).unwrap(),
            [0xA3, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01]
        );
        assert_eq!(
            wrapped.encode_to_vec(&rules(EncodingType::Cer)).unwrap(),
            [
                0xA3, 0x80, 0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00
            ]
        );
        let mut short = [0u8; 6];
        let error = wrapped
            .encode(&rules(EncodingType::Der), &mut short)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    }

    #[test]
    fn implicit_replaces_the_tag_and_leaves_the_inner_rules_in_force() {
        let set = Asn1SetOf::new(vec![Asn1Integer::from(2), Asn1Integer::from(1)]);
        let retagged = Implicit::new(&[0xA1], &set);
        assert_eq!(
            retagged.encode_to_vec(&rules(EncodingType::Der)).unwrap(),
            [0xA1, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02] // sorted as a SET OF
        );
        assert_eq!(
            retagged
                .encode_to_vec(&rules(EncodingType::Ber(LengthForm::Definite)))
                .unwrap(),
            [0xA1, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01]
        );
        // A primitive type keeps its contents under the new tag
        let octets = Asn1OctetString::new(&[0xAA, 0xBB]);
        assert_eq!(
            Implicit::new(&[0x84], &octets)
                .encode_to_vec(&rules(EncodingType::Der))
                .unwrap(),
            [0x84, 0x02, 0xAA, 0xBB]
        );
        // A constructed inner sets the constructed bit
        assert_eq!(
            Implicit::new(&[0x81], &set)
                .encode_to_vec(&rules(EncodingType::Der))
                .unwrap()[0],
            0xA1
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "must be constructed")]
    fn an_explicit_tag_without_the_constructed_bit_is_a_programming_error() {
        Explicit::new(&[0x80], &Asn1Integer::from(1));
    }
}
