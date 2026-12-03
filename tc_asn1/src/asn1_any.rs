use std::io::{self, Read, Write};

use crate::decoding::{check_der_header, tag_len};
use crate::traits::encode_tagged::length_octets;
use crate::{
    Asn1Length, Asn1Reader, Asn1Ref, Asn1Writer, Decode, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Kind,
};

/// One complete TLV kept as read, written back octet for octet.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Asn1Any {
    raw: Vec<u8>,
    length_offset: usize,
    value_offset: usize,
    eoc_offset: usize,
}

impl Asn1Any {
    /// Builds a primitive, definite-length TLV from an identifier and its contents,
    /// for types this crate keeps opaque (TeletexString, GraphicString, ...).
    /// `tag` must be a complete identifier, e.g. `tag::TELETEX_STRING`.
    /// Variable time: branches only on the lengths.
    pub fn primitive(tag: &[u8], value: &[u8]) -> Self {
        let mut writer = Asn1Writer::new(Vec::new());
        writer
            .primitive(tag, Asn1Length::Definite(value.len() as u64))
            .and_then(|()| writer.value(value))
            .expect("a primitive tag");
        let raw = writer.into_inner();
        let length_offset = tag.len();
        let value_offset = length_offset + length_octets(value.len() as u64) as usize;
        Self {
            eoc_offset: raw.len(),
            raw,
            length_offset,
            value_offset,
        }
    }

    /// The whole TLV.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub(crate) fn tag(&self) -> &[u8] {
        &self.raw[..self.length_offset]
    }

    pub(crate) fn is_constructed(&self) -> bool {
        self.raw[0] & 0x20 != 0
    }

    pub(crate) fn value(&self) -> &[u8] {
        &self.raw[self.value_offset..self.eoc_offset]
    }

    /// The stored element split into its parts, without parsing it again; walk
    /// its children through [`Asn1Ref::children`].
    pub fn as_ref(&self) -> Asn1Ref<'_> {
        Asn1Ref::from_validated_parts(
            &self.raw,
            self.length_offset,
            self.value_offset,
            self.eoc_offset,
        )
    }
}

impl From<&Asn1Ref<'_>> for Asn1Any {
    fn from(element: &Asn1Ref<'_>) -> Self {
        let eoc_offset = element.total_len() - element.eoc().len();
        Self {
            raw: element.raw().to_vec(),
            length_offset: element.tag().len(),
            value_offset: eoc_offset - element.value().len(),
            eoc_offset,
        }
    }
}

// Appends the node the reader is on, header included, to raw; under DER also checks the header
fn append_header<R: Read>(
    reader: &Asn1Reader<R>,
    context: &DecodingContext,
    raw: &mut Vec<u8>,
) -> io::Result<()> {
    if context.is_der() {
        check_der_header(reader)?;
    }
    raw.extend_from_slice(reader.header());
    Ok(())
}

pub(crate) fn append_value<R: Read>(
    reader: &mut Asn1Reader<R>,
    raw: &mut Vec<u8>,
) -> io::Result<()> {
    let Some(Asn1Length::Definite(len)) = reader.length() else {
        unreachable!("a primitive node has a definite length");
    };
    let start = raw.len();
    let len = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "value too long"))?;
    raw.resize(start + len, 0);
    let mut filled = start;
    while filled < raw.len() {
        let count = reader.value(&mut raw[filled..])?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "part of the value was already read",
            ));
        }
        filled += count;
    }
    Ok(())
}

impl DecodeInner for Asn1Any {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let Some(kind) = reader.kind() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "decode_inner_from_reader only after read gives Begin or Primitive",
            ));
        };
        let mut raw = Vec::new();
        append_header(reader, context, &mut raw)?;
        let length_offset = tag_len(&raw);
        let value_offset = raw.len();
        if kind == Kind::Primitive {
            append_value(reader, &mut raw)?;
            return Ok(Self {
                eoc_offset: raw.len(),
                raw,
                length_offset,
                value_offset,
            });
        }

        // Each level records whether its length is indefinite, so End puts back 00 00
        let mut indefinite = vec![reader.length() == Some(Asn1Length::Indefinite)];
        let mut eoc_offset = 0;
        while let Some(outer) = indefinite.last().copied() {
            match reader.read()? {
                Some(Kind::End) => {
                    indefinite.pop();
                    if indefinite.is_empty() {
                        eoc_offset = raw.len();
                    }
                    if outer {
                        raw.extend_from_slice(&[0x00, 0x00]);
                    }
                }
                Some(Kind::Begin) => {
                    append_header(reader, context, &mut raw)?;
                    indefinite.push(reader.length() == Some(Asn1Length::Indefinite));
                }
                Some(Kind::Primitive) => {
                    append_header(reader, context, &mut raw)?;
                    append_value(reader, &mut raw)?;
                }
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
        Ok(Self {
            raw,
            length_offset,
            value_offset,
            eoc_offset,
        })
    }
}

impl Decode for Asn1Any {}

// Under another tag (IMPLICIT) only the contents are kept, with a definite length
impl EncodeContent for Asn1Any {
    fn encode_content_to_writer<W: Write>(
        &self,
        _rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if self.is_constructed() {
            out.raw(self.value())
        } else {
            out.value(self.value())
        }
    }

    fn content_len(&self, _rules: &EncodingOptions) -> u64 {
        self.value().len() as u64
    }
}

impl EncodeTagged for Asn1Any {}

impl Encode for Asn1Any {
    fn encoded_len(&self, _rules: &EncodingOptions) -> u64 {
        self.raw.len() as u64
    }

    fn encode_to_writer<W: Write>(
        &self,
        _rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        out.raw(&self.raw)
    }
}

#[cfg(feature = "zeroize")]
impl tc_zeroize::Zeroize for Asn1Any {
    // Only the tag is kept, with length 0: still a valid TLV
    fn zeroize(&mut self) {
        let tag_len = self.length_offset;
        self.raw.truncate(tag_len);
        self.raw.spare_capacity_mut().zeroize();
        self.raw.push(0);
        self.value_offset = tag_len + 1;
        self.eoc_offset = tag_len + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1_error::{Asn1Error, asn1_result};
    use crate::{DecodingOptions, EncodingType, tag};

    fn der() -> EncodingOptions {
        EncodingOptions::DER
    }

    #[test]
    fn as_ref_and_from_a_ref_keep_the_same_parts() {
        // [0] indefinite { INTEGER 5, NULL }, followed by one more octet
        let wire = [0xA0, 0x80, 0x02, 0x01, 0x05, 0x05, 0x00, 0x00, 0x00, 0xFF];
        let options = DecodingOptions::default();
        let (_, any) = Asn1Any::decode(&wire, &options).unwrap();
        let element = any.as_ref();
        assert_eq!(element.raw(), &wire[..9]);
        assert_eq!(element.tag(), [0xA0]);
        assert_eq!(element.value(), &wire[2..7]);
        assert_eq!(element.eoc(), [0x00, 0x00]);

        let mut context = DecodingContext::new(options);
        let tags: Vec<_> = element
            .children(&mut context)
            .unwrap()
            .map(|child| child.unwrap().tag().to_vec())
            .collect();
        assert_eq!(tags, [[0x02], [0x05]]);

        let parsed = Asn1Ref::parse(&wire, &mut context).unwrap();
        assert_eq!(Asn1Any::from(&parsed), any);
    }

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn primitive_builds_a_definite_length_tlv() {
        let teletex = Asn1Any::primitive(tag::TELETEX_STRING, b"abc");
        assert_eq!(teletex.raw(), b"\x14\x03abc");
        assert_eq!(teletex.value(), b"abc");
        assert_eq!(teletex.encode_to_vec(&der()).unwrap(), b"\x14\x03abc");

        let long = Asn1Any::primitive(tag::OCTET_STRING, &[0xAA; 200]);
        assert_eq!(long.raw()[..3], [0x04, 0x81, 0xC8]);
        assert_eq!(long.raw().len(), 203);
        assert_eq!(long.value(), [0xAA; 200]);
    }

    #[test]
    fn what_was_decoded_is_written_back_unchanged_whatever_the_rules() {
        let ber = [0x30, 0x80, 0x02, 0x81, 0x01, 0x01, 0x00, 0x00];
        let (used, any) = Asn1Any::decode(&ber, &options()).unwrap();
        assert_eq!(used, 8);
        assert_eq!(any.raw(), ber);
        assert_eq!(any.value(), [0x02, 0x81, 0x01, 0x01]);
        for rules in [EncodingType::Der, EncodingType::Cer] {
            assert_eq!(
                any.encode_to_vec(&EncodingOptions::new(rules)).unwrap(),
                ber
            );
        }
    }

    #[test]
    fn nested_indefinite_lengths_keep_every_end_of_contents() {
        let ber = [
            0x30, 0x80, 0xA0, 0x80, 0x05, 0x00, 0x00, 0x00, 0x04, 0x01, 0xAA, 0x00, 0x00,
        ];
        let (used, any) = Asn1Any::decode(&ber, &options()).unwrap();
        assert_eq!((used, any.raw()), (ber.len(), &ber[..]));
        assert_eq!(any.value(), &ber[2..11]);
    }

    #[test]
    fn der_decoding_checks_every_nested_header() {
        let nested_non_minimal = [0x30, 0x04, 0x02, 0x81, 0x01, 0x01];
        assert!(Asn1Any::decode(&nested_non_minimal, &options()).is_ok());
        assert!(matches!(
            asn1_result(Asn1Any::decode_der(&nested_non_minimal, &options())),
            Err(Asn1Error::NotDer)
        ));
        // Contents rules are not checked: BOOLEAN 01 passes as an Any
        assert!(Asn1Any::decode_der(&[0x01, 0x01, 0x01], &options()).is_ok());
        // A known universal tag in the wrong form
        assert!(matches!(
            asn1_result(Asn1Any::decode_der(&[0x24, 0x02, 0x04, 0x00], &options())),
            Err(Asn1Error::NotDer)
        ));
        assert!(Asn1Any::decode(&[0x24, 0x02, 0x04, 0x00], &options()).is_ok());
    }

    #[test]
    fn under_another_tag_the_contents_are_rewrapped_with_a_definite_length() {
        let (_, any) =
            Asn1Any::decode(&[0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00], &options()).unwrap();
        let mut writer = Asn1Writer::new(Vec::new());
        any.encode_tagged_to_writer(&[0xA1], &der(), &mut writer)
            .unwrap();
        assert_eq!(writer.into_inner(), [0xA1, 0x03, 0x02, 0x01, 0x01]);

        let mut writer = Asn1Writer::new(Vec::new());
        Asn1Any::primitive(tag::OCTET_STRING, b"ab")
            .encode_tagged_to_writer(&[0x80], &der(), &mut writer)
            .unwrap();
        assert_eq!(writer.into_inner(), [0x80, 0x02, b'a', b'b']);
    }

    #[test]
    fn inside_a_sequence_the_raw_bytes_count_toward_the_outer_length() {
        let any = Asn1Any::primitive(tag::NULL, &[]);
        let mut writer = Asn1Writer::new(Vec::new());
        writer.begin(&[0x30], Asn1Length::Definite(2)).unwrap();
        any.encode_to_writer(&der(), &mut writer).unwrap();
        writer.end().unwrap();
        assert_eq!(writer.into_inner(), [0x30, 0x02, 0x05, 0x00]);

        let mut writer = Asn1Writer::new(Vec::new());
        writer.begin(&[0x30], Asn1Length::Definite(1)).unwrap();
        assert!(any.encode_to_writer(&der(), &mut writer).is_err());
    }

    #[test]
    fn truncated_input_is_refused() {
        let error = Asn1Any::decode(&[0x30, 0x80, 0x05, 0x00], &options()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
