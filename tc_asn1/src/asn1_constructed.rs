use std::io::{self, Read, Write};

use crate::asn1_error::Asn1Error;
use crate::decoding::{check_der_header, tag_len};
use crate::traits::encode_tagged::{
    constructed_tag, default_encode_tagged_to_writer, default_encoded_len_tagged,
};
use crate::{
    Asn1Reader, Asn1SequenceOf, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext,
    Encode, EncodeContent, EncodeTagged, EncodingOptions, Kind,
};

/// A constructed value under any tag, holding elements of one type.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Asn1Constructed<T> {
    tag: Vec<u8>,
    items: Vec<T>,
}

impl<T> Asn1Constructed<T> {
    /// `tag` is a complete identifier; its constructed bit is set if missing.
    pub fn new(tag: &[u8], items: Vec<T>) -> Self {
        Self {
            tag: constructed_tag(tag),
            items,
        }
    }

    /// The identifier, constructed bit set.
    pub fn tag(&self) -> &[u8] {
        &self.tag
    }

    /// The elements in the stored order.
    pub fn items(&self) -> &[T] {
        &self.items
    }

    /// [`items`](Self::items), owned.
    pub fn into_items(self) -> Vec<T> {
        self.items
    }
}

impl<T: DecodeInner> DecodeInner for Asn1Constructed<T> {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        match reader.kind() {
            Some(Kind::Begin) => {}
            Some(_) => return Err(Asn1Error::UnexpectedTag.into()),
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "decode_inner_from_reader only after read gives Begin or Primitive",
                ));
            }
        }
        if context.is_der() {
            check_der_header(reader)?;
        }
        let tag = reader.header()[..tag_len(reader.header())].to_vec();
        // The children are read as for SEQUENCE OF
        let items = Asn1SequenceOf::<T>::decode_content_from_reader(reader, context)?;
        Ok(Self {
            tag,
            items: items.into_elements(),
        })
    }
}

impl<T: DecodeInner> Decode for Asn1Constructed<T> {}

impl<T: Encode> EncodeContent for Asn1Constructed<T> {
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        for item in &self.items {
            item.encode_to_writer(rules, out)?;
        }
        Ok(())
    }

    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.items.iter().fold(0u64, |sum, item| {
            sum.saturating_add(item.encoded_len(rules))
        })
    }
}

impl<T: Encode> EncodeTagged for Asn1Constructed<T> {
    fn encoded_len_tagged(&self, tag: &[u8], rules: &EncodingOptions) -> u64 {
        default_encoded_len_tagged(self, &constructed_tag(tag), rules)
    }

    fn encode_tagged_to_writer<W: Write>(
        &self,
        tag: &[u8],
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        default_encode_tagged_to_writer(self, &constructed_tag(tag), rules, out)
    }
}

impl<T: Encode> Encode for Asn1Constructed<T> {
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        self.encoded_len_tagged(&self.tag, rules)
    }

    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.encode_tagged_to_writer(&self.tag, rules, out)
    }
}

#[cfg(feature = "zeroize")]
impl<T: tc_zeroize::Zeroize> tc_zeroize::Zeroize for Asn1Constructed<T> {
    fn zeroize(&mut self) {
        tc_zeroize::Zeroize::zeroize(&mut self.items);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1_error::asn1_result;
    use crate::{Asn1Any, Asn1Integer, DecodingOptions};

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn the_constructed_bit_is_forced_on_when_building() {
        let value = Asn1Constructed::new(&[0x80], vec![Asn1Integer::from(5)]);
        assert_eq!(value.tag(), [0xA0]);
        assert_eq!(
            value.encode_to_vec(&EncodingOptions::DER).unwrap(),
            [0xA0, 0x03, 0x02, 0x01, 0x05]
        );
        assert_eq!(
            value.encode_to_vec(&EncodingOptions::CER).unwrap(),
            [0xA0, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00]
        );
        assert_eq!(value.into_items(), vec![Asn1Integer::from(5)]);
    }

    #[test]
    fn any_constructed_identifier_is_accepted_and_a_primitive_one_is_not() {
        for (wire, tag) in [
            (&[0xA1, 0x03, 0x02, 0x01, 0x05][..], &[0xA1][..]),
            (&[0x30, 0x03, 0x02, 0x01, 0x05], &[0x30]),
            (
                &[0x7F, 0x81, 0x00, 0x03, 0x02, 0x01, 0x05],
                &[0x7F, 0x81, 0x00],
            ),
        ] {
            let (used, value) = Asn1Constructed::<Asn1Integer>::decode(wire, &options()).unwrap();
            assert_eq!(
                (used, value.items()),
                (wire.len(), &[Asn1Integer::from(5)][..])
            );
            assert_eq!(value.tag(), tag);
        }
        assert!(matches!(
            asn1_result(Asn1Constructed::<Asn1Integer>::decode(
                &[0x81, 0x01, 0x05],
                &options()
            )),
            Err(Asn1Error::UnexpectedTag)
        ));
        assert!(matches!(
            asn1_result(Asn1Constructed::<Asn1Integer>::decode(
                &[0xA1, 0x02, 0x05, 0x00],
                &options()
            )),
            Err(Asn1Error::UnexpectedTag)
        ));
    }

    #[test]
    fn with_any_elements_the_children_stay_raw() {
        let wire = [0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00];
        let (_, value) = Asn1Constructed::<Asn1Any>::decode(&wire, &options()).unwrap();
        assert_eq!(value.items().len(), 2);
        assert_eq!(value.items()[0].raw(), [0x02, 0x01, 0x01]);
        assert_eq!(value.items()[1].raw(), [0x05, 0x00]);
        assert_eq!(value.encode_to_vec(&EncodingOptions::DER).unwrap(), wire);
    }

    #[test]
    fn der_checks_the_container_header() {
        let wire = [0xA1, 0x81, 0x03, 0x02, 0x01, 0x05];
        assert!(Asn1Constructed::<Asn1Integer>::decode(&wire, &options()).is_ok());
        assert!(matches!(
            asn1_result(Asn1Constructed::<Asn1Integer>::decode_der(
                &wire,
                &options()
            )),
            Err(Asn1Error::NotDer)
        ));
    }

    #[test]
    fn a_cer_string_over_1000_octets_is_written_in_segments() {
        let segments = vec![
            crate::Asn1OctetString::from(vec![0xAA; 1000]),
            crate::Asn1OctetString::from(vec![0xBB; 1]),
        ];
        let value = Asn1Constructed::new(crate::tag::OCTET_STRING, segments);
        let wire = value.encode_to_vec(&EncodingOptions::CER).unwrap();
        assert_eq!(wire[..6], [0x24, 0x80, 0x04, 0x82, 0x03, 0xE8]);
        assert_eq!(wire[wire.len() - 5..], [0x04, 0x01, 0xBB, 0x00, 0x00]);
    }
}
