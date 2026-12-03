use std::io::{self, Read, Write};

use crate::traits::decode_inner::expect_tag;
use crate::traits::encode_tagged::{
    constructed_tag, default_encode_tagged_to_writer, default_encoded_len_tagged,
};
use crate::{
    Asn1Length, Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext,
    Encode, EncodeContent, EncodeTagged, EncodingOptions, Kind, Tagged,
};

/// A homogeneous SEQUENCE OF. Order is significant, so every rule set writes
/// the elements as stored.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1Integer, Asn1SequenceOf, Decode, DecodingOptions, Encode, EncodingOptions};
///
/// let list = Asn1SequenceOf::new(vec![Asn1Integer::from(2), Asn1Integer::from(1)]);
/// let der = list.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der, [0x30, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01]);   // 2 then 1, as given
///
/// let (_, back) = Asn1SequenceOf::<Asn1Integer>::decode(&der, &DecodingOptions::default())?;
/// assert_eq!(back.elements().len(), 2);
/// assert_eq!(back, list);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Asn1SequenceOf<T> {
    elements: Vec<T>,
}

impl<T> Asn1SequenceOf<T> {
    /// The identifier octets, [`tag::SEQUENCE`](crate::tag::SEQUENCE).
    pub const TAG: &'static [u8] = super::tag::SEQUENCE;

    /// From the elements in wire order.
    pub fn new(elements: Vec<T>) -> Self {
        Self { elements }
    }

    /// The elements in the stored order, which is the wire order.
    pub fn elements(&self) -> &[T] {
        &self.elements
    }

    /// [`elements`](Self::elements), owned.
    pub fn into_elements(self) -> Vec<T> {
        self.elements
    }
}

impl<T: DecodeInner> DecodeContent for Asn1SequenceOf<T> {
    fn decode_content(value: &[u8], context: &mut DecodingContext) -> io::Result<Self> {
        let mut scope = context.enter()?;
        let context = scope.context();
        let mut reader = Asn1Reader::new(value, context.options().clone());
        let mut elements = Vec::new();
        while reader.read()?.is_some() {
            // The elements are at the top level of this reader, which does not count them, so count here
            if elements.len() == context.options().max_children() {
                return Err(invalid("too many children"));
            }
            elements.push(T::decode_inner_from_reader(&mut reader, context)?);
        }
        Ok(Self::new(elements))
    }

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        match (reader.kind(), reader.length()) {
            (Some(Kind::Begin), Some(Asn1Length::Indefinite)) if context.is_der() => {
                return Err(invalid("indefinite length under DER"));
            }
            (Some(Kind::Begin), _) => {}
            (Some(_), _) => return Err(invalid("primitive encoding of a constructed type")),
            (None, _) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "decode_content_from_reader only after read gives Begin or Primitive",
                ));
            }
        }
        let mut scope = context.enter()?;
        let context = scope.context();
        let mut elements = Vec::new();
        loop {
            match reader.read()? {
                Some(Kind::End) => break,
                Some(_) => elements.push(T::decode_inner_from_reader(reader, context)?),
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
        Ok(Self::new(elements))
    }
}

impl<T: DecodeInner> DecodeInner for Asn1SequenceOf<T> {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        expect_tag(reader, Self::TAG, context)?;
        Self::decode_content_from_reader(reader, context)
    }
}

impl<T: DecodeInner> Decode for Asn1SequenceOf<T> {}

impl<T: Encode> EncodeContent for Asn1SequenceOf<T> {
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        for element in &self.elements {
            element.encode_to_writer(rules, out)?;
        }
        Ok(())
    }

    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.elements.iter().fold(0u64, |sum, element| {
            sum.saturating_add(element.encoded_len(rules))
        })
    }
}

impl<T> Tagged for Asn1SequenceOf<T> {
    const TAG: &'static [u8] = Self::TAG;
}

impl<T: Encode> EncodeTagged for Asn1SequenceOf<T> {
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

impl<T: Encode> Encode for Asn1SequenceOf<T> {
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

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(feature = "zeroize")]
impl<T: tc_zeroize::Zeroize> tc_zeroize::Zeroize for Asn1SequenceOf<T> {
    fn zeroize(&mut self) {
        tc_zeroize::Zeroize::zeroize(&mut self.elements);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::universal::Asn1Integer;
    use crate::{DecodingOptions, EncodingType, LengthForm};

    fn der() -> EncodingOptions {
        EncodingOptions::DER
    }

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    fn integers(values: &[i32]) -> Asn1SequenceOf<Asn1Integer> {
        Asn1SequenceOf::new(values.iter().map(|n| Asn1Integer::from(*n)).collect())
    }

    #[test]
    fn the_elements_are_written_back_to_back_in_the_stored_order() {
        for (list, wire) in [
            (integers(&[]), &[0x30, 0x00][..]),
            (integers(&[1]), &[0x30, 0x03, 0x02, 0x01, 0x01]),
            (
                integers(&[2, 1]),
                &[0x30, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01],
            ),
        ] {
            assert_eq!(list.encode_to_vec(&der()).unwrap(), wire);
            let (used, back) = Asn1SequenceOf::<Asn1Integer>::decode(wire, &options()).unwrap();
            assert_eq!((used, &back), (wire.len(), &list));
            assert_eq!(
                Asn1SequenceOf::<Asn1Integer>::decode_der(wire, &options())
                    .unwrap()
                    .1,
                list
            );
        }
        assert_eq!(
            integers(&[2, 1]).into_elements(),
            vec![Asn1Integer::from(2), Asn1Integer::from(1)]
        );
    }

    #[test]
    fn indefinite_length_is_written_on_request_and_read_under_ber_only() {
        let list = integers(&[1]);
        let indefinite = list
            .encode_to_vec(&EncodingOptions::new(EncodingType::Ber(
                LengthForm::Indefinite,
            )))
            .unwrap();
        assert_eq!(indefinite, [0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00]);
        let (used, back) = Asn1SequenceOf::<Asn1Integer>::decode(&indefinite, &options()).unwrap();
        assert_eq!((used, back), (7, list));
        let error = Asn1SequenceOf::<Asn1Integer>::decode_der(&indefinite, &options()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn nesting_works_to_the_depth_limit() {
        let nested = Asn1SequenceOf::new(vec![integers(&[1, 2]), integers(&[])]);
        let wire = nested.encode_to_vec(&der()).unwrap();
        assert_eq!(
            wire,
            [
                0x30, 0x0A, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x30, 0x00
            ]
        );
        let (_, back) =
            Asn1SequenceOf::<Asn1SequenceOf<Asn1Integer>>::decode(&wire, &options()).unwrap();
        assert_eq!(back, nested);
        assert!(
            Asn1SequenceOf::<Asn1SequenceOf<Asn1Integer>>::decode(
                &wire,
                &DecodingOptions::new(1, 1024, 16)
            )
            .is_err()
        );
    }

    #[test]
    fn the_wrong_container_tag_or_element_type_is_refused() {
        for wire in [
            &[0x31, 0x03, 0x02, 0x01, 0x01][..], // SET OF
            &[0x04, 0x03, 0x02, 0x01, 0x01],     // primitive
            &[0x30, 0x03, 0x04, 0x01, 0x01],     // an OCTET STRING among the INTEGERs
        ] {
            let error = Asn1SequenceOf::<Asn1Integer>::decode(wire, &options()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{wire:02X?}");
        }
    }

    #[test]
    fn the_children_limit_applies() {
        let mut wire = Vec::from([0x30, 0x09]);
        wire.extend_from_slice(&[0x02, 0x01, 0x01].repeat(3));
        assert!(
            Asn1SequenceOf::<Asn1Integer>::decode(&wire, &DecodingOptions::new(8, 64, 3)).is_ok()
        );
        assert!(
            Asn1SequenceOf::<Asn1Integer>::decode(&wire, &DecodingOptions::new(8, 64, 2)).is_err()
        );
    }

    #[test]
    fn the_children_limit_applies_to_the_contents_alone_too() {
        let contents = [0x02, 0x01, 0x01].repeat(3);
        let mut context = DecodingContext::new(DecodingOptions::new(8, 64, 2));
        assert!(Asn1SequenceOf::<Asn1Integer>::decode_content(&contents, &mut context).is_err());
    }

    #[test]
    fn the_contents_alone_decode_from_a_slice() {
        let back =
            Asn1SequenceOf::<Asn1Integer>::decode_content(&[0x02, 0x01, 0x05], &mut ber()).unwrap();
        assert_eq!(back, integers(&[5]));
    }

    #[test]
    fn an_implicit_tag_is_forced_to_constructed() {
        let mut writer = Asn1Writer::new(Vec::new());
        integers(&[1])
            .encode_tagged_to_writer(&[0x80], &der(), &mut writer)
            .unwrap();
        assert_eq!(writer.into_inner(), [0xA0, 0x03, 0x02, 0x01, 0x01]);
    }

    fn ber() -> DecodingContext {
        DecodingContext::new(options())
    }
}
