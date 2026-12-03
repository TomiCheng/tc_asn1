use std::io;

use crate::asn1_error::Asn1Error;
use crate::decoding::{check_der_header, tag_len};
use crate::traits::decode_inner::read_node;
use crate::{Asn1Class, Asn1Length, Asn1Reader, Children, DecodeInner, DecodingContext};

/// One TLV borrowed from a buffer, neither copied nor interpreted.
#[derive(Clone, Copy, Debug)]
pub struct Asn1Ref<'a> {
    raw: &'a [u8],
    tag: &'a [u8],
    value: &'a [u8],
    eoc: &'a [u8],
}

impl<'a> Asn1Ref<'a> {
    // raw is a complete TLV already checked; the offsets are where the length, the contents and the end-of-contents octets start
    pub(crate) fn from_validated_parts(
        raw: &'a [u8],
        length_offset: usize,
        value_offset: usize,
        eoc_offset: usize,
    ) -> Self {
        Self {
            raw,
            tag: &raw[..length_offset],
            value: &raw[value_offset..eoc_offset],
            eoc: &raw[eoc_offset..],
        }
    }

    /// Reads the TLV at the start of `buff`; octets after it are left alone.
    pub fn parse(buff: &'a [u8], context: &mut DecodingContext) -> io::Result<Self> {
        let mut reader = Asn1Reader::new(buff, context.options().clone());
        read_node(&mut reader)?;
        if context.is_der() {
            check_der_header(&reader)?;
        }
        let header = reader.header();
        let (tag_end, value_start) = (tag_len(header), header.len());
        let eoc_len = match reader.length() {
            Some(Asn1Length::Indefinite) => 2,
            _ => 0,
        };
        reader.skip()?;
        let end = buff.len() - reader.into_inner().len();
        Ok(Self::from_validated_parts(
            &buff[..end],
            tag_end,
            value_start,
            end - eoc_len,
        ))
    }

    /// The whole TLV, end-of-contents octets included: what a signature covers.
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// The identifier octets, one for tag numbers up to 30.
    pub fn tag(&self) -> &'a [u8] {
        self.tag
    }

    /// The class bits of [`tag`](Self::tag).
    pub fn class(&self) -> Asn1Class {
        Asn1Class::of(self.tag[0])
    }

    /// Whether the constructed bit `0x20` of [`tag`](Self::tag) is set.
    pub fn is_constructed(&self) -> bool {
        self.tag[0] & 0x20 != 0
    }

    /// The contents octets, without the end-of-contents octets.
    pub fn value(&self) -> &'a [u8] {
        self.value
    }

    /// The length of [`raw`](Self::raw): what to skip to reach the next
    /// element.
    pub fn total_len(&self) -> usize {
        self.raw.len()
    }

    /// `00 00` after an indefinite length, empty otherwise.
    pub fn eoc(&self) -> &'a [u8] {
        self.eoc
    }

    /// The elements inside a constructed value, one level deeper; none for a
    /// primitive one.
    pub fn children<'b>(&self, context: &'b mut DecodingContext) -> io::Result<Children<'a, 'b>> {
        let contents = if self.is_constructed() {
            self.value
        } else {
            &[]
        };
        Children::from_contents(contents, context)
    }

    /// This element as a `T`, which must take all of it.
    pub fn decode_as<T: DecodeInner>(&self, context: &mut DecodingContext) -> io::Result<T> {
        T::decode_inner(self.raw, context).map(|(_, value)| value)
    }

    /// `UnexpectedTag` unless the identifier is `tag`; for chaining after
    /// [`parse`](Self::parse).
    pub fn assert_tag(self, tag: &[u8]) -> io::Result<Self> {
        if self.tag != tag {
            return Err(Asn1Error::UnexpectedTag.into());
        }
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1_error::asn1_result;
    use crate::{Asn1Integer, Asn1OctetString, Asn1SequenceOf, DecodingOptions};

    fn ber() -> DecodingContext {
        DecodingContext::new(DecodingOptions::default())
    }

    fn der() -> DecodingContext {
        DecodingContext::new_der(DecodingOptions::default())
    }

    #[test]
    fn a_definite_length_element_is_split_into_tag_and_contents() {
        let wire = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0xFF];
        let element = Asn1Ref::parse(&wire, &mut ber()).unwrap();
        assert_eq!(element.raw(), &wire[..8]);
        assert_eq!(element.tag(), [0x30]);
        assert_eq!(element.value(), &wire[2..8]);
        assert_eq!(element.eoc(), &[] as &[u8]);
        assert_eq!(element.total_len(), 8);
        assert!(element.is_constructed());

        let mut long = vec![0x04, 0x82, 0x01, 0x00];
        long.extend_from_slice(&[0xAA; 256]);
        let element = Asn1Ref::parse(&long, &mut der()).unwrap();
        assert_eq!((element.value().len(), element.total_len()), (256, 260));
        assert!(!element.is_constructed());
    }

    #[test]
    fn the_parts_are_borrowed_from_the_buffer() {
        let wire = [0x30, 0x03, 0x02, 0x01, 0x05];
        let element = Asn1Ref::parse(&wire, &mut ber()).unwrap();
        assert!(std::ptr::eq(element.raw().as_ptr(), wire.as_ptr()));
        assert!(std::ptr::eq(element.value().as_ptr(), wire[2..].as_ptr()));
    }

    #[test]
    fn the_class_comes_from_the_top_two_bits() {
        for (first, class) in [
            (0x30, Asn1Class::Universal),
            (0x41, Asn1Class::Application),
            (0xA0, Asn1Class::ContextSpecific),
            (0xC1, Asn1Class::Private),
        ] {
            let wire = [first, 0x00];
            assert_eq!(Asn1Ref::parse(&wire, &mut ber()).unwrap().class(), class);
        }
    }

    #[test]
    fn an_indefinite_length_runs_to_the_end_of_contents_octets() {
        let wire = [
            0x30, 0x80, 0x24, 0x80, 0x04, 0x01, 0xAA, 0x00, 0x00, 0x00, 0x00, 0xFF,
        ];
        let element = Asn1Ref::parse(&wire, &mut ber()).unwrap();
        assert_eq!(element.value(), &wire[2..9]);
        assert_eq!(element.eoc(), [0x00, 0x00]);
        assert_eq!(element.total_len(), 11);
        assert!(matches!(
            asn1_result(Asn1Ref::parse(&wire, &mut der())),
            Err(Asn1Error::NotDer)
        ));
    }

    #[test]
    fn a_primitive_indefinite_length_is_invalid_and_a_short_buffer_an_unexpected_end() {
        let error = Asn1Ref::parse(&[0x04, 0x80, 0x00, 0x00], &mut ber()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        for wire in [
            &[][..],
            &[0x30, 0x80, 0x02, 0x01, 0x01],
            &[0x30, 0x80],
            &[0x30, 0x80, 0x00],
            &[0x04, 0x03, 0xAA],
        ] {
            let error = Asn1Ref::parse(wire, &mut ber()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{wire:02X?}");
        }
    }

    #[test]
    fn der_checks_only_the_header() {
        assert!(matches!(
            asn1_result(Asn1Ref::parse(&[0x02, 0x81, 0x01, 0x05], &mut der())),
            Err(Asn1Error::NotDer)
        ));
        assert!(matches!(
            asn1_result(Asn1Ref::parse(&[0x24, 0x03, 0x04, 0x01, 0xAA], &mut der())),
            Err(Asn1Error::NotDer)
        ));
        // Contents are not checked: an INTEGER with an extra leading zero is still borrowed
        assert!(Asn1Ref::parse(&[0x02, 0x02, 0x00, 0x05], &mut der()).is_ok());
    }

    #[test]
    fn decode_as_and_assert_tag_check_the_type() {
        let wire = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let element = Asn1Ref::parse(&wire, &mut ber())
            .unwrap()
            .assert_tag(&[0x30])
            .unwrap();
        let fields: Asn1SequenceOf<Asn1Integer> = element.decode_as(&mut ber()).unwrap();
        assert_eq!(
            fields.elements(),
            [Asn1Integer::from(1), Asn1Integer::from(2)]
        );
        assert!(matches!(
            asn1_result(element.decode_as::<Asn1OctetString>(&mut ber())),
            Err(Asn1Error::UnexpectedTag)
        ));
        assert!(matches!(
            asn1_result(element.assert_tag(&[0x31])),
            Err(Asn1Error::UnexpectedTag)
        ));
    }
}
