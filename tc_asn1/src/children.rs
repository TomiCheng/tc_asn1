use std::io;

use crate::asn1_error::Asn1Error;
use crate::decoding_context::DepthScope;
use crate::{Asn1Ref, DecodeContent, DecodeInner, DecodingContext, Tagged};

/// The elements of a constructed value, one level deeper: an [`Iterator`]
/// over them, plus the reads a SEQUENCE needs for its fields. An optional
/// field peeks first and leaves a mismatch for the next field.
pub struct Children<'a, 'b> {
    rest: &'a [u8],
    remaining: usize,
    oversized: bool,
    scope: DepthScope<'b>,
    // The element peek read and next has not taken yet
    lookahead: Option<Asn1Ref<'a>>,
}

impl<'a, 'b> Children<'a, 'b> {
    /// The elements in contents octets without an outer tag or length, such as
    /// the fields under an IMPLICIT tag.
    pub fn from_contents(rest: &'a [u8], context: &'b mut DecodingContext) -> io::Result<Self> {
        let mut scope = context.enter()?;
        let options = scope.context().options();
        let (remaining, oversized) = (
            options.max_children(),
            rest.len() > options.max_content_len(),
        );
        Ok(Self {
            rest,
            remaining,
            oversized,
            scope,
            lookahead: None,
        })
    }

    /// The context at this depth, for decoding an element by hand.
    pub fn context(&mut self) -> &mut DecodingContext {
        self.scope.context()
    }

    /// The next element without taking it; `None` at the end.
    pub fn peek(&mut self) -> io::Result<Option<Asn1Ref<'a>>> {
        if self.lookahead.is_none() {
            self.lookahead = self.advance().transpose()?;
        }
        Ok(self.lookahead)
    }

    /// A required field: the next element as a `T`;
    /// `io::ErrorKind::UnexpectedEof` when there is none.
    pub fn get<T: DecodeInner>(&mut self) -> io::Result<T> {
        self.required()?.decode_as(self.context())
    }

    /// An OPTIONAL field: read only when the next element carries `T::TAG`.
    pub fn get_opt<T: DecodeInner + Tagged>(&mut self) -> io::Result<Option<T>> {
        match self.peek()? {
            Some(child) if child.tag() == T::TAG => self.get().map(Some),
            _ => Ok(None),
        }
    }

    /// A field with a DEFAULT: under DER a value equal to the default must not
    /// be written (X.690 §11.5).
    pub fn get_default<T: DecodeInner + Tagged + PartialEq>(
        &mut self,
        default: T,
    ) -> io::Result<T> {
        let value = self.get_opt::<T>()?;
        self.or_default(value, default)
    }

    /// The next element whatever its tag, `None` at the end: for a trailing
    /// OPTIONAL CHOICE.
    pub fn get_any_opt<T: DecodeInner>(&mut self) -> io::Result<Option<T>> {
        match self.peek()? {
            Some(_) => self.get().map(Some),
            None => Ok(None),
        }
    }

    /// A `[n] EXPLICIT T` field; `tag` is the wrapper's (`[0xA0]` for `[0]`),
    /// which must hold exactly one element.
    pub fn get_explicit<T: DecodeInner>(&mut self, tag: impl AsRef<[u8]>) -> io::Result<T> {
        let wrapper = self.required()?.assert_tag(tag.as_ref())?;
        self.unwrap_explicit(wrapper)
    }

    /// A `[n] EXPLICIT T OPTIONAL` field, `tag` being the wrapper's
    /// identifier octets (`[0xA0]` for `[0]`): the value inside when the
    /// next element carries that tag, `None` otherwise, leaving the element
    /// for the next field. The wrapper must hold exactly one element.
    /// Variable time: branches only on the encoding structure.
    pub fn get_explicit_opt<T: DecodeInner>(
        &mut self,
        tag: impl AsRef<[u8]>,
    ) -> io::Result<Option<T>> {
        match self.take_if_tagged(tag.as_ref())? {
            Some(wrapper) => self.unwrap_explicit(wrapper).map(Some),
            None => Ok(None),
        }
    }

    /// [`get_explicit_opt`](Self::get_explicit_opt) for a field with a
    /// DEFAULT: `default` when the wrapper is absent. Under DER a written
    /// value equal to the default is `NotDer` (X.690 §11.5).
    /// Variable time: branches only on the encoding structure.
    pub fn get_explicit_default<T: DecodeInner + PartialEq>(
        &mut self,
        tag: impl AsRef<[u8]>,
        default: T,
    ) -> io::Result<T> {
        let value = self.get_explicit_opt::<T>(tag)?;
        self.or_default(value, default)
    }

    /// A `[n] IMPLICIT T` field; `tag` replaces T's own and the contents are
    /// read as a `T`.
    pub fn get_implicit<T: DecodeContent>(&mut self, tag: impl AsRef<[u8]>) -> io::Result<T> {
        let element = self.required()?.assert_tag(tag.as_ref())?;
        T::decode_content(element.value(), self.context())
    }

    /// A `[n] IMPLICIT T OPTIONAL` field, `tag` being the identifier octets
    /// that replace `T`'s own (`[0x81]` for `[1]` on a primitive type): the
    /// contents decoded as `T` when the next element carries that tag,
    /// `None` otherwise, leaving the element for the next field.
    /// Variable time: branches only on the encoding structure.
    pub fn get_implicit_opt<T: DecodeContent>(
        &mut self,
        tag: impl AsRef<[u8]>,
    ) -> io::Result<Option<T>> {
        match self.take_if_tagged(tag.as_ref())? {
            Some(element) => T::decode_content(element.value(), self.context()).map(Some),
            None => Ok(None),
        }
    }

    /// [`get_implicit_opt`](Self::get_implicit_opt) for a field with a
    /// DEFAULT: `default` when the field is absent, leaving a nonmatching
    /// element for the next field. Under DER a written value equal to the
    /// default is `NotDer` (X.690 §11.5).
    /// Variable time: branches only on the encoding structure.
    pub fn get_implicit_default<T: DecodeContent + PartialEq>(
        &mut self,
        tag: impl AsRef<[u8]>,
        default: T,
    ) -> io::Result<T> {
        let value = self.get_implicit_opt::<T>(tag)?;
        self.or_default(value, default)
    }

    /// Checks that every element has been read.
    pub fn end(mut self) -> io::Result<()> {
        match self.next().transpose()? {
            None => Ok(()),
            Some(_) => Err(invalid("elements left after the last field")),
        }
    }

    /// Every remaining element as a `T`, in order.
    pub fn collect_all<T: DecodeInner>(&mut self) -> io::Result<Vec<T>> {
        let mut items = Vec::new();
        while let Some(child) = self.next() {
            items.push(child?.decode_as(self.context())?);
        }
        Ok(items)
    }

    fn required(&mut self) -> io::Result<Asn1Ref<'a>> {
        self.next()
            .unwrap_or_else(|| Err(io::ErrorKind::UnexpectedEof.into()))
    }

    fn take_if_tagged(&mut self, tag: &[u8]) -> io::Result<Option<Asn1Ref<'a>>> {
        Ok(match self.peek()? {
            Some(child) if child.tag() == tag => self.lookahead.take(),
            _ => None,
        })
    }

    fn unwrap_explicit<T: DecodeInner>(&mut self, wrapper: Asn1Ref<'a>) -> io::Result<T> {
        let mut inner = wrapper.children(self.context())?;
        let value = inner.get()?;
        inner.end()?;
        Ok(value)
    }

    fn or_default<T: PartialEq>(&mut self, value: Option<T>, default: T) -> io::Result<T> {
        match value {
            Some(value) if value == default && self.context().is_der() => {
                Err(Asn1Error::NotDer.into())
            }
            Some(value) => Ok(value),
            None => Ok(default),
        }
    }

    fn advance(&mut self) -> Option<io::Result<Asn1Ref<'a>>> {
        if self.rest.is_empty() {
            return None;
        }
        let result = if self.oversized {
            Err(invalid("content length exceeds the limit"))
        } else if self.remaining == 0 {
            Err(invalid("too many children"))
        } else {
            Asn1Ref::parse(self.rest, self.scope.context())
        };
        match result {
            Ok(child) => {
                self.remaining -= 1;
                self.rest = &self.rest[child.total_len()..];
                Some(Ok(child))
            }
            Err(error) => {
                // Nothing more is read after an error
                self.rest = &[];
                Some(Err(error))
            }
        }
    }
}

impl<'a> Iterator for Children<'a, '_> {
    type Item = io::Result<Asn1Ref<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.lookahead.take() {
            Some(child) => Some(Ok(child)),
            None => self.advance(),
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1_error::asn1_result;
    use crate::{
        Asn1Any, Asn1Boolean, Asn1Integer, Asn1Null, Asn1OctetString, Asn1SequenceOf, Asn1SetOf,
        DecodingOptions,
    };

    fn ber() -> DecodingContext {
        DecodingContext::new(DecodingOptions::default())
    }

    fn der() -> DecodingContext {
        DecodingContext::new_der(DecodingOptions::default())
    }

    fn kind<T>(result: io::Result<T>) -> io::ErrorKind {
        result.err().expect("an error").kind()
    }

    #[test]
    fn children_are_read_in_order_with_lookahead_for_the_optional_ones() {
        // SEQUENCE { INTEGER 1, OCTET STRING AA, NULL }
        let wire = [0x30, 0x08, 0x02, 0x01, 0x01, 0x04, 0x01, 0xAA, 0x05, 0x00];
        let mut context = ber();
        let element = Asn1Ref::parse(&wire, &mut context).unwrap();
        let mut children = element.children(&mut context).unwrap();
        assert_eq!(children.context().depth(), 1);
        assert_eq!(children.peek().unwrap().unwrap().tag(), [0x02]);
        // The one taken is the one peeked
        assert_eq!(children.next().unwrap().unwrap().tag(), [0x02]);
        // The next is 04, left in place
        assert!(children.get_opt::<Asn1Integer>().unwrap().is_none());
        assert_eq!(
            children.get_opt::<Asn1OctetString>().unwrap(),
            Some(Asn1OctetString::new(&[0xAA]))
        );
        assert_eq!(children.get::<Asn1Null>().unwrap(), Asn1Null);
        assert!(children.get_any_opt::<Asn1Any>().unwrap().is_none());
        assert_eq!(
            kind(children.get::<Asn1Null>()),
            io::ErrorKind::UnexpectedEof
        );
        children.end().unwrap();
        assert_eq!(context.depth(), 0);

        let mut children = element.children(&mut context).unwrap();
        children.get::<Asn1Integer>().unwrap();
        assert_eq!(kind(children.end()), io::ErrorKind::InvalidData);
        let primitive = Asn1Ref::parse(&[0x02, 0x01, 0x01], &mut context).unwrap();
        assert!(primitive.children(&mut context).unwrap().next().is_none());
    }

    #[test]
    fn an_element_that_fails_to_parse_is_reported_by_peek_and_ends_the_walk() {
        let mut context = ber();
        let mut children = Children::from_contents(&[0x02, 0x05, 0x01], &mut context).unwrap();
        assert_eq!(
            kind(children.get_opt::<Asn1Integer>()),
            io::ErrorKind::UnexpectedEof
        );
        assert!(children.next().is_none());
    }

    #[test]
    fn a_default_written_out_is_ber_only() {
        let written = [0x30, 0x03, 0x01, 0x01, 0x00];
        let mut context = ber();
        let element = Asn1Ref::parse(&written, &mut context).unwrap();
        let mut children = element.children(&mut context).unwrap();
        assert_eq!(
            children.get_default(Asn1Boolean::from(false)).unwrap(),
            Asn1Boolean::from(false)
        );
        let mut context = der();
        let element = Asn1Ref::parse(&written, &mut context).unwrap();
        let mut children = element.children(&mut context).unwrap();
        assert!(matches!(
            asn1_result(children.get_default(Asn1Boolean::from(false))),
            Err(Asn1Error::NotDer)
        ));
        let mut context = der();
        let element = Asn1Ref::parse(&[0x30, 0x00], &mut context).unwrap();
        let mut children = element.children(&mut context).unwrap();
        assert_eq!(
            children.get_default(Asn1Boolean::from(false)).unwrap(),
            Asn1Boolean::from(false)
        );
    }

    #[test]
    fn explicit_reads_one_wrapped_value_and_preserves_the_next_field() {
        let wire = [0x30, 0x07, 0xA0, 0x03, 0x02, 0x01, 0x07, 0x05, 0x00];
        for mut context in [ber(), der()] {
            let element = Asn1Ref::parse(&wire, &mut context).unwrap();
            let mut children = element.children(&mut context).unwrap();
            children.peek().unwrap().unwrap();
            assert_eq!(
                children.get_explicit::<Asn1Integer>([0xA0]).unwrap(),
                Asn1Integer::from(7)
            );
            assert_eq!(children.context().depth(), 1);
            assert_eq!(children.get::<Asn1Null>().unwrap(), Asn1Null);
            children.end().unwrap();
            assert_eq!(context.depth(), 0);
        }
    }

    #[test]
    fn explicit_rejects_missing_wrong_or_extra_elements() {
        for (wire, expected) in [
            (&[0x30, 0x00][..], io::ErrorKind::UnexpectedEof),
            (&[0x30, 0x02, 0xA0, 0x00], io::ErrorKind::UnexpectedEof),
            (
                &[0x30, 0x05, 0xA1, 0x03, 0x02, 0x01, 0x07],
                io::ErrorKind::InvalidData,
            ),
            (
                &[0x30, 0x04, 0xA0, 0x02, 0x05, 0x00],
                io::ErrorKind::InvalidData,
            ),
            (
                &[0x30, 0x08, 0xA0, 0x06, 0x02, 0x01, 0x07, 0x02, 0x01, 0x08],
                io::ErrorKind::InvalidData,
            ),
            (
                &[0x30, 0x03, 0xA0, 0x01, 0x02],
                io::ErrorKind::UnexpectedEof,
            ),
        ] {
            let mut context = ber();
            let element = Asn1Ref::parse(wire, &mut context).unwrap();
            let mut children = element.children(&mut context).unwrap();
            assert_eq!(
                kind(children.get_explicit::<Asn1Integer>([0xA0])),
                expected,
                "{wire:02X?}"
            );
            assert_eq!(children.context().depth(), 1);
        }
    }

    #[test]
    fn explicit_default_is_ber_only_when_written_out() {
        let wire = [0x30, 0x05, 0xA0, 0x03, 0x02, 0x01, 0x00];
        for (mut context, rejected) in [(ber(), false), (der(), true)] {
            let element = Asn1Ref::parse(&wire, &mut context).unwrap();
            let mut children = element.children(&mut context).unwrap();
            let value = children.get_explicit_default([0xA0], Asn1Integer::from(0));
            assert_eq!(value.is_err(), rejected);
        }
    }

    #[test]
    fn implicit_reads_contents_and_preserves_the_next_field() {
        let wire = [0x30, 0x05, 0x81, 0x01, 0x07, 0x05, 0x00];
        for mut context in [ber(), der()] {
            let element = Asn1Ref::parse(&wire, &mut context).unwrap();
            let mut children = element.children(&mut context).unwrap();
            children.peek().unwrap().unwrap();
            assert_eq!(
                children.get_implicit::<Asn1Integer>([0x81]).unwrap(),
                Asn1Integer::from(7)
            );
            assert_eq!(children.get::<Asn1Null>().unwrap(), Asn1Null);
            children.end().unwrap();
        }
    }

    #[test]
    fn implicit_propagates_tag_structure_and_contents_errors() {
        for (wire, expected) in [
            (&[0x30, 0x00][..], io::ErrorKind::UnexpectedEof),
            (&[0x30, 0x03, 0x82, 0x01, 0x07], io::ErrorKind::InvalidData),
            (&[0x30, 0x02, 0x81, 0x01], io::ErrorKind::UnexpectedEof),
            (&[0x30, 0x02, 0x81, 0x00], io::ErrorKind::InvalidData),
        ] {
            let mut context = ber();
            let element = Asn1Ref::parse(wire, &mut context).unwrap();
            let mut children = element.children(&mut context).unwrap();
            assert_eq!(
                kind(children.get_implicit::<Asn1Integer>([0x81])),
                expected,
                "{wire:02X?}"
            );
        }
    }

    #[test]
    fn implicit_keeps_the_contexts_der_contents_rules() {
        // TRUE under BER, DER wants FF
        let wire = [0x30, 0x03, 0x81, 0x01, 0x01];
        for (mut context, accepted) in [(ber(), true), (der(), false)] {
            let element = Asn1Ref::parse(&wire, &mut context).unwrap();
            let mut children = element.children(&mut context).unwrap();
            assert_eq!(
                children.get_implicit::<Asn1Boolean>([0x81]).is_ok(),
                accepted
            );
        }
    }

    #[test]
    fn implicit_default_leaves_a_nonmatching_field_in_place() {
        for wire in [&[0x30, 0x00][..], &[0x30, 0x02, 0x05, 0x00]] {
            for mut context in [ber(), der()] {
                let element = Asn1Ref::parse(wire, &mut context).unwrap();
                let mut children = element.children(&mut context).unwrap();
                assert_eq!(
                    children
                        .get_implicit_default([0x81], Asn1Boolean::from(false))
                        .unwrap(),
                    Asn1Boolean::from(false)
                );
                if wire.len() > 2 {
                    assert_eq!(children.get::<Asn1Null>().unwrap(), Asn1Null);
                }
                children.end().unwrap();
            }
        }
    }

    #[test]
    fn implicit_default_checks_written_values_under_ber_and_der() {
        for (contents, ber_value, der_value) in [
            (0x00, Some(false), None),
            (0xFF, Some(true), Some(true)),
            (0x01, Some(true), None),
        ] {
            let wire = [0x30, 0x03, 0x81, 0x01, contents];
            for (mut context, expected) in [(ber(), ber_value), (der(), der_value)] {
                let element = Asn1Ref::parse(&wire, &mut context).unwrap();
                let mut children = element.children(&mut context).unwrap();
                let value = children
                    .get_implicit_default([0x81], Asn1Boolean::from(false))
                    .ok();
                assert_eq!(value, expected.map(Asn1Boolean::from));
            }
        }
    }

    #[test]
    fn from_contents_reads_fields_and_restores_the_previous_depth() {
        let mut context = ber();
        let mut parent = context.enter().unwrap();
        {
            let mut fields =
                Children::from_contents(&[0x02, 0x01, 0x01, 0x02, 0x01, 0x02], parent.context())
                    .unwrap();
            assert_eq!(fields.context().depth(), 2);
            assert_eq!(fields.get::<Asn1Integer>().unwrap(), Asn1Integer::from(1));
            assert_eq!(fields.get::<Asn1Integer>().unwrap(), Asn1Integer::from(2));
            fields.end().unwrap();
        }
        assert_eq!(parent.context().depth(), 1);
    }

    #[test]
    fn from_contents_rejects_entering_past_the_depth_limit() {
        let mut context = DecodingContext::new(DecodingOptions::new(1, 1024, 16));
        let mut parent = context.enter().unwrap();
        assert_eq!(
            kind(Children::from_contents(&[], parent.context())),
            io::ErrorKind::InvalidData
        );
        assert_eq!(parent.context().depth(), 1);
    }

    #[test]
    fn from_contents_enforces_the_child_count_and_content_length_limits() {
        let three = [0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03];
        let mut context = DecodingContext::new(DecodingOptions::new(32, 1024, 2));
        {
            let mut fields = Children::from_contents(&three, &mut context).unwrap();
            assert_eq!(
                kind(fields.collect_all::<Asn1Integer>()),
                io::ErrorKind::InvalidData
            );
        }
        assert_eq!(context.depth(), 0);

        let mut context = DecodingContext::new(DecodingOptions::new(32, 8, 16));
        let mut fields = Children::from_contents(&three, &mut context).unwrap();
        assert_eq!(
            kind(fields.get::<Asn1Integer>()),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn from_contents_keeps_der_header_checks() {
        let mut context = der();
        let mut fields = Children::from_contents(&[0x02, 0x81, 0x01, 0x01], &mut context).unwrap();
        assert!(matches!(
            asn1_result(fields.get::<Asn1Integer>()),
            Err(Asn1Error::NotDer)
        ));
    }

    #[test]
    fn implicit_containers_decode_their_contents() {
        let wire = [0x30, 0x08, 0xA1, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let expected = [Asn1Integer::from(1), Asn1Integer::from(2)];
        for mut context in [ber(), der()] {
            let element = Asn1Ref::parse(&wire, &mut context).unwrap();
            let mut fields = element.children(&mut context).unwrap();
            let sequence = fields
                .get_implicit::<Asn1SequenceOf<Asn1Integer>>([0xA1])
                .unwrap();
            assert_eq!(sequence.elements(), expected);
            fields.end().unwrap();

            let mut fields = element.children(&mut context).unwrap();
            let set = fields
                .get_implicit_opt::<Asn1SetOf<Asn1Integer>>([0xA1])
                .unwrap()
                .unwrap();
            assert_eq!(set.members(), expected);
            fields.end().unwrap();
            assert_eq!(context.depth(), 0);
        }
    }
}
