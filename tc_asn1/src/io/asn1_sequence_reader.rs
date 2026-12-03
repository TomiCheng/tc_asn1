use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;

use crate::asn1_error::Asn1Error;
use crate::extensions::Asn1ReaderDecode;
use crate::{Asn1Reader, DecodeContent, DecodeInner, DecodingContext, Kind, Tagged, tag};

/// The fields of a SEQUENCE, read one after another from the reader without
/// holding the contents in memory.
///
/// An optional field looks at the next element and, when it carries another
/// tag, leaves it for the next field. `A` is the [`Asn1Reader`] itself or
/// `&mut Asn1Reader`; `finish` gives it back once the SEQUENCE has ended.
///
/// # Examples
///
/// ```
/// use tc_asn1::io::Asn1SequenceReader;
/// use tc_asn1::{Asn1Boolean, Asn1Integer, Asn1Reader, DecodingContext, DecodingOptions};
///
/// // SEQUENCE { INTEGER 5, [0] EXPLICIT BOOLEAN TRUE }
/// let encoding = [0x30, 0x08, 0x02, 0x01, 0x05, 0xA0, 0x03, 0x01, 0x01, 0xFF];
/// let mut context = DecodingContext::new_der(DecodingOptions::default());
/// let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
/// reader.read()?;
///
/// let mut fields = Asn1SequenceReader::with_reader(&mut reader, &context);
/// fields.init()?;
/// let number: Asn1Integer = fields.field(&mut context)?;
/// let flag = fields.field_explicit_opt::<Asn1Boolean>([0xA0], &mut context)?;
/// let other = fields.field_explicit_opt::<Asn1Boolean>([0xA1], &mut context)?;
/// fields.finish()?;
///
/// assert_eq!(number, Asn1Integer::from(5));
/// assert!(flag.is_some_and(|flag| flag.is_true()));
/// assert_eq!(other, None);
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct Asn1SequenceReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    reader: A,
    check: Check,
    next: Next,
    _read: PhantomData<R>,
}

// What init checks of the node the reader is at
enum Check {
    // The identifier octets, and under DER the length form
    Tag { tag: Vec<u8>, der: bool },
    // Only that it is constructed; the caller has checked the identifier
    Contents,
}

// Where the reader stands between fields
enum Next {
    // init has not checked the node yet
    New,
    // The next element has not been read yet
    Unread,
    // An element has been read and an optional field left it for the next
    Pending,
    // The end of the SEQUENCE has been read
    Ended,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Asn1SequenceReader<R, A> {
    /// A SEQUENCE under its universal tag: [`new`](Self::new) with `30`.
    /// Constant time: reads nothing.
    pub fn with_reader(reader: A, context: &DecodingContext) -> Self {
        Self::new(reader, tag::SEQUENCE, context)
    }

    /// `tag` is the constructed identifier the SEQUENCE carries, its own or
    /// an IMPLICIT one; under a DER `context` the length must be in the DER
    /// form. Nothing is checked or read until [`init`](Self::init). Constant
    /// time: reads nothing.
    pub fn new(reader: A, tag: &[u8], context: &DecodingContext) -> Self {
        Self::with_check(
            reader,
            Check::Tag {
                tag: tag.to_vec(),
                der: context.is_der(),
            },
        )
    }

    /// The fields of a constructed value whose identifier the caller has
    /// already checked, such as in
    /// [`decode_content_from_reader`](crate::DecodeContent::decode_content_from_reader)
    /// under an IMPLICIT tag. Nothing is checked or read until
    /// [`init`](Self::init). Constant time: reads nothing.
    pub fn from_contents(reader: A) -> Self {
        Self::with_check(reader, Check::Contents)
    }

    fn with_check(reader: A, check: Check) -> Self {
        Self {
            reader,
            check,
            next: Next::New,
            _read: PhantomData,
        }
    }

    /// Checks the node the reader is at, once `read` has given its `Begin`.
    /// Called once, before the fields. A `tag` that is not constructed, or
    /// no node, is `InvalidInput`; another identifier is `UnexpectedTag`;
    /// under DER a length not in the DER form is `NotDer`. After
    /// [`from_contents`](Self::from_contents) only the node is checked, and a
    /// primitive one is `InvalidData`. Variable time: branches only on the
    /// encoding structure.
    pub fn init(&mut self) -> io::Result<()> {
        if !matches!(self.next, Next::New) {
            return Err(misuse("init once, before the fields"));
        }
        self.reader.borrow().usable()?;
        let result = self.check_node();
        self.guard(result)?;
        self.next = Next::Unread;
        Ok(())
    }

    // The checks init makes of the node the reader is at
    fn check_node(&mut self) -> io::Result<()> {
        let current = self.reader.borrow_mut();
        match &self.check {
            Check::Tag { tag, der } => {
                if tag.first().is_none_or(|first| first & 0x20 == 0) {
                    return Err(misuse("identifier octets not constructed for a SEQUENCE"));
                }
                let found = current.tag();
                if found.is_empty() {
                    return Err(misuse("init only after read gives Begin"));
                }
                if found != tag.as_slice() {
                    return Err(Asn1Error::UnexpectedTag.into());
                }
                if *der && !current.is_der_length() {
                    return Err(Asn1Error::NotDer.into());
                }
            }
            Check::Contents => match current.kind() {
                Some(Kind::Begin) => {}
                Some(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "primitive encoding of a constructed type",
                    ));
                }
                None => return Err(misuse("init only after read gives Begin")),
            },
        }
        Ok(())
    }

    /// A required field: the next element as a `T`. A SEQUENCE that ends
    /// first is `UnexpectedEof`.
    pub fn field<T: DecodeInner>(&mut self, context: &mut DecodingContext) -> io::Result<T> {
        let result = self
            .take()
            .and_then(|reader| T::decode_inner_from_reader(reader, context));
        self.guard(result)
    }

    /// An OPTIONAL field: read only when the next element carries `T::TAG`,
    /// otherwise left for the next field.
    pub fn field_opt<T: DecodeInner + Tagged>(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Option<T>> {
        if self.next_is(T::TAG)? {
            self.field(context).map(Some)
        } else {
            Ok(None)
        }
    }

    /// A field with a DEFAULT: `default` when absent. Under DER a written
    /// value equal to the default is `NotDer` (X.690 §11.5).
    pub fn field_default<T: DecodeInner + Tagged + PartialEq>(
        &mut self,
        default: T,
        context: &mut DecodingContext,
    ) -> io::Result<T> {
        let value = self.field_opt(context)?;
        let result = or_default(value, default, context);
        self.guard(result)
    }

    /// The next element whatever its tag, `None` at the end: for a trailing
    /// OPTIONAL CHOICE.
    pub fn field_any_opt<T: DecodeInner>(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Option<T>> {
        if self.advance()? {
            self.field(context).map(Some)
        } else {
            Ok(None)
        }
    }

    /// A `[n] EXPLICIT T` field; `tag` is the wrapper's (`[0xA0]` for `[0]`),
    /// which must hold exactly one element.
    pub fn field_explicit<T: DecodeInner>(
        &mut self,
        tag: impl AsRef<[u8]>,
        context: &mut DecodingContext,
    ) -> io::Result<T> {
        if !self.next_is(tag.as_ref())? {
            let missing = self.missing();
            return self.guard(Err(missing));
        }
        let result = self
            .take()
            .and_then(|reader| reader.decode_explicit(context));
        self.guard(result)
    }

    /// A `[n] EXPLICIT T OPTIONAL` field: the value inside when the next
    /// element carries `tag`, otherwise `None`, leaving the element for the
    /// next field.
    pub fn field_explicit_opt<T: DecodeInner>(
        &mut self,
        tag: impl AsRef<[u8]>,
        context: &mut DecodingContext,
    ) -> io::Result<Option<T>> {
        if self.next_is(tag.as_ref())? {
            self.field_explicit(tag, context).map(Some)
        } else {
            Ok(None)
        }
    }

    /// [`field_explicit_opt`](Self::field_explicit_opt) for a field with a
    /// DEFAULT. Under DER a written value equal to the default is `NotDer`
    /// (X.690 §11.5).
    pub fn field_explicit_default<T: DecodeInner + PartialEq>(
        &mut self,
        tag: impl AsRef<[u8]>,
        default: T,
        context: &mut DecodingContext,
    ) -> io::Result<T> {
        let value = self.field_explicit_opt(tag, context)?;
        let result = or_default(value, default, context);
        self.guard(result)
    }

    /// A `[n] IMPLICIT T` field; `tag` replaces T's own (`[0x81]` for `[1]`
    /// on a primitive type) and the contents are read as a `T`.
    pub fn field_implicit<T: DecodeContent>(
        &mut self,
        tag: impl AsRef<[u8]>,
        context: &mut DecodingContext,
    ) -> io::Result<T> {
        if !self.next_is(tag.as_ref())? {
            let missing = self.missing();
            return self.guard(Err(missing));
        }
        let result = self.take().and_then(|reader| {
            if context.is_der() && !reader.is_der_length() {
                return Err(Asn1Error::NotDer.into());
            }
            T::decode_content_from_reader(reader, context)
        });
        self.guard(result)
    }

    /// A `[n] IMPLICIT T OPTIONAL` field: the contents decoded as `T` when
    /// the next element carries `tag`, otherwise `None`, leaving the
    /// element for the next field.
    pub fn field_implicit_opt<T: DecodeContent>(
        &mut self,
        tag: impl AsRef<[u8]>,
        context: &mut DecodingContext,
    ) -> io::Result<Option<T>> {
        if self.next_is(tag.as_ref())? {
            self.field_implicit(tag, context).map(Some)
        } else {
            Ok(None)
        }
    }

    /// [`field_implicit_opt`](Self::field_implicit_opt) for a field with a
    /// DEFAULT. Under DER a written value equal to the default is `NotDer`
    /// (X.690 §11.5).
    pub fn field_implicit_default<T: DecodeContent + PartialEq>(
        &mut self,
        tag: impl AsRef<[u8]>,
        default: T,
        context: &mut DecodingContext,
    ) -> io::Result<T> {
        let value = self.field_implicit_opt(tag, context)?;
        let result = or_default(value, default, context);
        self.guard(result)
    }

    /// The identifier octets of the next element without taking it, `None`
    /// at the end: for an OPTIONAL CHOICE, whose alternatives carry several
    /// tags.
    pub fn peek_tag(&mut self) -> io::Result<Option<&[u8]>> {
        if !self.advance()? {
            return Ok(None);
        }
        Ok(Some(self.reader.borrow().tag()))
    }

    /// Reads the end of the SEQUENCE and gives back the reader, past this
    /// value. An element after the last field, one an optional field left
    /// included, is `InvalidData`. Before [`init`](Self::init) it is
    /// `InvalidInput`, as are the field methods.
    pub fn finish(mut self) -> io::Result<A> {
        if self.advance()? {
            return self.guard(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "elements left after the last field",
            )));
        }
        Ok(self.reader)
    }

    // Reads the next element unless one is pending; true when there is one
    fn advance(&mut self) -> io::Result<bool> {
        if let Next::New = self.next {
            return Err(misuse("the fields after init"));
        }
        self.reader.borrow().usable()?;
        if let Next::Unread = self.next {
            self.next = match self.reader.borrow_mut().read()? {
                Some(Kind::End) => Next::Ended,
                Some(_) => Next::Pending,
                None => return self.guard(Err(io::ErrorKind::UnexpectedEof.into())),
            };
        }
        Ok(matches!(self.next, Next::Pending))
    }

    fn next_is(&mut self, tag: &[u8]) -> io::Result<bool> {
        if !self.advance()? {
            return Ok(false);
        }
        Ok(self.reader.borrow().tag() == tag)
    }

    // The reader at the next element, which the caller then decodes
    fn take(&mut self) -> io::Result<&mut Asn1Reader<R>> {
        if !self.advance()? {
            return self.guard(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        self.next = Next::Unread;
        Ok(self.reader.borrow_mut())
    }

    // Leaves the reader failed on an error other than a call out of order
    fn guard<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        self.reader.borrow_mut().guard(result)
    }

    // A required tagged field that is absent: the SEQUENCE ended, or another element is there
    fn missing(&self) -> io::Error {
        match self.next {
            Next::Ended => io::ErrorKind::UnexpectedEof.into(),
            _ => Asn1Error::UnexpectedTag.into(),
        }
    }
}

fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn or_default<T: PartialEq>(
    value: Option<T>,
    default: T,
    context: &DecodingContext,
) -> io::Result<T> {
    match value {
        Some(value) if value == default && context.is_der() => Err(Asn1Error::NotDer.into()),
        Some(value) => Ok(value),
        None => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Asn1BitString, Asn1Boolean, Asn1Integer, Decode, DecodingOptions};

    fn started(encoding: &[u8]) -> Asn1Reader<&[u8]> {
        let mut reader = Asn1Reader::new(encoding, DecodingOptions::default());
        reader.read().unwrap();
        reader
    }

    fn ber() -> DecodingContext {
        DecodingContext::new(DecodingOptions::default())
    }

    fn der() -> DecodingContext {
        DecodingContext::new_der(DecodingOptions::default())
    }

    fn asn1_error(error: io::Error) -> Asn1Error {
        *error
            .get_ref()
            .unwrap()
            .downcast_ref::<Asn1Error>()
            .unwrap()
    }

    #[test]
    fn fields_are_decoded_in_order_and_the_reader_goes_on_after_the_sequence() {
        let encoding = [
            0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF, // SEQUENCE
            0x02, 0x01, 0x07, // the next value
        ];
        let mut reader = started(&encoding);
        let mut context = der();
        let mut fields = Asn1SequenceReader::with_reader(&mut reader, &context);
        fields.init().unwrap();
        let number: Asn1Integer = fields.field(&mut context).unwrap();
        let flag: Asn1Boolean = fields.field(&mut context).unwrap();
        fields.finish().unwrap();
        assert_eq!(number, Asn1Integer::from(5));
        assert!(flag.is_true());
        let next = Asn1Integer::decode_from_reader(&mut reader).unwrap();
        assert_eq!(next, Asn1Integer::from(7));
    }

    #[test]
    fn an_indefinite_length_is_read_under_ber_and_refused_under_der() {
        let encoding = [0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00];
        let mut context = ber();
        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &context);
        fields.init().unwrap();
        let number: Asn1Integer = fields.field(&mut context).unwrap();
        assert_eq!(number, Asn1Integer::from(5));
        fields.finish().unwrap();

        let error = Asn1SequenceReader::with_reader(started(&encoding), &der())
            .init()
            .unwrap_err();
        assert_eq!(asn1_error(error), Asn1Error::NotDer);
    }

    #[test]
    fn a_long_form_length_is_refused_under_der() {
        let encoding = [0x30, 0x81, 0x03, 0x02, 0x01, 0x05];
        assert!(
            Asn1SequenceReader::with_reader(started(&encoding), &ber())
                .init()
                .is_ok()
        );
        let error = Asn1SequenceReader::with_reader(started(&encoding), &der())
            .init()
            .unwrap_err();
        assert_eq!(asn1_error(error), Asn1Error::NotDer);
    }

    #[test]
    fn an_implicit_tag_is_taken_and_another_tag_is_refused() {
        let encoding = [0xA1, 0x03, 0x02, 0x01, 0x05];
        let mut context = der();
        let mut fields = Asn1SequenceReader::new(started(&encoding), &[0xA1], &context);
        fields.init().unwrap();
        let number: Asn1Integer = fields.field(&mut context).unwrap();
        assert_eq!(number, Asn1Integer::from(5));
        fields.finish().unwrap();

        let error = Asn1SequenceReader::with_reader(started(&encoding), &context)
            .init()
            .unwrap_err();
        assert_eq!(asn1_error(error), Asn1Error::UnexpectedTag);
    }

    #[test]
    fn a_missing_field_is_an_unexpected_end() {
        let encoding = [0x30, 0x03, 0x02, 0x01, 0x05];
        let mut context = der();
        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &context);
        fields.init().unwrap();
        let _: Asn1Integer = fields.field(&mut context).unwrap();
        let error = fields.field::<Asn1Integer>(&mut context).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn an_element_after_the_last_field_is_invalid_data() {
        let encoding = [0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06];
        let mut context = der();
        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &context);
        fields.init().unwrap();
        let _: Asn1Integer = fields.field(&mut context).unwrap();
        let error = fields.finish().err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_primitive_tag_or_no_node_is_misuse() {
        let encoding = [0x30, 0x00];
        let error = Asn1SequenceReader::new(started(&encoding), &[0x10], &der())
            .init()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        let fresh = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let error = Asn1SequenceReader::with_reader(fresh, &der())
            .init()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn an_owned_reader_comes_back_from_finish() {
        let encoding = [0x30, 0x00, 0x02, 0x01, 0x05];
        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &der());
        fields.init().unwrap();
        let mut reader = fields.finish().unwrap();
        let next = Asn1Integer::decode_from_reader(&mut reader).unwrap();
        assert_eq!(next, Asn1Integer::from(5));
    }

    #[test]
    fn optional_fields_are_taken_by_tag_and_a_mismatch_is_left_for_the_next_field() {
        // SEQUENCE { INTEGER 5, [1] IMPLICIT BIT STRING, [3] EXPLICIT BOOLEAN }
        let encoding = [
            0x30, 0x0C, 0x02, 0x01, 0x05, 0x81, 0x02, 0x00, 0xAA, 0xA3, 0x03, 0x01, 0x01, 0xFF,
        ];
        let mut context = der();
        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &context);
        fields.init().unwrap();
        let version = fields
            .field_explicit_default([0xA0], Asn1Integer::from(0), &mut context)
            .unwrap();
        let number: Asn1Integer = fields.field(&mut context).unwrap();
        let flag = fields.field_opt::<Asn1Boolean>(&mut context).unwrap();
        let unique = fields
            .field_implicit_opt::<Asn1BitString>([0x81], &mut context)
            .unwrap();
        let other = fields
            .field_implicit_opt::<Asn1BitString>([0x82], &mut context)
            .unwrap();
        let extension = fields
            .field_explicit_opt::<Asn1Boolean>([0xA3], &mut context)
            .unwrap();
        let after = fields.field_any_opt::<Asn1Integer>(&mut context).unwrap();
        fields.finish().unwrap();
        assert_eq!(version, Asn1Integer::from(0));
        assert_eq!(number, Asn1Integer::from(5));
        assert_eq!(flag, None);
        assert_eq!(unique.unwrap().as_bytes(), [0xAA]);
        assert_eq!(other, None);
        assert!(extension.unwrap().is_true());
        assert_eq!(after, None);
    }

    #[test]
    fn an_element_no_optional_field_took_is_refused_by_finish() {
        let encoding = [0x30, 0x03, 0x01, 0x01, 0xFF];
        let mut context = der();
        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &context);
        fields.init().unwrap();
        assert_eq!(fields.field_opt::<Asn1Integer>(&mut context).unwrap(), None);
        let error = fields.finish().err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_required_tagged_field_that_is_absent_is_an_unexpected_tag_or_end() {
        let encoding = [0x30, 0x03, 0x01, 0x01, 0xFF];
        let mut context = der();
        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &context);
        fields.init().unwrap();
        let error = fields
            .field_explicit::<Asn1Boolean>([0xA0], &mut context)
            .err()
            .unwrap();
        assert_eq!(asn1_error(error), Asn1Error::UnexpectedTag);

        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &context);
        fields.init().unwrap();
        let _: Asn1Boolean = fields.field(&mut context).unwrap();
        let error = fields
            .field_implicit::<Asn1BitString>([0x81], &mut context)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn after_an_error_in_the_input_every_field_fails_and_the_reader_underneath_too() {
        let encoding = [0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF];
        let mut context = der();
        let mut reader = started(&encoding);
        let mut fields = Asn1SequenceReader::with_reader(&mut reader, &context);
        fields.init().unwrap();
        let error = fields.field::<Asn1Boolean>(&mut context).err().unwrap();
        assert_eq!(asn1_error(error), Asn1Error::UnexpectedTag);
        let error = fields.field::<Asn1Integer>(&mut context).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(
            fields.peek_tag().err().unwrap().kind(),
            io::ErrorKind::Other
        );
        assert_eq!(fields.finish().err().unwrap().kind(), io::ErrorKind::Other);
        assert_eq!(reader.read().unwrap_err().kind(), io::ErrorKind::Other);
    }

    #[test]
    fn a_call_out_of_order_leaves_the_fields_readable() {
        let encoding = [0x30, 0x03, 0x02, 0x01, 0x05];
        let mut context = der();
        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &context);
        let error = fields.field::<Asn1Integer>(&mut context).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        fields.init().unwrap();
        let five: Asn1Integer = fields.field(&mut context).unwrap();
        assert_eq!(five, Asn1Integer::from(5));
        fields.finish().unwrap();
    }

    #[test]
    fn an_explicit_wrapper_holds_exactly_one_value() {
        let empty = [0x30, 0x02, 0xA0, 0x00];
        let mut context = ber();
        let mut fields = Asn1SequenceReader::with_reader(started(&empty), &context);
        fields.init().unwrap();
        let error = fields
            .field_explicit::<Asn1Integer>([0xA0], &mut context)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);

        let two = [0x30, 0x08, 0xA0, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let mut fields = Asn1SequenceReader::with_reader(started(&two), &context);
        fields.init().unwrap();
        let error = fields
            .field_explicit::<Asn1Integer>([0xA0], &mut context)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_written_default_is_refused_under_der_and_taken_under_ber() {
        let encoding = [0x30, 0x05, 0xA0, 0x03, 0x02, 0x01, 0x00];
        let mut context = ber();
        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &context);
        fields.init().unwrap();
        let version = fields
            .field_explicit_default([0xA0], Asn1Integer::from(0), &mut context)
            .unwrap();
        assert_eq!(version, Asn1Integer::from(0));
        fields.finish().unwrap();

        let mut context = der();
        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &context);
        fields.init().unwrap();
        let error = fields
            .field_explicit_default([0xA0], Asn1Integer::from(0), &mut context)
            .err()
            .unwrap();
        assert_eq!(asn1_error(error), Asn1Error::NotDer);
    }

    #[test]
    fn from_contents_takes_any_constructed_tag_and_refuses_a_primitive_node() {
        let encoding = [0xA5, 0x03, 0x02, 0x01, 0x05];
        let mut context = der();
        let mut fields = Asn1SequenceReader::from_contents(started(&encoding));
        fields.init().unwrap();
        let number: Asn1Integer = fields.field(&mut context).unwrap();
        assert_eq!(number, Asn1Integer::from(5));
        fields.finish().unwrap();

        let error = Asn1SequenceReader::from_contents(started(&[0x85, 0x00]))
            .init()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn peek_tag_shows_the_next_identifier_without_taking_the_element() {
        let encoding = [0x30, 0x03, 0x02, 0x01, 0x05];
        let mut context = der();
        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &context);
        fields.init().unwrap();
        assert_eq!(fields.peek_tag().unwrap(), Some(&[0x02][..]));
        assert_eq!(fields.peek_tag().unwrap(), Some(&[0x02][..]));
        let number: Asn1Integer = fields.field(&mut context).unwrap();
        assert_eq!(number, Asn1Integer::from(5));
        assert_eq!(fields.peek_tag().unwrap(), None);
        fields.finish().unwrap();
    }

    #[test]
    fn tagged_fields_need_a_der_length_under_der() {
        let explicit = [0x30, 0x06, 0xA0, 0x81, 0x03, 0x02, 0x01, 0x05];
        let implicit = [0x30, 0x05, 0x81, 0x81, 0x01, 0x00, 0x00];
        let mut context = der();
        let mut fields = Asn1SequenceReader::with_reader(started(&explicit), &context);
        fields.init().unwrap();
        let error = fields
            .field_explicit::<Asn1Integer>([0xA0], &mut context)
            .err()
            .unwrap();
        assert_eq!(asn1_error(error), Asn1Error::NotDer);
        let mut fields = Asn1SequenceReader::with_reader(started(&implicit), &context);
        fields.init().unwrap();
        let error = fields
            .field_implicit::<Asn1BitString>([0x81], &mut context)
            .err()
            .unwrap();
        assert_eq!(asn1_error(error), Asn1Error::NotDer);
    }

    #[test]
    fn new_reads_nothing_and_the_fields_wait_for_init() {
        let encoding = [0x30, 0x03, 0x02, 0x01, 0x05];
        let mut context = der();
        let mut reader = started(&encoding);
        let mut fields = Asn1SequenceReader::with_reader(&mut reader, &context);
        let error = fields.field::<Asn1Integer>(&mut context).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        fields.init().unwrap();
        let error = fields.init().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let number: Asn1Integer = fields.field(&mut context).unwrap();
        assert_eq!(number, Asn1Integer::from(5));
        fields.finish().unwrap();

        let error = Asn1SequenceReader::with_reader(started(&encoding), &context)
            .finish()
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
