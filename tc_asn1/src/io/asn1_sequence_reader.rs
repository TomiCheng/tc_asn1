use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;

use crate::asn1_error::Asn1Error;
use crate::decoding::tag_len;
use crate::{Asn1Reader, DecodeInner, DecodingContext, Kind, tag};

/// The fields of a SEQUENCE, read one after another from the reader without
/// holding the contents in memory.
///
/// `A` is the [`Asn1Reader`] itself or `&mut Asn1Reader`; `finish` gives it
/// back once the SEQUENCE has ended.
///
/// # Examples
///
/// ```
/// use tc_asn1::io::Asn1SequenceReader;
/// use tc_asn1::{Asn1Boolean, Asn1Integer, Asn1Reader, DecodingContext, DecodingOptions};
///
/// // SEQUENCE { INTEGER 5, BOOLEAN TRUE }
/// let encoding = [0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF];
/// let mut context = DecodingContext::new_der(DecodingOptions::default());
/// let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
/// reader.read()?;
///
/// let mut fields = Asn1SequenceReader::with_reader(&mut reader, &context)?;
/// let number: Asn1Integer = fields.field(&mut context)?;
/// let flag: Asn1Boolean = fields.field(&mut context)?;
/// fields.finish()?;
///
/// assert_eq!(number, Asn1Integer::from(5));
/// assert!(flag.is_true());
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct Asn1SequenceReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    reader: A,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Asn1SequenceReader<R, A> {
    /// Called once `read` has given `Begin`, tagged SEQUENCE.
    pub fn with_reader(reader: A, context: &DecodingContext) -> io::Result<Self> {
        Self::new(reader, tag::SEQUENCE, context)
    }

    /// `tag` is the constructed identifier the SEQUENCE carries, its own or
    /// an IMPLICIT one. Under DER the length must be in the DER form.
    pub fn new(mut reader: A, tag: &[u8], context: &DecodingContext) -> io::Result<Self> {
        if tag.first().is_none_or(|first| first & 0x20 == 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "identifier octets not constructed for a SEQUENCE",
            ));
        }
        let current = reader.borrow_mut();
        let header = current.header();
        if header.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "new only after read gives Begin",
            ));
        }
        if &header[..tag_len(header)] != tag {
            return Err(Asn1Error::UnexpectedTag.into());
        }
        if context.is_der() && !current.is_der_length() {
            return Err(Asn1Error::NotDer.into());
        }
        Ok(Self {
            reader,
            _read: PhantomData,
        })
    }

    /// Decodes the next field as `T`. A SEQUENCE that ends first is
    /// `UnexpectedEof`.
    pub fn field<T: DecodeInner>(&mut self, context: &mut DecodingContext) -> io::Result<T> {
        let reader = self.reader.borrow_mut();
        match reader.read()? {
            Some(Kind::Begin | Kind::Primitive) => T::decode_inner_from_reader(reader, context),
            _ => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }

    /// Reads the end of the SEQUENCE and gives back the reader, past this
    /// value. An element after the last field is `InvalidData`.
    pub fn finish(mut self) -> io::Result<A> {
        match self.reader.borrow_mut().read()? {
            Some(Kind::End) => Ok(self.reader),
            Some(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "elements left after the last field",
            )),
            None => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Asn1Boolean, Asn1Integer, Decode, DecodingOptions};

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
        let mut fields = Asn1SequenceReader::with_reader(&mut reader, &context).unwrap();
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
        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &context).unwrap();
        let number: Asn1Integer = fields.field(&mut context).unwrap();
        assert_eq!(number, Asn1Integer::from(5));
        fields.finish().unwrap();

        let error = Asn1SequenceReader::with_reader(started(&encoding), &der())
            .err()
            .unwrap();
        assert_eq!(asn1_error(error), Asn1Error::NotDer);
    }

    #[test]
    fn a_long_form_length_is_refused_under_der() {
        let encoding = [0x30, 0x81, 0x03, 0x02, 0x01, 0x05];
        assert!(Asn1SequenceReader::with_reader(started(&encoding), &ber()).is_ok());
        let error = Asn1SequenceReader::with_reader(started(&encoding), &der())
            .err()
            .unwrap();
        assert_eq!(asn1_error(error), Asn1Error::NotDer);
    }

    #[test]
    fn an_implicit_tag_is_taken_and_another_tag_is_refused() {
        let encoding = [0xA1, 0x03, 0x02, 0x01, 0x05];
        let mut context = der();
        let mut fields = Asn1SequenceReader::new(started(&encoding), &[0xA1], &context).unwrap();
        let number: Asn1Integer = fields.field(&mut context).unwrap();
        assert_eq!(number, Asn1Integer::from(5));
        fields.finish().unwrap();

        let error = Asn1SequenceReader::with_reader(started(&encoding), &context)
            .err()
            .unwrap();
        assert_eq!(asn1_error(error), Asn1Error::UnexpectedTag);
    }

    #[test]
    fn a_missing_field_is_an_unexpected_end() {
        let encoding = [0x30, 0x03, 0x02, 0x01, 0x05];
        let mut context = der();
        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &context).unwrap();
        let _: Asn1Integer = fields.field(&mut context).unwrap();
        let error = fields.field::<Asn1Integer>(&mut context).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn an_element_after_the_last_field_is_invalid_data() {
        let encoding = [0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06];
        let mut context = der();
        let mut fields = Asn1SequenceReader::with_reader(started(&encoding), &context).unwrap();
        let _: Asn1Integer = fields.field(&mut context).unwrap();
        let error = fields.finish().err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_primitive_tag_or_no_node_is_misuse() {
        let encoding = [0x30, 0x00];
        let error = Asn1SequenceReader::new(started(&encoding), &[0x10], &der())
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        let fresh = Asn1Reader::new(&encoding[..], DecodingOptions::default());
        let error = Asn1SequenceReader::with_reader(fresh, &der())
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn an_owned_reader_comes_back_from_finish() {
        let encoding = [0x30, 0x00, 0x02, 0x01, 0x05];
        let fields = Asn1SequenceReader::with_reader(started(&encoding), &der()).unwrap();
        let mut reader = fields.finish().unwrap();
        let next = Asn1Integer::decode_from_reader(&mut reader).unwrap();
        assert_eq!(next, Asn1Integer::from(5));
    }
}
