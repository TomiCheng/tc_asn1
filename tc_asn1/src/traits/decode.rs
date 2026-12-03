use std::io::{self, Read};

use super::decode_inner::read_node;
use crate::{Asn1Reader, DecodeInner, DecodingContext, DecodingOptions};

/// The standalone entry points: a fresh context per call, BER-lenient or
/// DER. Implemented as `impl Decode for T {}` on top of [`DecodeInner`].
///
/// Neither method rejects trailing octets; the returned count says where the
/// value ended, and it is the caller's decision whether anything may follow.
pub trait Decode: DecodeInner {
    /// Accepts every encoding [`DecodeInner`] accepts: definite or
    /// indefinite lengths, non-minimal contents, unsorted SETs.
    fn decode(buff: &[u8], options: &DecodingOptions) -> io::Result<(usize, Self)> {
        let mut reader = Asn1Reader::new(buff, options.clone());
        let value = Self::decode_from_reader(&mut reader)?;
        Ok((buff.len() - reader.into_inner().len(), value))
    }

    /// Enforces DER throughout: any encoding that is valid BER but not the
    /// canonical form is [`Asn1Error::NotDer`](crate::Asn1Error::NotDer).
    fn decode_der(buff: &[u8], options: &DecodingOptions) -> io::Result<(usize, Self)> {
        let mut reader = Asn1Reader::new(buff, options.clone());
        let value = Self::decode_der_from_reader(&mut reader)?;
        Ok((buff.len() - reader.into_inner().len(), value))
    }

    /// Reads the next value from `reader` and decodes it as BER, with a fresh
    /// context under the reader's options. Input that ends before a value
    /// starts is `io::ErrorKind::UnexpectedEof`.
    fn decode_from_reader<R: Read>(reader: &mut Asn1Reader<R>) -> io::Result<Self> {
        let mut context = DecodingContext::new(reader.options().clone());
        read_node(reader)?;
        let result = Self::decode_inner_from_reader(reader, &mut context);
        reader.guard(result)
    }

    /// [`decode_from_reader`](Self::decode_from_reader) under the DER rules:
    /// any encoding that is valid BER but not the canonical form is
    /// [`Asn1Error::NotDer`](crate::Asn1Error::NotDer).
    fn decode_der_from_reader<R: Read>(reader: &mut Asn1Reader<R>) -> io::Result<Self> {
        let mut context = DecodingContext::new_der(reader.options().clone());
        read_node(reader)?;
        let result = Self::decode_inner_from_reader(reader, &mut context);
        reader.guard(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::universal::{Asn1Boolean, Asn1Integer, Asn1SequenceOf};

    #[test]
    fn decode_is_lenient_and_decode_der_is_strict() {
        let options = DecodingOptions::default();
        let wire = [0x01, 0x01, 0x01];
        let (used, value) = Asn1Boolean::decode(&wire, &options).unwrap();
        assert_eq!((used, value.is_true()), (3, true));
        let error = Asn1Boolean::decode_der(&wire, &options).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let (_, value) = Asn1Boolean::decode_der(&[0x01, 0x01, 0xFF], &options).unwrap();
        assert!(value.is_true());
    }

    #[test]
    fn a_long_form_length_where_the_short_form_fits_is_not_der() {
        let options = DecodingOptions::default();
        let wire = [0x02, 0x81, 0x01, 0x05];
        assert!(Asn1Integer::decode(&wire, &options).is_ok());
        let error = Asn1Integer::decode_der(&wire, &options).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let nested = [0x30, 0x81, 0x03, 0x02, 0x01, 0x05];
        assert!(Asn1SequenceOf::<Asn1Integer>::decode(&nested, &options).is_ok());
        assert!(Asn1SequenceOf::<Asn1Integer>::decode_der(&nested, &options).is_err());
    }

    #[test]
    fn decode_from_reader_takes_the_next_value_with_the_reader_options() {
        let input = [0x01, 0x01, 0x01, 0x01, 0x01, 0x01];
        let mut reader = Asn1Reader::new(&input[..], DecodingOptions::default());
        assert!(
            Asn1Boolean::decode_from_reader(&mut reader)
                .unwrap()
                .is_true()
        );
        let error = Asn1Boolean::decode_der_from_reader(&mut reader).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
