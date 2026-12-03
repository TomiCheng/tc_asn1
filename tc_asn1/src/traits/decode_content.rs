use std::io::{self, Read};

use crate::{Asn1Length, Asn1Reader, Asn1Writer, DecodingContext, Kind};

/// Reads the contents octets of an encoding, the identifier and length
/// having been read by the caller.
///
/// This is the layer IMPLICIT tagging works at, as in
/// [`Children::get_implicit_opt`](crate::Children::get_implicit_opt): the
/// tag on the wire is not the type's own, so only the contents can be handed
/// over. Types with DER contents rules (BOOLEAN, BIT STRING, REAL, the time
/// types) check them when `context.is_der()` and return
/// [`Asn1Error::NotDer`](crate::Asn1Error::NotDer) on a violation.
///
/// A type supplies [`decode_content_from_reader`](Self::decode_content_from_reader)
/// and says with [`CONSTRUCTED`](Self::CONSTRUCTED) which form it takes;
/// [`decode_content`](Self::decode_content) on a slice is provided on top of
/// them. A primitive type, whose contents are needed whole anyway, may
/// override `decode_content` to parse the slice without copying it.
pub trait DecodeContent: Sized {
    /// Whether the contents are a series of values, as for a SEQUENCE, rather
    /// than octets read whole, as for an INTEGER.
    const CONSTRUCTED: bool;

    /// Decodes the contents of the value `reader` is at, after a
    /// [`read`](crate::Asn1Reader::read) that gave its node, and reads them
    /// to their end: the contents octets of a primitive, the values up to and
    /// including [`Kind::End`] of a constructed value. The identifier is not
    /// checked, since under IMPLICIT tagging it is not the type's own. A node
    /// of the other form is `io::ErrorKind::InvalidData`, a reader at no node
    /// `InvalidInput`.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self>;

    /// `value` is exactly the contents octets. The provided method reads them
    /// through [`decode_content_from_reader`](Self::decode_content_from_reader)
    /// and refuses octets left over.
    fn decode_content(value: &[u8], context: &mut DecodingContext) -> io::Result<Self> {
        let len = Asn1Length::Definite(value.len() as u64);
        let mut header = Asn1Writer::new(Vec::new());
        if Self::CONSTRUCTED {
            header.begin(&[0xA0], len)?;
        } else {
            header.primitive(&[0x80], len)?;
        }
        let header = header.into_inner();
        let mut reader = Asn1Reader::new(header.as_slice().chain(value), context.options().clone());
        reader.read()?;
        let decoded = Self::decode_content_from_reader(&mut reader, context)?;
        if reader.read()?.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "contents left after the value",
            ));
        }
        Ok(decoded)
    }
}

/// The contents octets of the primitive value `reader` is at, read whole:
/// the body of `decode_content_from_reader` for a primitive type.
pub(crate) fn read_primitive_contents<R: Read>(reader: &mut Asn1Reader<R>) -> io::Result<Vec<u8>> {
    let len = match (reader.kind(), reader.length()) {
        (Some(Kind::Primitive), Some(Asn1Length::Definite(len))) => len,
        (Some(_), _) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "constructed encoding of a primitive type",
            ));
        }
        (None, _) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "decode_content_from_reader only after read gives Begin or Primitive",
            ));
        }
    };
    let len = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "value too long"))?;
    let mut value = vec![0; len];
    let mut filled = 0;
    while filled < len {
        let count = reader.value(&mut value[filled..])?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "part of the value was already read",
            ));
        }
        filled += count;
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DecodeInner;
    use crate::DecodingOptions;
    use crate::universal::{Asn1Integer, Asn1Null, Asn1SequenceOf};

    fn ber() -> DecodingContext {
        DecodingContext::new(DecodingOptions::default())
    }

    #[test]
    fn contents_decode_from_a_slice_or_from_the_reader_after_read() {
        assert_eq!(
            Asn1Integer::decode_content(&[0x00, 0x80], &mut ber()).unwrap(),
            Asn1Integer::from(128)
        );

        let input = [0x30, 0x06, 0x02, 0x02, 0x00, 0x80, 0x05, 0x00];
        let mut reader = Asn1Reader::new(&input[..], DecodingOptions::default());
        assert_eq!(reader.read().unwrap(), Some(Kind::Begin));
        assert_eq!(reader.read().unwrap(), Some(Kind::Primitive));
        let integer = Asn1Integer::decode_content_from_reader(&mut reader, &mut ber()).unwrap();
        assert_eq!(integer, Asn1Integer::from(128));
        assert_eq!(reader.read().unwrap(), Some(Kind::Primitive));
        Asn1Null::decode_content_from_reader(&mut reader, &mut ber()).unwrap();
        assert_eq!(reader.read().unwrap(), Some(Kind::End));
    }

    #[test]
    fn a_constructed_node_or_no_node_is_refused() {
        let input = [0x30, 0x00];
        let mut reader = Asn1Reader::new(&input[..], DecodingOptions::default());
        let error = Asn1Null::decode_content_from_reader(&mut reader, &mut ber()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        reader.read().unwrap();
        let error = Asn1Null::decode_content_from_reader(&mut reader, &mut ber()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_constructed_type_decodes_contents_from_a_slice_through_its_reader_method() {
        let list = Asn1SequenceOf::<Asn1Integer>::decode_content(
            &[0x02, 0x01, 0x05, 0x02, 0x01, 0x06],
            &mut ber(),
        )
        .unwrap();
        assert_eq!(
            list.elements(),
            [Asn1Integer::from(5), Asn1Integer::from(6)]
        );
    }

    #[test]
    fn contents_the_reader_method_leaves_unread_are_refused_by_the_slice_method() {
        struct FirstOnly;
        impl DecodeContent for FirstOnly {
            const CONSTRUCTED: bool = true;

            fn decode_content_from_reader<R: Read>(
                reader: &mut Asn1Reader<R>,
                context: &mut DecodingContext,
            ) -> io::Result<Self> {
                reader.read()?;
                Asn1Integer::decode_inner_from_reader(reader, context)?;
                Ok(Self)
            }
        }
        let error = FirstOnly::decode_content(&[0x02, 0x01, 0x05, 0x02, 0x01, 0x06], &mut ber())
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn malformed_contents_are_invalid_data() {
        let error = Asn1Null::decode_content(&[0x00], &mut ber()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let error = Asn1Integer::decode_content(&[0x00, 0x01], &mut ber()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
