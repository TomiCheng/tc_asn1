use std::io::{self, Read};

use crate::{Asn1Length, Asn1Reader, DecodingContext, Kind};

/// Reads the contents octets of a primitive encoding, the tag and length
/// having been consumed by the caller.
///
/// This is the layer the IMPLICIT tagging helper
/// ([`Children::get_implicit_opt`](crate::Children::get_implicit_opt)) uses:
/// the tag on the wire is not the type's own, so only the contents can be
/// handed over. Types with DER contents rules (BOOLEAN, BIT STRING, REAL,
/// the time types) check them when `context.is_der()` and return
/// [`Asn1Error::NotDer`](crate::Asn1Error::NotDer) on a violation.
pub trait DecodeContent: Sized {
    /// `value` is exactly the contents octets. Implementations check the
    /// contents against `context.options()` (the length limit) and, under
    /// DER, the canonical form.
    fn decode_content(value: &[u8], context: &mut DecodingContext) -> io::Result<Self>;

    /// Reads the contents of the primitive value `reader` is at, after a
    /// [`read`](crate::Asn1Reader::read) that gave `Primitive`, and decodes
    /// them with [`decode_content`](Self::decode_content). A constructed value
    /// is `io::ErrorKind::InvalidData`, a reader at no value `InvalidInput`.
    /// The provided method reads the whole contents into memory first.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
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
        Self::decode_content(&value, context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DecodingOptions;
    use crate::universal::{Asn1Integer, Asn1Null};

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
    fn malformed_contents_are_invalid_data() {
        let error = Asn1Null::decode_content(&[0x00], &mut ber()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let error = Asn1Integer::decode_content(&[0x00, 0x01], &mut ber()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
