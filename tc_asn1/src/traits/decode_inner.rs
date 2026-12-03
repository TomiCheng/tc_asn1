use std::io::{self, Read};

use super::encode_tagged::length_octets;
use crate::asn1_error::Asn1Error;
use crate::{Asn1Length, Asn1Reader, DecodingContext};

/// Reads one complete TLV under the type's own tag, inside a decoding
/// already in progress.
///
/// Every type implements this; it is what a SEQUENCE calls for each of its
/// fields, through [`Children`](crate::Children). The tag is checked here
/// (a mismatch is [`Asn1Error::UnexpectedTag`](crate::Asn1Error::UnexpectedTag)), the length is read and the
/// contents are decoded, with the caller's context carrying the nesting
/// depth and the DER flag along.
pub trait DecodeInner: Sized {
    /// Decodes the TLV at the start of `buff`, ignoring what follows, and
    /// returns the number of octets it took together with the value.
    fn decode_inner(buff: &[u8], context: &mut DecodingContext) -> io::Result<(usize, Self)> {
        let mut reader = Asn1Reader::new(buff, context.options().clone());
        read_node(&mut reader)?;
        let value = Self::decode_inner_from_reader(&mut reader, context)?;
        Ok((buff.len() - reader.into_inner().len(), value))
    }

    /// Decodes the value `reader` is at, whose header a
    /// [`read`](crate::Asn1Reader::read) has just given, checking its tag and
    /// reading it to its end. Every type supplies this; reading the header
    /// first lets a caller look at the tag before choosing the type.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self>;
}

pub(crate) fn read_node<R: Read>(reader: &mut Asn1Reader<R>) -> io::Result<()> {
    if reader.read()?.is_none() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

pub(crate) fn expect_tag<R: Read>(
    reader: &Asn1Reader<R>,
    tag: &[u8],
    context: &DecodingContext,
) -> io::Result<()> {
    let header = reader.header();
    if !header.starts_with(tag) {
        return Err(Asn1Error::UnexpectedTag.into());
    }
    if context.is_der() {
        check_der_length(reader, tag.len())?;
    }
    Ok(())
}

// Under DER a length is always definite and in the shortest form (X.690 §10.1)
pub(crate) fn check_der_length<R: Read>(reader: &Asn1Reader<R>, tag_len: usize) -> io::Result<()> {
    let shortest = match reader.length() {
        Some(Asn1Length::Definite(len)) => {
            (reader.header().len() - tag_len) as u64 == length_octets(len)
        }
        _ => false,
    };
    if !shortest {
        return Err(Asn1Error::NotDer.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DecodingOptions;
    use crate::universal::{Asn1Boolean, Asn1Integer, Asn1Null};

    fn ber() -> DecodingContext {
        DecodingContext::new(DecodingOptions::default())
    }

    #[test]
    fn decode_inner_reads_one_tlv_and_says_how_much_it_used() {
        let input = [0x02, 0x02, 0x00, 0x80, 0x05, 0x00];
        let (used, integer) = Asn1Integer::decode_inner(&input, &mut ber()).unwrap();
        assert_eq!((used, integer), (4, Asn1Integer::from(128)));
        let (used, _) = Asn1Null::decode_inner(&input[used..], &mut ber()).unwrap();
        assert_eq!(used, 2);
    }

    #[test]
    fn values_decode_one_after_another_from_the_reader() {
        let input = [0x01, 0x01, 0xFF, 0x05, 0x00];
        let mut reader = Asn1Reader::new(&input[..], DecodingOptions::default());
        reader.read().unwrap();
        let boolean = Asn1Boolean::decode_inner_from_reader(&mut reader, &mut ber()).unwrap();
        assert!(boolean.is_true());
        reader.read().unwrap();
        Asn1Null::decode_inner_from_reader(&mut reader, &mut ber()).unwrap();
        assert_eq!(reader.read().unwrap(), None);
    }

    #[test]
    fn another_tag_or_no_value_is_refused() {
        let error = Asn1Boolean::decode_inner(&[0x02, 0x01, 0x01], &mut ber()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let error = Asn1Null::decode_inner(&[], &mut ber()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
