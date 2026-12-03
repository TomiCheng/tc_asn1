use std::io::{self, Read};

use crate::asn1_error::Asn1Error;
use crate::decoding::tag_len;
use crate::{Asn1Reader, DecodeContent, DecodeInner, DecodingContext, Kind};

/// Decoding of the value an [`Asn1Reader`] is at, for a type reading itself
/// or one alternative of a CHOICE, where no [`Asn1SequenceReader`] is in
/// hand.
///
/// Each method is called once [`read`](Asn1Reader::read) has given the
/// node. Variable time: branches only on the encoding structure.
///
/// [`Asn1SequenceReader`]: crate::io::Asn1SequenceReader
///
/// # Examples
///
/// ```
/// use tc_asn1::extensions::Asn1ReaderDecode;
/// use tc_asn1::{Asn1Boolean, Asn1Reader, DecodingContext, DecodingOptions};
///
/// // [0] EXPLICIT BOOLEAN TRUE
/// let encoding = [0xA0, 0x03, 0x01, 0x01, 0xFF];
/// let mut context = DecodingContext::new_der(DecodingOptions::default());
/// let mut reader = Asn1Reader::new(&encoding[..], DecodingOptions::default());
/// reader.read()?;
///
/// let flag: Asn1Boolean = reader.decode_explicit(&mut context)?;
/// assert!(flag.is_true());
/// # Ok::<(), std::io::Error>(())
/// ```
pub trait Asn1ReaderDecode {
    /// The identifier octets of the current node, or `&[]` when
    /// [`header`](Asn1Reader::header) is empty.
    fn tag(&self) -> &[u8];

    /// The contents of the current node decoded as a `T`, once the caller
    /// has checked its identifier. Under DER a length not in the DER form
    /// is [`Asn1Error::NotDer`].
    fn decode_contents<T: DecodeContent>(&mut self, context: &mut DecodingContext)
    -> io::Result<T>;

    /// The value under identifier `tag` (its own or an IMPLICIT one), its
    /// contents read as a `T`. Another identifier is
    /// [`Asn1Error::UnexpectedTag`]; under DER a length not in the DER form
    /// is [`Asn1Error::NotDer`].
    fn decode_tagged<T: DecodeContent>(
        &mut self,
        tag: &[u8],
        context: &mut DecodingContext,
    ) -> io::Result<T>;

    /// The one value inside the EXPLICIT wrapper, whose identifier the
    /// caller has checked. An empty wrapper is `UnexpectedEof` and a second
    /// element `InvalidData`; under DER a length not in the DER form is
    /// [`Asn1Error::NotDer`].
    fn decode_explicit<T: DecodeInner>(&mut self, context: &mut DecodingContext) -> io::Result<T>;
}

impl<R: Read> Asn1ReaderDecode for Asn1Reader<R> {
    fn tag(&self) -> &[u8] {
        let header = self.header();
        if header.is_empty() {
            return &[];
        }
        &header[..tag_len(header)]
    }

    fn decode_contents<T: DecodeContent>(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<T> {
        self.usable()?;
        let result = if context.is_der() && !self.is_der_length() {
            Err(Asn1Error::NotDer.into())
        } else {
            T::decode_content_from_reader(self, context)
        };
        self.guard(result)
    }

    fn decode_tagged<T: DecodeContent>(
        &mut self,
        tag: &[u8],
        context: &mut DecodingContext,
    ) -> io::Result<T> {
        self.usable()?;
        if tag.is_empty() || self.tag() != tag {
            return self.guard(Err(Asn1Error::UnexpectedTag.into()));
        }
        self.decode_contents(context)
    }

    fn decode_explicit<T: DecodeInner>(&mut self, context: &mut DecodingContext) -> io::Result<T> {
        self.usable()?;
        let result = explicit(self, context);
        self.guard(result)
    }
}

// The one value inside the EXPLICIT wrapper the reader is at
fn explicit<R: Read, T: DecodeInner>(
    reader: &mut Asn1Reader<R>,
    context: &mut DecodingContext,
) -> io::Result<T> {
    if context.is_der() && !reader.is_der_length() {
        return Err(Asn1Error::NotDer.into());
    }
    let value = match reader.read()? {
        Some(Kind::Begin | Kind::Primitive) => T::decode_inner_from_reader(reader, context)?,
        _ => return Err(io::ErrorKind::UnexpectedEof.into()),
    };
    match reader.read()? {
        Some(Kind::End) => Ok(value),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "elements left after the value in an EXPLICIT tag",
        )),
        None => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Asn1Integer, DecodingOptions};

    fn decode<T>(
        encoding: &[u8],
        der: bool,
        f: impl FnOnce(&mut Asn1Reader<&[u8]>, &mut DecodingContext) -> io::Result<T>,
    ) -> io::Result<T> {
        let options = DecodingOptions::default();
        let mut context = if der {
            DecodingContext::new_der(options.clone())
        } else {
            DecodingContext::new(options.clone())
        };
        let mut reader = Asn1Reader::new(encoding, options);
        reader.read()?;
        f(&mut reader, &mut context)
    }

    fn asn1_error(error: io::Error) -> Option<Asn1Error> {
        error.get_ref()?.downcast_ref::<Asn1Error>().copied()
    }

    #[test]
    fn decode_tagged_reads_the_contents_under_an_own_or_implicit_tag() {
        let own: Asn1Integer = decode(&[0x02, 0x01, 0x05], true, |r, c| {
            r.decode_tagged(&[0x02], c)
        })
        .unwrap();
        assert_eq!(own, Asn1Integer::from(5));
        let implicit: Asn1Integer = decode(&[0x80, 0x01, 0x05], true, |r, c| {
            r.decode_tagged(&[0x80], c)
        })
        .unwrap();
        assert_eq!(implicit, Asn1Integer::from(5));
    }

    #[test]
    fn decode_tagged_refuses_another_tag_and_a_long_length_under_der() {
        let error = decode(&[0x02, 0x01, 0x05], false, |r, c| {
            r.decode_tagged::<Asn1Integer>(&[0x80], c)
        })
        .unwrap_err();
        assert_eq!(asn1_error(error), Some(Asn1Error::UnexpectedTag));
        let long = [0x02, 0x81, 0x01, 0x05];
        assert!(
            decode(&long, false, |r, c| r
                .decode_tagged::<Asn1Integer>(&[0x02], c))
            .is_ok()
        );
        let error = decode(&long, true, |r, c| {
            r.decode_tagged::<Asn1Integer>(&[0x02], c)
        })
        .unwrap_err();
        assert_eq!(asn1_error(error), Some(Asn1Error::NotDer));
    }

    #[test]
    fn decode_explicit_takes_exactly_one_value_from_the_wrapper() {
        let value: Asn1Integer = decode(&[0xA0, 0x03, 0x02, 0x01, 0x05], true, |r, c| {
            r.decode_explicit(c)
        })
        .unwrap();
        assert_eq!(value, Asn1Integer::from(5));
        let error = decode(&[0xA0, 0x00], true, |r, c| {
            r.decode_explicit::<Asn1Integer>(c)
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        let two = [0xA0, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06];
        let error = decode(&two, true, |r, c| r.decode_explicit::<Asn1Integer>(c)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn decode_explicit_refuses_a_long_wrapper_length_under_der() {
        let long = [0xA0, 0x81, 0x03, 0x02, 0x01, 0x05];
        assert!(decode(&long, false, |r, c| r.decode_explicit::<Asn1Integer>(c)).is_ok());
        let error = decode(&long, true, |r, c| r.decode_explicit::<Asn1Integer>(c)).unwrap_err();
        assert_eq!(asn1_error(error), Some(Asn1Error::NotDer));
    }

    #[test]
    fn tag_returns_the_identifier_octets_or_empty() {
        let options = DecodingOptions::default();
        let mut reader = Asn1Reader::new(&[0x30, 0x00][..], options.clone());
        assert_eq!(reader.tag(), &[]);
        reader.read().unwrap();
        assert_eq!(reader.tag(), &[0x30]);
        reader.read().unwrap();
        assert_eq!(reader.tag(), &[]);

        let mut multi = Asn1Reader::new(&[0x9F, 0x1F, 0x00][..], options);
        multi.read().unwrap();
        assert_eq!(multi.tag(), &[0x9F, 0x1F]);
    }

    #[test]
    fn decode_contents_decodes_without_checking_tag_and_enforces_der_length() {
        let value: Asn1Integer =
            decode(&[0x80, 0x01, 0x05], true, |r, c| r.decode_contents(c)).unwrap();
        assert_eq!(value, Asn1Integer::from(5));

        let long = [0x80, 0x81, 0x01, 0x05];
        assert!(decode(&long, false, |r, c| r.decode_contents::<Asn1Integer>(c)).is_ok());
        let error = decode(&long, true, |r, c| r.decode_contents::<Asn1Integer>(c)).unwrap_err();
        assert_eq!(asn1_error(error), Some(Asn1Error::NotDer));
    }
}
