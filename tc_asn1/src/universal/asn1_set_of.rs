use std::hash::{Hash, Hasher};
use std::io::{self, Read, Write};

use super::Asn1SequenceOf;
use crate::traits::decode_inner::expect_tag;
use crate::traits::encode_tagged::{
    constructed_tag, default_encode_tagged_to_writer, default_encoded_len_tagged,
};
use crate::{
    Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged,
};

/// A homogeneous SET OF. Construction and decoding keep the given order; CER
/// and DER write the members sorted by their encodings (X.690 §11.6), BER
/// writes them as stored.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1Integer, Asn1SetOf, Encode, EncodingOptions};
///
/// let set = Asn1SetOf::new(vec![Asn1Integer::from(2), Asn1Integer::from(1)]);
///
/// // DER sorts by encoding; BER writes the members as given.
/// let der = set.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der, [0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);
/// let ber = set.encode_to_vec(&EncodingOptions::BER)?;
/// assert_eq!(ber, [0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01]);
///
/// // The order is not part of the value.
/// assert_eq!(set, Asn1SetOf::new(vec![Asn1Integer::from(1), Asn1Integer::from(2)]));
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug)]
pub struct Asn1SetOf<T> {
    members: Vec<T>,
}

impl<T: Encode> PartialEq for Asn1SetOf<T> {
    fn eq(&self, other: &Self) -> bool {
        matches!(
            (self.encode_to_vec(&EncodingOptions::DER), other.encode_to_vec(&EncodingOptions::DER)),
            (Ok(a), Ok(b)) if a == b
        )
    }
}

impl<T: Encode> Eq for Asn1SetOf<T> {}

impl<T: Encode> Hash for Asn1SetOf<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        if let Ok(der) = self.encode_to_vec(&EncodingOptions::DER) {
            der.hash(state);
        }
    }
}

impl<T> Asn1SetOf<T> {
    /// The identifier octets, [`tag::SET`](crate::tag::SET).
    pub const TAG: &'static [u8] = super::tag::SET;

    /// From the members in any order; CER and DER sort them on output.
    pub fn new(members: Vec<T>) -> Self {
        Self { members }
    }

    /// The members in the stored order: the order given to `new` or the
    /// wire order, not the sorted one.
    pub fn members(&self) -> &[T] {
        &self.members
    }

    /// [`members`](Self::members), owned.
    pub fn into_members(self) -> Vec<T> {
        self.members
    }
}

// The contents are read as for SEQUENCE OF; only the tag differs
impl<T: DecodeInner> DecodeContent for Asn1SetOf<T> {
    fn decode_content(value: &[u8], context: &mut DecodingContext) -> io::Result<Self> {
        Asn1SequenceOf::<T>::decode_content(value, context)
            .map(|list| Self::new(list.into_elements()))
    }

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Asn1SequenceOf::<T>::decode_content_from_reader(reader, context)
            .map(|list| Self::new(list.into_elements()))
    }
}

impl<T: DecodeInner> DecodeInner for Asn1SetOf<T> {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        expect_tag(reader, Self::TAG, context)?;
        Self::decode_content_from_reader(reader, context)
    }
}

impl<T: DecodeInner> Decode for Asn1SetOf<T> {}

impl<T: Encode> EncodeContent for Asn1SetOf<T> {
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if !rules.is_canonical() {
            for member in &self.members {
                member.encode_to_writer(rules, out)?;
            }
            return Ok(());
        }
        // DER and CER sort by the encoded octets (X.690 §11.6)
        let mut encodings = self
            .members
            .iter()
            .map(|member| member.encode_to_vec(rules))
            .collect::<io::Result<Vec<_>>>()?;
        encodings.sort();
        for encoding in &encodings {
            out.raw(encoding)?;
        }
        Ok(())
    }

    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.members.iter().fold(0u64, |sum, member| {
            sum.saturating_add(member.encoded_len(rules))
        })
    }
}

impl<T> Tagged for Asn1SetOf<T> {
    const TAG: &'static [u8] = Self::TAG;
}

impl<T: Encode> EncodeTagged for Asn1SetOf<T> {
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

impl<T: Encode> Encode for Asn1SetOf<T> {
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

#[cfg(feature = "zeroize")]
impl<T: tc_zeroize::Zeroize> tc_zeroize::Zeroize for Asn1SetOf<T> {
    fn zeroize(&mut self) {
        tc_zeroize::Zeroize::zeroize(&mut self.members);
    }
}

#[cfg(test)]
mod tests {
    use std::hash::{Hash, Hasher};

    use super::Asn1SetOf;
    use crate::asn1_error::{Asn1Error, asn1_result};
    use crate::{
        Asn1Integer, Asn1OctetString, Decode, DecodingOptions, Encode, EncodingOptions,
        EncodingType, LengthForm,
    };

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    fn rules(encoding: EncodingType) -> EncodingOptions {
        EncodingOptions::new(encoding)
    }

    fn integers(values: &[i32]) -> Asn1SetOf<Asn1Integer> {
        Asn1SetOf::new(values.iter().map(|n| Asn1Integer::from(*n)).collect())
    }

    struct Fnv(u64);
    impl Hasher for Fnv {
        fn finish(&self) -> u64 {
            self.0
        }
        fn write(&mut self, bytes: &[u8]) {
            for byte in bytes {
                self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3);
            }
        }
    }
    fn fnv<T: Hash>(value: &T) -> u64 {
        let mut hasher = Fnv(0xcbf2_9ce4_8422_2325);
        value.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn der_and_cer_sort_by_encoding_and_ber_keeps_the_stored_order() {
        let set = integers(&[2, 1]);
        assert_eq!(
            set.encode_to_vec(&rules(EncodingType::Der)).unwrap(),
            [0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]
        );
        assert_eq!(
            set.encode_to_vec(&rules(EncodingType::Cer)).unwrap(),
            [0x31, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00, 0x00]
        );
        for form in [LengthForm::Definite, LengthForm::Indefinite] {
            let ber = set.encode_to_vec(&rules(EncodingType::Ber(form))).unwrap();
            assert_eq!(&ber[2..8], &[0x02, 0x01, 0x02, 0x02, 0x01, 0x01]);
        }
        assert_eq!(set.members()[0], Asn1Integer::from(2));
    }

    #[test]
    fn the_sort_compares_encodings_as_octet_strings_not_values() {
        let set = integers(&[-1, 256, 2]);
        assert_eq!(
            set.encode_to_vec(&rules(EncodingType::Der)).unwrap(),
            [
                0x31, 0x0A, 0x02, 0x01, 0x02, 0x02, 0x01, 0xFF, 0x02, 0x02, 0x01, 0x00
            ]
        );
        let set = Asn1SetOf::new(vec![
            Asn1OctetString::new(&[0x01, 0x00]),
            Asn1OctetString::new(&[0x01]),
        ]);
        assert_eq!(
            set.encode_to_vec(&rules(EncodingType::Der)).unwrap(),
            [0x31, 0x07, 0x04, 0x01, 0x01, 0x04, 0x02, 0x01, 0x00]
        );
    }

    #[test]
    fn equality_and_hashing_ignore_the_stored_order() {
        let a = integers(&[1, 2, 3]);
        let b = integers(&[3, 1, 2]);
        assert_eq!(a, b);
        assert_eq!(fnv(&a), fnv(&b));
        assert_ne!(a, integers(&[1, 2]));
        assert_ne!(a, integers(&[1, 2, 3, 3]));
    }

    #[test]
    fn decoding_keeps_the_wire_order_and_re_encodes_sorted() {
        let unsorted = [0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01];
        let (used, set) = Asn1SetOf::<Asn1Integer>::decode(&unsorted, &options()).unwrap();
        assert_eq!(used, 8);
        assert_eq!(set.members(), [Asn1Integer::from(2), Asn1Integer::from(1)]);
        assert_eq!(
            set.encode_to_vec(&rules(EncodingType::Der)).unwrap(),
            [0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]
        );
        assert_eq!(set.into_members().len(), 2);
        let (_, empty) = Asn1SetOf::<Asn1Integer>::decode(&[0x31, 0x00], &options()).unwrap();
        assert!(empty.members().is_empty());
    }

    #[test]
    fn the_wrong_container_tag_or_member_type_is_refused() {
        for wire in [
            &[0x30, 0x03, 0x02, 0x01, 0x01][..], // SEQUENCE OF
            &[0x11, 0x03, 0x02, 0x01, 0x01],     // primitive
            &[0x31, 0x03, 0x04, 0x01, 0x01],     // an OCTET STRING among the INTEGERs
        ] {
            assert!(
                matches!(
                    asn1_result(Asn1SetOf::<Asn1Integer>::decode(wire, &options())),
                    Err(Asn1Error::UnexpectedTag)
                ),
                "{wire:02X?}"
            );
        }
    }
}
