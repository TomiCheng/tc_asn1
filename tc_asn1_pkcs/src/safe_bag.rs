//! RFC 7292 4.2 `SafeBag`, one key, certificate, CRL or secret in a PKCS #12 file,
//! with its attributes.
//!
//! ```text
//! SafeBag ::= SEQUENCE {
//!     bagId         BAG-TYPE.&id ({PKCS12BagSet}),
//!     bagValue      [0] EXPLICIT BAG-TYPE.&Type({PKCS12BagSet}{@bagId}),
//!     bagAttributes SET OF PKCS12Attribute OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{Asn1Reader, Asn1Writer};

use core::fmt;
use std::vec::Vec;

use tc_asn1::{
    Asn1Any, Asn1Oid, Asn1SetOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};
use tc_asn1_x500::Attribute;
use tc_zeroize::{Zeroize, ZeroizeOnDrop};

/// The bag type, the bag kept as the octets it was read with, and attributes
/// such as `friendlyName` and `localKeyId`.
///
/// A `keyBag` holds a private key in the clear, and a `secretBag` or
/// `safeContentsBag` may too, so whatever its type the bag is wiped when the
/// value is dropped, including when decoding fails after reading it, and is left
/// out of `Debug`. Other copies are the caller's to protect: the input and
/// encoded output buffers, the `ContentInfo` around the bags, and clones until
/// they are dropped. Equality and hashing are not constant time.
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct SafeBag {
    bag_id: Asn1Oid,
    bag_value: Asn1Any,
    bag_attributes: Option<Asn1SetOf<Attribute>>,
}

impl SafeBag {
    /// The bag type and the bag, without attributes.
    /// Variable time: branches only on the encoding structure.
    pub fn new(bag_id: Asn1Oid, bag_value: Asn1Any) -> Self {
        Self {
            bag_id,
            bag_value,
            bag_attributes: None,
        }
    }

    /// Sets the attributes.
    /// Variable time: branches only on the encoding structure.
    pub fn with_bag_attributes(mut self, bag_attributes: Vec<Attribute>) -> Self {
        self.bag_attributes = Some(Asn1SetOf::new(bag_attributes));
        self
    }

    /// Returns the bag type, such as `pkcs8ShroudedKeyBag`.
    /// Variable time: branches only on the encoding structure.
    pub fn bag_id(&self) -> &Asn1Oid {
        &self.bag_id
    }

    /// Borrows the bag; the caller must protect a key in it.
    /// Variable time: branches only on the encoding structure.
    pub fn bag_value(&self) -> &Asn1Any {
        &self.bag_value
    }

    /// Returns the attributes in construction or wire order, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn bag_attributes(&self) -> Option<&[Attribute]> {
        self.bag_attributes.as_ref().map(Asn1SetOf::members)
    }
}

impl Zeroize for SafeBag {
    /// Wipes the bag; its type and attributes are public. Constant time with
    /// respect to the octets: the work depends only on the capacity.
    fn zeroize(&mut self) {
        self.bag_value.zeroize();
    }
}

impl Drop for SafeBag {
    /// Constant time with respect to the octets: the work depends only on the capacity.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SafeBag {}

impl fmt::Debug for SafeBag {
    /// Variable time: branches only on the encoding structure.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SafeBag {{ bag_id: {}, bag_value: <redacted, {} octets>, bag_attributes: {:?} }}",
            self.bag_id,
            self.bag_value.raw().len(),
            self.bag_attributes()
        )
    }
}

impl DecodeContent for SafeBag {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let bag_id = fields.field(context)?;
        // The bag lives in the container from here on, so an error below drops
        // and wipes it.
        let mut value = Self::new(bag_id, fields.field_explicit([0xa0], context)?);
        value.bag_attributes = fields.field_opt(context)?;
        fields.finish()?;
        Ok(value)
    }
}

impl DecodeInner for SafeBag {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for SafeBag {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.bag_id.encoded_len(rules)
            + Explicit::new(&[0xa0], &self.bag_value).encoded_len(rules)
            + self
                .bag_attributes
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.bag_id.encode_to_writer(rules, out)?;
        Explicit::new(&[0xa0], &self.bag_value).encode_to_writer(rules, out)?;
        if let Some(v) = &self.bag_attributes {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for SafeBag {}

impl Tagged for SafeBag {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for SafeBag {}

impl Encode for SafeBag {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        self.encoded_len_tagged(Self::TAG, rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.encode_tagged_to_writer(Self::TAG, rules, out)
    }
}

#[cfg(test)]
mod tests {
    use std::format;

    use tc_asn1::{Asn1Any, tag};
    use tc_zeroize::{Zeroize, ZeroizeOnDrop};

    use super::SafeBag;
    use crate::Pkcs12Algorithm;

    fn key_bag() -> SafeBag {
        SafeBag::new(
            Pkcs12Algorithm::KEY_BAG.oid(),
            Asn1Any::primitive(tag::OCTET_STRING, &[0xab; 16]),
        )
    }

    #[test]
    fn debug_reports_the_type_and_length_without_revealing_the_bag() {
        assert_eq!(
            format!("{:?}", key_bag()),
            "SafeBag { bag_id: 1.2.840.113549.1.12.10.1.1, \
             bag_value: <redacted, 18 octets>, bag_attributes: None }"
        );
    }

    #[test]
    fn zeroizing_empties_the_bag_and_keeps_its_type() {
        fn wiped_on_drop<T: ZeroizeOnDrop>(_: &T) {}
        let mut bag = key_bag();
        wiped_on_drop(&bag);
        bag.zeroize();
        assert_eq!(bag.bag_value().raw(), &[0x04, 0]);
        assert_eq!(*bag.bag_id(), Pkcs12Algorithm::KEY_BAG.oid());
    }
}
