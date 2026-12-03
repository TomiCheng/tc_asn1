//! RFC 5280 §4.2.1.10 `GeneralSubtree`, one entry of a name constraint.
//!
//! ```text
//! GeneralSubtree ::= SEQUENCE {
//!     base     GeneralName,
//!     minimum  [0] BaseDistance DEFAULT 0,
//!     maximum  [1] BaseDistance OPTIONAL }
//!
//! BaseDistance ::= INTEGER (0..MAX)
//! ```
//!
//! A name space: every name under `base`. X.509 lets `minimum` and
//! `maximum` narrow that to a band of levels below the base; RFC 5280
//! requires `minimum` to be 0 and `maximum` to be absent, so the whole
//! subtree always counts. Both fields are therefore checked on decoding,
//! never written, and not kept.
//!
//! What "under" means for each kind of name (a DNS suffix, a mailbox or
//! host, a URI's host, an address inside a mask, a DN prefix) is the
//! validator's business; here an iPAddress base is only required to carry
//! a mask, 8 octets for IPv4 and 32 for IPv6.
use std::fmt;
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1Error, Asn1Integer, Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner,
    DecodingContext, Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::name::GeneralName;

const MINIMUM: &[u8] = &[0x80];
const MAXIMUM: &[u8] = &[0x81];

/// A name space rooted at one name.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_x509::{ext::GeneralSubtree, name::GeneralName};
///
/// // Every host under example.com.
/// let subtree = GeneralSubtree::new(GeneralName::dns_name("example.com")?)?;
/// assert_eq!(subtree.to_string(), "DNS:example.com");
///
/// let der = subtree.encode_to_vec(&EncodingOptions::DER)?;
/// let (_, back) = GeneralSubtree::decode(&der, &DecodingOptions::default())?;
/// assert_eq!(back.base(), subtree.base());
///
/// // An address base is a network: address and mask.
/// assert!(GeneralSubtree::new(GeneralName::ip_address(&[10, 0, 0, 0, 255, 0, 0, 0])).is_ok());
/// // An address alone, without a mask, is refused.
/// assert!(GeneralSubtree::new(GeneralName::ip_address(&[10, 0, 0, 1])).is_err());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct GeneralSubtree {
    base: GeneralName,
}

impl GeneralSubtree {
    /// An iPAddress base without a mask (any length but 8 or 32) is
    /// `MalformedValue`; every other kind is taken as given.
    pub fn new(base: GeneralName) -> io::Result<Self> {
        let unmasked = matches!(
            &base,
            GeneralName::IpAddress(octets) if !matches!(octets.as_bytes().len(), 8 | 32)
        );
        if unmasked {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self { base })
    }

    /// The name the subtree is rooted at.
    pub fn base(&self) -> &GeneralName {
        &self.base
    }
}

/// The base as [`GeneralName`] prints it.
impl fmt::Display for GeneralSubtree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.base)
    }
}

impl DecodeContent for GeneralSubtree {
    const CONSTRUCTED: bool = true;

    /// A `minimum` other than 0 or a `maximum` at all is `MalformedValue`,
    /// as is an address base without a mask. Variable time: branches only
    /// on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let base = fields.field(context)?;
        let minimum = fields.field_implicit_default(MINIMUM, Asn1Integer::from(0), context)?;
        let maximum = fields.field_implicit_opt::<Asn1Integer>(MAXIMUM, context)?;
        fields.finish()?;
        if minimum != Asn1Integer::from(0) || maximum.is_some() {
            return Err(Asn1Error::MalformedValue.into());
        }
        Self::new(base)
    }
}

impl DecodeInner for GeneralSubtree {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl Decode for GeneralSubtree {}

impl Tagged for GeneralSubtree {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeContent for GeneralSubtree {
    /// The base alone: `minimum` is its DEFAULT and `maximum` is absent.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.base.encoded_len(rules)
    }

    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.base.encode_to_writer(rules, out)
    }
}

impl EncodeTagged for GeneralSubtree {}

impl Encode for GeneralSubtree {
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

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use crate::test_util::{Failure, failure};

    use tc_asn1::{Asn1Error, Decode, DecodingOptions, Encode, EncodingOptions};

    use super::GeneralSubtree;
    use crate::name::GeneralName;

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn a_subtree_is_its_base_alone_on_the_wire() {
        let subtree = GeneralSubtree::new(GeneralName::dns_name("x.tw").unwrap()).unwrap();
        let der = subtree.encode_to_vec(&EncodingOptions::DER).unwrap();
        assert_eq!(der, b"\x30\x06\x82\x04x.tw");
        let (used, back) = GeneralSubtree::decode(&der, &options()).unwrap();
        assert_eq!((used, &back), (der.len(), &subtree));
        assert_eq!(back.to_string(), "DNS:x.tw");
        assert_eq!(
            GeneralSubtree::decode_der(&der, &options()).unwrap().1,
            subtree
        );
    }

    #[test]
    fn a_written_minimum_of_zero_is_ber_only_and_anything_else_is_rejected() {
        let zero = b"\x30\x09\x82\x04x.tw\x80\x01\x00";
        let (_, back) = GeneralSubtree::decode(zero, &options()).unwrap();
        assert_eq!(back.base(), &GeneralName::dns_name("x.tw").unwrap());
        assert!(matches!(
            failure(GeneralSubtree::decode_der(zero, &options())),
            Err(Failure::Asn1(Asn1Error::NotDer))
        ));
        for wire in [
            &b"\x30\x09\x82\x04x.tw\x80\x01\x01"[..], // minimum 1
            b"\x30\x09\x82\x04x.tw\x81\x01\x02",      // maximum 2
        ] {
            assert!(
                matches!(
                    failure(GeneralSubtree::decode(wire, &options())),
                    Err(Failure::Asn1(Asn1Error::MalformedValue))
                ),
                "{wire:02X?}"
            );
        }
    }

    #[test]
    fn an_address_base_needs_a_mask() {
        for octets in [&[10, 0, 0, 0, 255, 0, 0, 0][..], &[0; 32]] {
            assert!(GeneralSubtree::new(GeneralName::ip_address(octets)).is_ok());
        }
        for octets in [&[10, 0, 0, 1][..], &[0; 16], &[1, 2, 3]] {
            assert!(matches!(
                failure(GeneralSubtree::new(GeneralName::ip_address(octets))),
                Err(Failure::Asn1(Asn1Error::MalformedValue))
            ));
        }
        assert!(matches!(
            failure(GeneralSubtree::decode(
                b"\x30\x06\x87\x04\x0a\x00\x00\x01",
                &options()
            )),
            Err(Failure::Asn1(Asn1Error::MalformedValue))
        ));
    }

    #[test]
    fn a_missing_base_or_a_stray_field_is_rejected() {
        assert!(matches!(
            failure(GeneralSubtree::decode(b"\x30\x00", &options())),
            Err(Failure::Kind(ErrorKind::UnexpectedEof))
        ));
        assert!(matches!(
            failure(GeneralSubtree::decode(
                b"\x30\x08\x82\x04x.tw\x05\x00",
                &options()
            )),
            Err(Failure::Kind(ErrorKind::InvalidData))
        ));
    }
}
