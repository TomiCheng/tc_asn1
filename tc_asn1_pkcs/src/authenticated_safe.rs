//! RFC 7292 §4.1 `AuthenticatedSafe`, the contents of a PKCS #12 file: a sequence
//! of plain, encrypted or enveloped `ContentInfo`s, each holding `SafeContents`.
//!
//! ```text
//! AuthenticatedSafe ::= SEQUENCE OF ContentInfo
//!     -- Data if unencrypted
//!     -- EncryptedData if password-encrypted
//!     -- EnvelopedData if public key-encrypted
//! ```

use std::io::{self, Read, Write};
use tc_asn1::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1::{
    Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode, EncodeContent,
    EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_cms::content::ContentInfo;

/// The `ContentInfo`s of a PKCS #12 file, in order.
///
/// ```
/// use tc_asn1::{Asn1Any, Decode, DecodingOptions, Encode, EncodingOptions, tag};
/// use tc_asn1_cms::content::{ContentInfo, ContentType};
/// use tc_asn1_pkcs::AuthenticatedSafe;
///
/// let keys = ContentInfo::new(ContentType::DATA.oid())
///     .with_content(Asn1Any::primitive(tag::OCTET_STRING, &[0x30, 0x00]));
/// let safe = AuthenticatedSafe::new(vec![keys]);
///
/// let der = safe.encode_to_vec(&EncodingOptions::DER)?;
/// let back = AuthenticatedSafe::decode_der(&der, &DecodingOptions::default())?.1;
/// assert_eq!(back.content_infos().len(), 1);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct AuthenticatedSafe {
    content_infos: Asn1SequenceOf<ContentInfo>,
}

impl AuthenticatedSafe {
    /// The `ContentInfo`s, in order.
    /// Variable time: branches only on the encoding structure.
    pub fn new(content_infos: Vec<ContentInfo>) -> Self {
        Self {
            content_infos: Asn1SequenceOf::new(content_infos),
        }
    }

    /// Returns the `ContentInfo`s in order.
    /// Variable time: branches only on the encoding structure.
    pub fn content_infos(&self) -> &[ContentInfo] {
        self.content_infos.elements()
    }
}

impl DecodeContent for AuthenticatedSafe {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Ok(Self {
            content_infos: Asn1SequenceOf::decode_content_from_reader(reader, context)?,
        })
    }
}

impl DecodeInner for AuthenticatedSafe {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let content_infos = Asn1SequenceOf::decode_inner_from_reader(reader, context)?;
        Ok(Self { content_infos })
    }
}

impl EncodeContent for AuthenticatedSafe {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.content_infos.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.content_infos.encode_content_to_writer(rules, out)
    }
}

impl Decode for AuthenticatedSafe {}

impl Tagged for AuthenticatedSafe {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for AuthenticatedSafe {}

impl Encode for AuthenticatedSafe {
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
