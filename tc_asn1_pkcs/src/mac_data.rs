//! RFC 7292 §4 `MacData`, the MAC of PKCS #12 password integrity mode.
//!
//! ```text
//! MacData ::= SEQUENCE {
//!     mac        DigestInfo,
//!     macSalt    OCTET STRING,
//!     iterations INTEGER DEFAULT 1 }
//! ```
//!
//! A written default iteration count is accepted under BER and rejected under
//! DER; encoding omits it.

use std::io::{self, Read, Write};
use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{Asn1Reader, Asn1Writer};

use tc_asn1::{
    Asn1Integer, Asn1OctetString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};
use tc_asn1_x509::alg::DigestInfo;

/// The MAC as a digest algorithm and value, its salt and its iteration count.
///
/// ```
/// use tc_asn1::{Asn1OctetString, Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_pkcs::MacData;
/// use tc_asn1_x509::alg::{AlgorithmIdentifier, DigestInfo};
///
/// let sha256 = AlgorithmIdentifier::with_null("2.16.840.1.101.3.4.2.1".parse()?);
/// let mac = DigestInfo::new(sha256, &[0x5a; 32]);
/// let data = MacData::new(mac, Asn1OctetString::new(&[1; 8])).with_iterations(2048.into());
///
/// let der = data.encode_to_vec(&EncodingOptions::DER)?;
/// let back = MacData::decode_der(&der, &DecodingOptions::default())?.1;
/// assert_eq!(back.iterations(), &2048.into());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct MacData {
    mac: DigestInfo,
    mac_salt: Asn1OctetString,
    iterations: Asn1Integer,
}

impl MacData {
    /// The MAC and its salt, with the default iteration count of 1.
    /// Variable time: branches only on the encoding structure.
    pub fn new(mac: DigestInfo, mac_salt: Asn1OctetString) -> Self {
        Self {
            mac,
            mac_salt,
            iterations: 1.into(),
        }
    }

    /// Sets the iteration count of the MAC key derivation.
    /// Variable time: branches only on the encoding structure.
    pub fn with_iterations(mut self, iterations: Asn1Integer) -> Self {
        self.iterations = iterations;
        self
    }

    /// Returns the MAC: its digest algorithm and value.
    /// Variable time: branches only on the encoding structure.
    pub fn mac(&self) -> &DigestInfo {
        &self.mac
    }

    /// Returns the salt of the MAC key derivation.
    /// Variable time: branches only on the encoding structure.
    pub fn mac_salt(&self) -> &Asn1OctetString {
        &self.mac_salt
    }

    /// Returns the iteration count, 1 when absent.
    /// Variable time: branches only on the encoding structure.
    pub fn iterations(&self) -> &Asn1Integer {
        &self.iterations
    }

    fn writes_iterations(&self) -> bool {
        self.iterations != Asn1Integer::from(1)
    }
}

impl DecodeContent for MacData {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let mac = fields.field(context)?;
        let mac_salt = fields.field(context)?;
        let iterations = fields.field_default(Asn1Integer::from(1), context)?;
        fields.finish()?;
        Ok(Self {
            mac,
            mac_salt,
            iterations,
        })
    }
}

impl DecodeInner for MacData {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for MacData {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        let mut len = self.mac.encoded_len(rules) + self.mac_salt.encoded_len(rules);
        if self.writes_iterations() {
            len += self.iterations.encoded_len(rules);
        }
        len
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.mac.encode_to_writer(rules, out)?;
        self.mac_salt.encode_to_writer(rules, out)?;
        if self.writes_iterations() {
            self.iterations.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for MacData {}

impl Tagged for MacData {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for MacData {}

impl Encode for MacData {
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
