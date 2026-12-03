//! `PublicKeyAndChallenge`, what the browser signs in an SPKAC.
//!
//! ```text
//! PublicKeyAndChallenge ::= SEQUENCE {
//!     spki      SubjectPublicKeyInfo,
//!     challenge IA5STRING }
//! ```
use std::io::{self, Read, Write};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1SequenceReader;
use tc_asn1::{
    Asn1Ia5String, Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext,
    Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

use crate::cert::SubjectPublicKeyInfo;

/// The new public key and the challenge the server sent.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PublicKeyAndChallenge {
    spki: SubjectPublicKeyInfo,
    challenge: Asn1Ia5String,
}

impl PublicKeyAndChallenge {
    /// The public key and the challenge.
    /// Variable time: branches only on the encoding structure.
    pub fn new(spki: SubjectPublicKeyInfo, challenge: Asn1Ia5String) -> Self {
        Self { spki, challenge }
    }

    /// Returns the public key.
    /// Variable time: branches only on the encoding structure.
    pub fn spki(&self) -> &SubjectPublicKeyInfo {
        &self.spki
    }

    /// Returns the challenge.
    /// Variable time: branches only on the encoding structure.
    pub fn challenge(&self) -> &Asn1Ia5String {
        &self.challenge
    }
}

impl DecodeContent for PublicKeyAndChallenge {
    const CONSTRUCTED: bool = true;

    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let spki = fields.field(context)?;
        let challenge = fields.field(context)?;
        fields.finish()?;
        let value = Self { spki, challenge };
        Ok(value)
    }
}

impl DecodeInner for PublicKeyAndChallenge {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PublicKeyAndChallenge {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.spki.encoded_len(rules) + self.challenge.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.spki.encode_to_writer(rules, out)?;
        self.challenge.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for PublicKeyAndChallenge {}

impl Tagged for PublicKeyAndChallenge {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PublicKeyAndChallenge {}

impl Encode for PublicKeyAndChallenge {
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
