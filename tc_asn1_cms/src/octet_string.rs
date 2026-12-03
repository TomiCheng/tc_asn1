use std::io::{self, Read};

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1OctetReader;
use tc_asn1::{Asn1Error, Asn1OctetString, Asn1Reader, DecodeContent, DecodingContext, Kind};

/// OCTET STRING 內容，primitive 或 BER 分段皆可（分段會合併）；DER 只接受 primitive。
pub(crate) struct Octets(Asn1OctetString);

impl Octets {
    pub(crate) fn into_inner(self) -> Asn1OctetString {
        self.0
    }
}

impl DecodeContent for Octets {
    const CONSTRUCTED: bool = false;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        if context.is_der() && reader.kind() == Some(Kind::Begin) {
            return Err(Asn1Error::NotDer.into());
        }
        let mut tag = reader.tag().to_vec();
        if let Some(first) = tag.first_mut() {
            *first |= 0x20;
        }
        let mut octets = Asn1OctetReader::new(reader, &tag);
        octets.init()?;
        let mut bytes = Vec::new();
        octets.read_to_end(&mut bytes)?;
        octets.finish()?;
        Ok(Self(Asn1OctetString::new(&bytes)))
    }
}
