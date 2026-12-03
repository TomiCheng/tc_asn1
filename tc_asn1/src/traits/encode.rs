use std::io::{self, Write};

use crate::{Asn1Writer, EncodeTagged, EncodingOptions};

pub trait Encode: EncodeTagged {
    fn encode_to_vec(&self, rules: &EncodingOptions) -> io::Result<Vec<u8>> {
        let mut writer = Asn1Writer::new(Vec::new());
        self.encode_to_writer(rules, &mut writer)?;
        Ok(writer.into_inner())
    }

    fn encode(&self, rules: &EncodingOptions, out: &mut [u8]) -> io::Result<usize> {
        let total = out.len();
        let mut rest = out;
        let mut writer = Asn1Writer::new(&mut rest);
        self.encode_to_writer(rules, &mut writer)?;
        drop(writer);
        Ok(total - rest.len())
    }

    fn encoded_len(&self, rules: &EncodingOptions) -> u64;

    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::universal::Asn1Integer;

    #[test]
    fn encode_fills_the_front_of_the_buffer_and_refuses_one_too_small() {
        let value = Asn1Integer::from(128);
        let mut buf = [0xEE; 6];
        assert_eq!(value.encode(&EncodingOptions::DER, &mut buf).unwrap(), 4);
        assert_eq!(buf, [0x02, 0x02, 0x00, 0x80, 0xEE, 0xEE]);

        let mut small = [0u8; 3];
        let error = value.encode(&EncodingOptions::DER, &mut small).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    }
}
