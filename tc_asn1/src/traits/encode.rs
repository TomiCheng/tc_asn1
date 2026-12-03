use std::io::{self, Write};

use crate::{Asn1Writer, EncodingOptions};

/// Writes a complete TLV under the type's own tag: the method a SEQUENCE
/// calls for each of its fields and the one callers use directly.
///
/// A type with a tag of its own also implements [`EncodeTagged`], and the
/// two required methods are one-liners forwarding to it with
/// [`Tagged::TAG`](crate::Tagged::TAG). A CHOICE implements only this
/// trait: each alternative writes its own identifier, and since X.680 does
/// not allow an IMPLICIT tag on a CHOICE, it has no contents to write under
/// another one.
///
/// [`EncodeTagged`]: crate::EncodeTagged
pub trait Encode {
    /// The whole TLV, sized by `encoded_len`.
    fn encode_to_vec(&self, rules: &EncodingOptions) -> io::Result<Vec<u8>> {
        let mut writer = Asn1Writer::new(Vec::new());
        self.encode_to_writer(rules, &mut writer)?;
        Ok(writer.into_inner())
    }

    /// Writes the TLV at the start of `out` and returns the count; `out`
    /// shorter than `encoded_len` is `io::ErrorKind::WriteZero`.
    fn encode(&self, rules: &EncodingOptions, out: &mut [u8]) -> io::Result<usize> {
        let total = out.len();
        let mut rest = out;
        let mut writer = Asn1Writer::new(&mut rest);
        self.encode_to_writer(rules, &mut writer)?;
        drop(writer);
        Ok(total - rest.len())
    }

    /// The total TLV length under `rules`.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64;

    /// Writes the whole TLV through `out`, such as to a file or a socket, the
    /// parts as they are produced. An encoding failure is
    /// `io::ErrorKind::InvalidData` carrying the [`Asn1Error`](crate::Asn1Error); a write failure
    /// is the writer's own error, and the output may then end inside the value.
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
