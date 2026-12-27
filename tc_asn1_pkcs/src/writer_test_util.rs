use std::io;

pub(crate) fn write_sequence_contents(
    value: &impl tc_asn1::EncodeContent,
    rules: &tc_asn1::EncodingOptions,
    output: &mut [u8],
) -> io::Result<usize> {
    use tc_asn1::{Asn1Length, Asn1Writer, tag};

    struct Contents<'a> {
        header_remaining: usize,
        output: &'a mut [u8],
    }

    impl io::Write for Contents<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.header_remaining > 0 {
                let used = self.header_remaining.min(bytes.len());
                self.header_remaining -= used;
                return Ok(used);
            }
            self.output.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let length = Asn1Length::Definite(value.content_len(rules));
    let mut header = Asn1Writer::new(Vec::new());
    header.begin(tag::SEQUENCE, length)?;
    let total = output.len();
    let mut writer = Asn1Writer::new(Contents {
        header_remaining: header.into_inner().len(),
        output,
    });
    writer.begin(tag::SEQUENCE, length)?;
    value.encode_content_to_writer(rules, &mut writer)?;
    writer.end()?;
    Ok(total - writer.into_inner().output.len())
}
