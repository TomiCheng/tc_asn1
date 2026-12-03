use std::io::{self, Write};

use crate::{Asn1Writer, EncodingOptions};

pub trait EncodeContent {
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()>;

    fn content_len(&self, rules: &EncodingOptions) -> u64;
}
