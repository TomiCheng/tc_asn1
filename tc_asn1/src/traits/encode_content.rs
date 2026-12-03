use std::io::{self, Write};

use crate::{Asn1Writer, EncodingOptions};

/// Writes the contents octets: the value without its tag and length.
///
/// The one layer every type must supply itself. `content_len` and
/// `encode_content_to_writer` must agree exactly, since the header is
/// written from the former before the latter runs; the
/// [`Asn1Writer`](crate::Asn1Writer) refuses contents that disagree with a
/// definite length. The `rules` decide the form where BER, CER and DER
/// differ, such as whether a SET OF is sorted.
pub trait EncodeContent {
    /// Writes the contents octets through `out`, exactly
    /// [`content_len`](Self::content_len) of them, after the caller has written
    /// the header. A constructed type writes its elements as nodes, a primitive
    /// one with [`Asn1Writer::value`](crate::Asn1Writer::value).
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()>;

    /// The number of octets
    /// [`encode_content_to_writer`](Self::encode_content_to_writer) will write
    /// under `rules`.
    fn content_len(&self, rules: &EncodingOptions) -> u64;
}
