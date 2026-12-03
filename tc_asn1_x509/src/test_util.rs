use std::io;

use tc_asn1::{Asn1Error, Asn1Length, Asn1Writer, EncodeContent, EncodingOptions};

/// Why a decode failed, for comparing: the [`Asn1Error`] inside, or the
/// kind of an error the reader reports itself, such as a value cut short.
#[derive(Debug, PartialEq)]
pub(crate) enum Failure {
    Asn1(Asn1Error),
    Kind(io::ErrorKind),
}

/// The result with its error turned into a [`Failure`].
pub(crate) fn failure<T>(result: io::Result<T>) -> Result<T, Failure> {
    result.map_err(|error| {
        match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Asn1Error>())
        {
            Some(asn1) => Failure::Asn1(*asn1),
            None => Failure::Kind(error.kind()),
        }
    })
}

/// The contents octets `value` writes under `rules`, written under a
/// definite-length header with identifier `tag` that is then cut off.
pub(crate) fn contents<T: EncodeContent>(
    value: &T,
    tag: &[u8],
    rules: &EncodingOptions,
) -> Vec<u8> {
    let len = value.content_len(rules);
    let mut writer = Asn1Writer::new(Vec::new());
    if tag[0] & 0x20 != 0 {
        writer.begin(tag, Asn1Length::Definite(len)).unwrap();
        value.encode_content_to_writer(rules, &mut writer).unwrap();
        writer.end().unwrap();
    } else {
        writer.primitive(tag, Asn1Length::Definite(len)).unwrap();
        value.encode_content_to_writer(rules, &mut writer).unwrap();
    }
    let encoding = writer.into_inner();
    encoding[encoding.len() - len as usize..].to_vec()
}
