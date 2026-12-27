use std::io;

use tc_asn1::Asn1Error;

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
