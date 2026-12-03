use std::io;

use tc_asn1::Asn1Error;

/// The [`Asn1Error`] inside a failed result, for matching on; any other
/// error fails the test.
pub(crate) fn asn1<T>(result: io::Result<T>) -> Result<T, Asn1Error> {
    result.map_err(|error| {
        *error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Asn1Error>())
            .unwrap_or_else(|| panic!("not an Asn1Error: {error:?}"))
    })
}
