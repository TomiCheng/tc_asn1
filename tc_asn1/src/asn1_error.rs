use std::{fmt, io};

/// The named reasons an encoding is rejected, carried inside an
/// [`std::io::Error`] of kind `InvalidData` and taken back with `downcast_ref`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Asn1Error {
    NotDer,
    LengthOverflow,
    UnexpectedTag,
    MalformedValue,
    InexactValue,
    PrimitiveTooLong,
}

impl fmt::Display for Asn1Error {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(match self {
            Self::NotDer => "encoding is not DER",
            Self::LengthOverflow => "value exceeds the target integer type",
            Self::UnexpectedTag => "tag does not match the expected type",
            Self::MalformedValue => "contents are not valid for this type",
            Self::InexactValue => "value cannot be represented exactly by the target type",
            Self::PrimitiveTooLong => {
                "CER requires the constructed form for contents over 1000 octets"
            }
        })
    }
}

impl std::error::Error for Asn1Error {}

impl From<Asn1Error> for io::Error {
    fn from(error: Asn1Error) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, error)
    }
}

#[cfg(test)]
pub(crate) fn asn1_result<T>(result: io::Result<T>) -> Result<T, Asn1Error> {
    result.map_err(|error| {
        *error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Asn1Error>())
            .unwrap_or_else(|| panic!("not an Asn1Error: {error:?}"))
    })
}
