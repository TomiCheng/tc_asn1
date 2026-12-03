//! CMS (RFC 5652) structures on [`tc_asn1`], without signing, encryption or
//! key agreement:
//!
//! - [`content`]: `ContentInfo`, the content types, and the certificate and
//!   revocation sets.
//! - [`signed`]: signers and how they name their certificates.
//! - [`recipient`]: recipients and how their keys are identified.
//! - [`params`]: the RFC 5084 AES-GCM and AES-CCM parameters.
//! - [`ecc`]: the RFC 5753 structures for elliptic-curve key agreement in CMS.
//! - [`tsd`]: RFC 5544 time-stamped data.
//! - [`io`]: streaming readers and writers for the content types, for content
//!   too large to hold in memory.
#![deny(missing_docs)]

pub mod content;
pub mod ecc;
#[cfg(test)]
mod fixtures;
/// Streaming readers and writers for the CMS content types.
///
/// After an error other than `io::ErrorKind::InvalidInput` a reader fails for
/// good, and the [`Asn1Reader`](tc_asn1::Asn1Reader) underneath with it: the
/// input is then somewhere inside a value, so every later call is an error
/// rather than a value read from there. A call out of order leaves the reader
/// as it was.
pub mod io;
mod octet_string;
pub mod params;
pub mod recipient;
pub mod signed;
#[cfg(test)]
mod test_util;
pub mod tsd;
