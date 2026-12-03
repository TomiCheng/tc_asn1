//! ASN.1 BER, CER and DER for Rust, with streaming at the core.

#![deny(missing_docs)]

mod asn1_any;
mod asn1_class;
mod asn1_constructed;
mod asn1_error;
mod asn1_length;
mod asn1_object;
mod asn1_reader;
mod asn1_ref;
mod asn1_writer;
mod children;
mod decoding;
mod decoding_context;
mod decoding_options;
mod encoding_options;
mod encoding_type;
/// Extension traits that add decoding steps to the reader, brought in with
/// `use`.
pub mod extensions;
/// The segmented string forms as streams: OCTET STRING and BIT STRING
/// contents read through [`std::io::Read`] and written through
/// [`std::io::Write`], however large.
pub mod io;
mod kind;
mod tagging;
mod traits;
mod universal;
#[cfg(feature = "zeroize")]
mod wipe;

pub use asn1_any::Asn1Any;
pub use asn1_class::Asn1Class;
pub use asn1_constructed::Asn1Constructed;
pub use asn1_error::Asn1Error;
pub use asn1_length::Asn1Length;
pub use asn1_object::Asn1Object;
pub use asn1_reader::Asn1Reader;
pub use asn1_ref::Asn1Ref;
pub use asn1_writer::Asn1Writer;
pub use children::Children;
pub use decoding_context::{DecodingContext, DerScope};
pub use decoding_options::DecodingOptions;
pub use encoding_options::EncodingOptions;
pub use encoding_type::{EncodingType, LengthForm};
pub use kind::Kind;
pub use tagging::{Explicit, Implicit};
pub use traits::{Decode, DecodeContent, DecodeInner, Encode, EncodeContent, EncodeTagged, Tagged};
pub use universal::tag;
pub use universal::{
    Arcs, Asn1BitString, Asn1BmpString, Asn1Boolean, Asn1Date, Asn1DateTime, Asn1Duration,
    Asn1Enumerated, Asn1GeneralizedTime, Asn1Ia5String, Asn1Integer, Asn1Null, Asn1NumericString,
    Asn1OctetString, Asn1Oid, Asn1OidIri, Asn1PrintableString, Asn1Real, Asn1RelativeOid,
    Asn1RelativeOidIri, Asn1SequenceOf, Asn1SetOf, Asn1Time, Asn1TimeOfDay, Asn1UniversalString,
    Asn1UtcTime, Asn1Utf8String, Asn1VisibleString, NamedOid,
};
