//! The steps [`Asn1Writer`] and [`Asn1BodyWriter`] share.

use std::io;

use crate::io::Asn1Length;
#[cfg(doc)]
use crate::io::{Asn1BodyWriter, Asn1Writer};
use crate::{Encode, EncodingOptions};

/// The steps of writing the next value that [`Asn1Writer`] and
/// [`Asn1BodyWriter`] share, so code that writes values, such as
/// [`Asn1OctetWriter`](crate::io::Asn1OctetWriter), takes either: the writer
/// itself for a value at the top, or a body for a value inside another.
///
/// Each method is the one of the same name on [`Asn1Writer`], for the level
/// the implementor writes at, with its refusals and timing. Other writers
/// may implement it too, such as one that counts or logs what passes
/// through it on its way to one of these.
///
/// Available with the `std` feature.
///
/// ```
/// use tc_asn1::io::{Asn1Length, Asn1Writer};
/// use tc_asn1::{Asn1Integer, Asn1Write, EncodingOptions};
///
/// // Two INTEGERs as the next values, wherever they go
/// fn serials(out: &mut impl Asn1Write) -> std::io::Result<()> {
///     out.write_value(&Asn1Integer::from(1))?;
///     out.write_value(&Asn1Integer::from(2))
/// }
///
/// let mut writer = Asn1Writer::new(Vec::new(), EncodingOptions::DER);
/// serials(&mut writer)?;
/// serials(&mut writer.write_sequence(Asn1Length::Definite(6))?)?;
/// writer.flush()?;
/// assert_eq!(
///     writer.into_inner(),
///     [
///         0x02, 0x01, 0x01, 0x02, 0x01, 0x02, // at the top
///         0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, // in a SEQUENCE
///     ]
/// );
/// # Ok::<(), std::io::Error>(())
/// ```
pub trait Asn1Write {
    /// The body [`write_body`](Self::write_body) and the helpers that open a
    /// value give: values written with the same steps, or octets through
    /// `std::io::Write`. [`Asn1Writer`] and [`Asn1BodyWriter`] give an
    /// [`Asn1BodyWriter`].
    type Body<'a>: Asn1Write + io::Write
    where
        Self: 'a;

    /// [`Asn1Writer::options`]. Constant time.
    fn options(&self) -> &EncodingOptions;

    /// [`Asn1Writer::write_header`]. Variable time, for public values only.
    fn write_header(&mut self, tag: &[u8]) -> io::Result<()>;

    /// [`Asn1Writer::write_len`]. Variable time, for public values only.
    fn write_len(&mut self, length: Asn1Length) -> io::Result<()>;

    /// [`Asn1Writer::write_body`]. Variable time, for public values only.
    fn write_body(&mut self) -> io::Result<Self::Body<'_>>;

    /// [`Asn1Writer::write_foot`]. Variable time, for public values only.
    fn write_foot(&mut self) -> io::Result<()>;

    /// [`Asn1Writer::write_value`]. Variable time, for public values only.
    fn write_value<T: Encode + ?Sized>(&mut self, value: &T) -> io::Result<()>;
}
