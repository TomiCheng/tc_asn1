/// A type with a single tag of its own, the one
/// [`DecodeInner`](crate::DecodeInner) and [`Encode`](crate::Encode) use
/// for it. A CHOICE has none and does not implement this.
pub trait Tagged {
    /// The identifier octets, such as `[0x02]` for INTEGER.
    const TAG: &'static [u8];
}
