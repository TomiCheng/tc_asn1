/// The class bits of an identifier octet (X.690 §8.1.2.2).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Asn1Class {
    /// `00`: the types X.680 defines.
    Universal,
    /// `01`: tags an application defines.
    Application,
    /// `10`: `[n]` tags, read in the context of the enclosing type.
    ContextSpecific,
    /// `11`: tags for private use.
    Private,
}

impl Asn1Class {
    pub(crate) fn of(first: u8) -> Self {
        match first >> 6 {
            0 => Self::Universal,
            1 => Self::Application,
            2 => Self::ContextSpecific,
            _ => Self::Private,
        }
    }
}
