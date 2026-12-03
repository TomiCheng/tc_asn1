#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Asn1Length {
    Definite(u64),
    Indefinite,
}
