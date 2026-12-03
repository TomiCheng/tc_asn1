/// What [`Asn1Reader::read`](crate::Asn1Reader::read) moved to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// The start of a constructed value; the nodes inside it follow, then
    /// [`End`](Self::End).
    Begin,
    /// A primitive value; its contents come from
    /// [`Asn1Reader::value`](crate::Asn1Reader::value).
    Primitive,
    /// The end of the constructed value around, whether its length was
    /// definite or indefinite.
    End,
}
