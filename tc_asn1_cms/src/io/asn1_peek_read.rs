use std::io;

use tc_asn1::io::{Asn1Read, Asn1Tag};

pub trait Asn1PeekRead: Asn1Read {
    fn peek_header(&mut self) -> io::Result<Option<&Asn1Tag>>;
}
