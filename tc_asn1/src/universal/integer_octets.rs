use std::io;

pub(crate) fn validate_integer_octets(bytes: &[u8]) -> io::Result<()> {
    match bytes {
        [] => Err(malformed()),
        // A redundant sign octet (X.690 8.3.2), refused under BER too.
        [0x00, next, ..] if next & 0x80 == 0 => Err(malformed()),
        [0xFF, next, ..] if next & 0x80 != 0 => Err(malformed()),
        _ => Ok(()),
    }
}

pub(crate) fn minimal_signed(mut bytes: &[u8]) -> &[u8] {
    while let [first, next, ..] = bytes {
        let redundant =
            (*first == 0x00 && next & 0x80 == 0) || (*first == 0xFF && next & 0x80 != 0);
        if !redundant {
            break;
        }
        bytes = &bytes[1..];
    }
    bytes
}

pub(crate) fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "malformed INTEGER")
}
