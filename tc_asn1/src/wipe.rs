use tc_zeroize::Zeroize;

pub(crate) fn wipe_leaving(octets: &mut Vec<u8>, rest: &[u8]) {
    octets.zeroize();
    octets.extend_from_slice(rest);
}

// into_bytes hands over the same allocation, so the original buffer is wiped, not a copy
pub(crate) fn wipe_string(text: &mut String) {
    std::mem::take(text).into_bytes().zeroize();
}
