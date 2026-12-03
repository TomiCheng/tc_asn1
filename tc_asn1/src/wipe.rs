use tc_zeroize::Zeroize;

pub(crate) fn wipe_leaving(octets: &mut Vec<u8>, rest: &[u8]) {
    octets.zeroize();
    octets.extend_from_slice(rest);
}

// into_bytes 交出同一塊配置，清的是原本的緩衝區而不是複本
pub(crate) fn wipe_string(text: &mut String) {
    std::mem::take(text).into_bytes().zeroize();
}
