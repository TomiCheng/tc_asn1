use std::io;

use crate::asn1_error::Asn1Error;
use crate::{EncodingOptions, EncodingType};

pub(crate) const CER_SEGMENT_LEN: usize = 1000;

pub(crate) fn check_cer_primitive(contents_len: usize, rules: &EncodingOptions) -> io::Result<()> {
    if rules.encoding_type() == EncodingType::Cer && contents_len > CER_SEGMENT_LEN {
        return Err(Asn1Error::PrimitiveTooLong.into());
    }
    Ok(())
}
