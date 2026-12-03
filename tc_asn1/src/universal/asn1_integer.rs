use std::fmt;
use std::io::{self, Read, Write};

use super::integer_octets::{malformed, minimal_signed, validate_integer_octets};
use crate::traits::decode_content::read_primitive_contents;
use crate::{
    Asn1Reader, Asn1Writer, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged,
};

/// An INTEGER of any size, kept as its two's-complement content octets.
///
/// Built from a primitive integer with `From`, from a big-endian magnitude
/// with [`from_unsigned_bytes`](Self::from_unsigned_bytes) or from content
/// octets with [`from_der_bytes`](Self::from_der_bytes); read back with
/// `TryFrom<&Asn1Integer>` for the primitive types,
/// [`as_unsigned_bytes`](Self::as_unsigned_bytes) for a magnitude and the
/// `Display`, `LowerHex` and `UpperHex` formats.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1Integer, Decode, DecodingOptions, Encode, EncodingOptions};
///
/// let der = EncodingOptions::DER;
///
/// // Small values take the fewest octets; the sign bit decides how many.
/// assert_eq!(Asn1Integer::from(127).encode_to_vec(&der)?, [0x02, 0x01, 0x7F]);
/// assert_eq!(Asn1Integer::from(128).encode_to_vec(&der)?, [0x02, 0x02, 0x00, 0x80]);
/// assert_eq!(Asn1Integer::from(-128).encode_to_vec(&der)?, [0x02, 0x01, 0x80]);
///
/// // A serial number is built from its magnitude and read back in any base.
/// let serial = Asn1Integer::from_unsigned_bytes(&[0x04, 0x00, 0x00, 0x00, 0x00, 0x01, 0x15, 0x4b]);
/// assert_eq!(serial.to_string(), "288230376151782731");
/// assert_eq!(format!("{serial:x}"), "40000000001154b");
/// assert_eq!(u64::try_from(&serial)?, 288_230_376_151_782_731);
///
/// // Too big for the asked type is an error, not a truncation.
/// assert!(u32::try_from(&serial).is_err());
///
/// let (_, back) = Asn1Integer::decode(&serial.encode_to_vec(&der)?, &DecodingOptions::default())?;
/// assert_eq!(back, serial);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Asn1Integer {
    value: Vec<u8>,
}

impl Asn1Integer {
    /// The identifier octets, [`tag::INTEGER`](crate::tag::INTEGER).
    pub const TAG: &'static [u8] = super::tag::INTEGER;

    /// From content octets: empty or with a redundant sign octet is
    /// `MalformedValue`. Variable time: branches on the first two octets.
    pub fn from_der_bytes(bytes: &[u8]) -> io::Result<Self> {
        validate_integer_octets(bytes)?;
        Ok(Self {
            value: bytes.to_vec(),
        })
    }

    /// A non-negative value from its big-endian magnitude: leading zeros
    /// are dropped and a `00` is put in front when the high bit is set,
    /// so `[]`, `[00]` and `[00 00]` are all zero. Variable time: scans the
    /// leading zeros.
    pub fn from_unsigned_bytes(magnitude: &[u8]) -> Self {
        let start = magnitude
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(magnitude.len());
        let significant = &magnitude[start..];
        let mut value = Vec::with_capacity(significant.len() + 1);
        if significant.first().is_none_or(|b| b & 0x80 != 0) {
            value.push(0x00); // zero is a single 00; a set top bit needs a sign octet
        }
        value.extend_from_slice(significant);
        Self { value }
    }

    fn from_signed_bytes(twos_complement: &[u8]) -> Self {
        Self {
            value: minimal_signed(twos_complement).to_vec(),
        }
    }

    /// The content octets: two's complement, never empty.
    pub fn as_bytes(&self) -> &[u8] {
        &self.value
    }

    /// Whether the value is below zero: the high bit of the first octet.
    pub fn is_negative(&self) -> bool {
        self.value[0] & 0x80 != 0
    }

    /// The big-endian magnitude without the sign octet, `[00]` for zero;
    /// a negative value is `MalformedValue`. What a modulus or a serial
    /// number is usually wanted as. Variable time: branches on the sign.
    pub fn as_unsigned_bytes(&self) -> io::Result<&[u8]> {
        if self.is_negative() {
            return Err(malformed());
        }
        Ok(match self.value.as_slice() {
            [0x00, rest @ ..] if !rest.is_empty() => rest,
            v => v,
        })
    }

    fn to_u128(&self) -> io::Result<u128> {
        let bytes = self.as_unsigned_bytes()?;
        if bytes.len() > 16 {
            return Err(out_of_range());
        }
        Ok(bytes
            .iter()
            .fold(0_u128, |acc, b| (acc << 8) | u128::from(*b)))
    }

    fn to_i128(&self) -> io::Result<i128> {
        if self.value.len() > 16 {
            return Err(out_of_range());
        }
        let sign: i128 = if self.is_negative() { -1 } else { 0 };
        Ok(self
            .value
            .iter()
            .fold(sign, |acc, b| (acc << 8) | i128::from(*b)))
    }

    fn magnitude(&self) -> Vec<u8> {
        let mut magnitude = self.value.clone();
        if self.is_negative() {
            // Two's complement: invert, then add one from the low end
            let mut carry = true;
            for byte in magnitude.iter_mut().rev() {
                *byte = !*byte;
                if carry {
                    let (sum, overflow) = byte.overflowing_add(1);
                    *byte = sum;
                    carry = overflow;
                }
            }
        }
        let start = magnitude
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(magnitude.len());
        magnitude.drain(..start);
        magnitude
    }

    fn decimal_digits(&self) -> String {
        let mut magnitude = self.magnitude();
        let mut digits = Vec::new();
        while !magnitude.is_empty() {
            let mut remainder = 0u16;
            for byte in &mut magnitude {
                let current = (remainder << 8) | u16::from(*byte);
                *byte = (current / 10) as u8;
                remainder = current % 10;
            }
            digits.push(b'0' + remainder as u8);
            if magnitude[0] == 0 {
                magnitude.remove(0);
            }
        }
        if digits.is_empty() {
            digits.push(b'0');
        }
        digits.reverse();
        String::from_utf8(digits).expect("ASCII digits")
    }

    fn hex_digits(&self, upper: bool) -> String {
        let magnitude = self.magnitude();
        let mut digits = String::with_capacity(magnitude.len() * 2);
        for (i, byte) in magnitude.iter().enumerate() {
            let (high, low) = (byte >> 4, byte & 0x0F);
            if i > 0 || high != 0 {
                digits.push(hex_digit(high, upper));
            }
            digits.push(hex_digit(low, upper));
        }
        if digits.is_empty() {
            digits.push('0');
        }
        digits
    }
}

fn hex_digit(nibble: u8, upper: bool) -> char {
    let digit = match nibble {
        0..=9 => b'0' + nibble,
        _ if upper => b'A' + nibble - 10,
        _ => b'a' + nibble - 10,
    };
    char::from(digit)
}

fn out_of_range() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "INTEGER out of range")
}

impl fmt::Display for Asn1Integer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad_integral(!self.is_negative(), "", &self.decimal_digits())
    }
}

impl fmt::LowerHex for Asn1Integer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad_integral(!self.is_negative(), "0x", &self.hex_digits(false))
    }
}

impl fmt::UpperHex for Asn1Integer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad_integral(!self.is_negative(), "0x", &self.hex_digits(true))
    }
}

macro_rules! from_unsigned {
    ($($t:ty),*) => {$(
        impl From<$t> for Asn1Integer {
            fn from(n: $t) -> Self {
                Self::from_unsigned_bytes(&n.to_be_bytes())
            }
        }
    )*};
}
macro_rules! from_signed {
    ($($t:ty),*) => {$(
        impl From<$t> for Asn1Integer {
            fn from(n: $t) -> Self {
                Self::from_signed_bytes(&n.to_be_bytes())
            }
        }
    )*};
}
from_unsigned!(u8, u16, u32, u64, u128);
from_signed!(i8, i16, i32, i64, i128);

macro_rules! try_into_unsigned {
    ($($t:ty),*) => {$(
        impl TryFrom<&Asn1Integer> for $t {
            type Error = io::Error;
            fn try_from(n: &Asn1Integer) -> io::Result<Self> {
                <$t>::try_from(n.to_u128()?).map_err(|_| out_of_range())
            }
        }
    )*};
}
macro_rules! try_into_signed {
    ($($t:ty),*) => {$(
        impl TryFrom<&Asn1Integer> for $t {
            type Error = io::Error;
            fn try_from(n: &Asn1Integer) -> io::Result<Self> {
                <$t>::try_from(n.to_i128()?).map_err(|_| out_of_range())
            }
        }
    )*};
}
try_into_unsigned!(u8, u16, u32, u64, u128);
try_into_signed!(i8, i16, i32, i64, i128);

impl EncodeContent for Asn1Integer {
    fn encode_content_to_writer<W: Write>(
        &self,
        _rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        out.value(&self.value)
    }

    fn content_len(&self, _rules: &EncodingOptions) -> u64 {
        self.value.len() as u64
    }
}

impl DecodeContent for Asn1Integer {
    const CONSTRUCTED: bool = false;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Self::decode_content(&read_primitive_contents(reader)?, context)
    }

    fn decode_content(value: &[u8], _context: &mut DecodingContext) -> io::Result<Self> {
        Self::from_der_bytes(value)
    }
}

impl DecodeInner for Asn1Integer {
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        crate::traits::decode_inner::expect_tag(reader, Self::TAG, context)?;
        Self::decode_content_from_reader(reader, context)
    }
}

impl Decode for Asn1Integer {}

impl Tagged for Asn1Integer {
    const TAG: &'static [u8] = Self::TAG;
}

impl EncodeTagged for Asn1Integer {}

impl Encode for Asn1Integer {
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        self.encoded_len_tagged(Self::TAG, rules)
    }

    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.encode_tagged_to_writer(Self::TAG, rules, out)
    }
}

#[cfg(feature = "zeroize")]
impl tc_zeroize::Zeroize for Asn1Integer {
    // Leaves 00, keeping at least one octet; the value becomes 0
    fn zeroize(&mut self) {
        tc_zeroize::Zeroize::zeroize(&mut self.value);
        self.value.push(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der() -> EncodingOptions {
        EncodingOptions::DER
    }

    #[test]
    fn the_sign_bit_decides_the_octet_count_at_every_boundary() {
        for (value, wire) in [
            (Asn1Integer::from(0), &[0x02, 0x01, 0x00][..]),
            (Asn1Integer::from(1), &[0x02, 0x01, 0x01]),
            (Asn1Integer::from(127), &[0x02, 0x01, 0x7F]),
            (Asn1Integer::from(128), &[0x02, 0x02, 0x00, 0x80]),
            (Asn1Integer::from(255), &[0x02, 0x02, 0x00, 0xFF]),
            (Asn1Integer::from(256), &[0x02, 0x02, 0x01, 0x00]),
            (Asn1Integer::from(-1), &[0x02, 0x01, 0xFF]),
            (Asn1Integer::from(-128), &[0x02, 0x01, 0x80]),
            (Asn1Integer::from(-129), &[0x02, 0x02, 0xFF, 0x7F]),
            (Asn1Integer::from(-256), &[0x02, 0x02, 0xFF, 0x00]),
        ] {
            assert_eq!(value.encode_to_vec(&der()).unwrap(), wire, "{value}");
            assert_eq!(value.encoded_len(&der()), wire.len() as u64);
        }
    }

    #[test]
    fn every_primitive_type_encodes_the_same_value_the_same_way() {
        assert_eq!(Asn1Integer::from(200u8), Asn1Integer::from(200i16));
        assert_eq!(Asn1Integer::from(200u64), Asn1Integer::from(200i128));
        assert_eq!(Asn1Integer::from(-5i8), Asn1Integer::from(-5i64));
        assert_eq!(
            Asn1Integer::from(u128::MAX).as_bytes(),
            [&[0x00][..], &[0xFF; 16]].concat()
        );
        assert_eq!(
            Asn1Integer::from(i128::MIN).as_bytes(),
            [&[0x80][..], &[0x00; 15]].concat()
        );
    }

    #[test]
    fn a_magnitude_drops_leading_zeros_and_gains_a_sign_octet_when_needed() {
        for (magnitude, contents) in [
            (&[][..], &[0x00][..]),
            (&[0x00], &[0x00]),
            (&[0x00, 0x00, 0x01], &[0x01]),
            (&[0x7F], &[0x7F]),
            (&[0x80], &[0x00, 0x80]),
            (&[0x00, 0xFF, 0xFF], &[0x00, 0xFF, 0xFF]),
        ] {
            let value = Asn1Integer::from_unsigned_bytes(magnitude);
            assert_eq!(value.as_bytes(), contents);
            assert!(!value.is_negative());
        }
    }

    #[test]
    fn as_unsigned_bytes_strips_the_sign_octet_and_refuses_negatives() {
        assert_eq!(Asn1Integer::from(128).as_unsigned_bytes().unwrap(), [0x80]);
        assert_eq!(Asn1Integer::from(0).as_unsigned_bytes().unwrap(), [0x00]);
        assert_eq!(Asn1Integer::from(1).as_unsigned_bytes().unwrap(), [0x01]);
        assert!(Asn1Integer::from(-1).as_unsigned_bytes().is_err());
        assert!(Asn1Integer::from(-1).is_negative());
    }

    #[test]
    fn redundant_sign_octets_are_malformed_even_under_ber() {
        for contents in [&[][..], &[0x00, 0x7F], &[0xFF, 0x80], &[0x00, 0x00]] {
            let error = Asn1Integer::from_der_bytes(contents).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
        assert!(Asn1Integer::from_der_bytes(&[0x00, 0x80]).is_ok());
        assert!(Asn1Integer::from_der_bytes(&[0xFF, 0x7F]).is_ok());
    }

    #[test]
    fn conversions_fail_on_range_not_on_representation() {
        assert_eq!(u8::try_from(&Asn1Integer::from(255)).unwrap(), 255);
        assert_eq!(
            u8::try_from(&Asn1Integer::from(256))
                .unwrap_err()
                .to_string(),
            "INTEGER out of range"
        );
        assert_eq!(
            u8::try_from(&Asn1Integer::from(-1))
                .unwrap_err()
                .to_string(),
            "malformed INTEGER"
        );
        assert_eq!(i8::try_from(&Asn1Integer::from(-128)).unwrap(), -128);
        assert!(i8::try_from(&Asn1Integer::from(128)).is_err());
        assert_eq!(
            u128::try_from(&Asn1Integer::from(u128::MAX)).unwrap(),
            u128::MAX
        );
        assert_eq!(
            i128::try_from(&Asn1Integer::from(i128::MIN)).unwrap(),
            i128::MIN
        );
        // 2^128 takes 17 octets
        let too_big = Asn1Integer::from_unsigned_bytes(&[&[0x01][..], &[0x00; 16]].concat());
        assert!(u128::try_from(&too_big).is_err());
        assert!(i128::try_from(&too_big).is_err());
    }

    #[test]
    fn display_and_hex_follow_the_primitive_integer_formats() {
        let two_to_64 = Asn1Integer::from_unsigned_bytes(&[&[0x01][..], &[0x00; 8]].concat());
        assert_eq!(two_to_64.to_string(), "18446744073709551616");
        assert_eq!(format!("{two_to_64:x}"), "10000000000000000");
        assert_eq!(Asn1Integer::from(-255).to_string(), "-255");
        assert_eq!(format!("{:#x}", Asn1Integer::from(-255)), "-0xff");
        assert_eq!(format!("{:X}", Asn1Integer::from(48879)), "BEEF");
        assert_eq!(format!("{:+}", Asn1Integer::from(42)), "+42");
        assert_eq!(format!("{:08}", Asn1Integer::from(-42)), "-0000042");
        assert_eq!(format!("{:>5}|", Asn1Integer::from(0)), "    0|");
        assert_eq!(
            format!("{:x}", Asn1Integer::from(i128::MIN)),
            "-80000000000000000000000000000000"
        );
    }

    #[test]
    fn a_long_value_takes_the_long_length_form() {
        let modulus = Asn1Integer::from_unsigned_bytes(&[0xC3; 256]);
        let wire = modulus.encode_to_vec(&der()).unwrap();
        assert_eq!(wire[..5], [0x02, 0x82, 0x01, 0x01, 0x00]); // 257 contents octets
        assert_eq!(wire.len(), 261);
    }

    #[cfg(feature = "zeroize")]
    #[test]
    fn zeroize_leaves_a_valid_zero() {
        let mut value = Asn1Integer::from(-12345);
        tc_zeroize::Zeroize::zeroize(&mut value);
        assert_eq!(value, Asn1Integer::from(0));
        assert_eq!(value.encode_to_vec(&der()).unwrap(), [0x02, 0x01, 0x00]);
    }
}
