use std::fmt;

use super::date_time::{DateTime, digits, two_digits};
use std::io::{self, Read, Write};

use crate::asn1_error::Asn1Error;
use crate::traits::decode_content::read_primitive_contents;
use crate::{
    Asn1Reader, Asn1Writer, DecodeContent, DecodingContext, EncodeContent, EncodeTagged,
    EncodingOptions,
};

const LEN: usize = 13;

/// A UTC instant to the second, year 1950-2049.
///
/// The year is expanded per RFC 5280 §4.1.2.5.1: `YY >= 50` is 19YY, otherwise
/// 20YY, so the representable range is 1950-2049. Later dates need
/// [`Asn1GeneralizedTime`](super::Asn1GeneralizedTime). Ordering is
/// chronological.
///
/// # Examples
///
/// ```
/// use tc_asn1::{Asn1UtcTime, Decode, DecodingOptions, Encode, EncodingOptions};
///
/// let not_before = Asn1UtcTime::new(2016, 8, 1, 12, 19, 24)?;
/// let der = not_before.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(der, b"\x17\x0D160801121924Z");
/// let (_, back) = Asn1UtcTime::decode(&der, &DecodingOptions::default())?;
/// assert_eq!(back.to_string(), "2016-08-01T12:19:24Z");
///
/// // 2050 does not fit two digits under the RFC 5280 rule.
/// assert!(Asn1UtcTime::new(2050, 1, 1, 0, 0, 0).is_err());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Asn1UtcTime(DateTime);

impl Asn1UtcTime {
    /// The identifier octets, [`tag::UTC_TIME`](crate::tag::UTC_TIME).
    pub const TAG: &'static [u8] = super::tag::UTC_TIME;

    /// Year 1950-2049; the other fields follow `DateTime::checked`.
    pub fn new(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> io::Result<Self> {
        if !(1950..=2049).contains(&year) {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(DateTime::checked(year, month, day, hour, minute, second).map(Self)?)
    }

    /// The year, 1950-2049.
    pub fn year(&self) -> u16 {
        self.0.year
    }
    /// The month, 1-12.
    pub fn month(&self) -> u8 {
        self.0.month
    }
    /// The day of the month, 1-31.
    pub fn day(&self) -> u8 {
        self.0.day
    }
    /// The hour, 0-23.
    pub fn hour(&self) -> u8 {
        self.0.hour
    }
    /// The minute, 0-59.
    pub fn minute(&self) -> u8 {
        self.0.minute
    }
    /// The second, 0-59; leap seconds are not represented.
    pub fn second(&self) -> u8 {
        self.0.second
    }
}

impl fmt::Display for Asn1UtcTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl DecodeContent for Asn1UtcTime {
    const CONSTRUCTED: bool = false;

    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        Self::decode_content(&read_primitive_contents(reader)?, context)
    }

    fn decode_content(value: &[u8], _context: &mut DecodingContext) -> io::Result<Self> {
        let [yy @ .., b'Z'] = value else {
            return Err(Asn1Error::MalformedValue.into());
        };
        if yy.len() != LEN - 1 {
            return Err(Asn1Error::MalformedValue.into());
        }
        let (year, fields) = yy.split_at(2);
        let yy = two_digits(year)?;
        let year = if yy >= 50 { 1900 } else { 2000 } + u16::from(yy);
        let inner = DateTime::from_fields(year, fields)?;
        Self::new(
            inner.year,
            inner.month,
            inner.day,
            inner.hour,
            inner.minute,
            inner.second,
        )
    }
}

impl EncodeContent for Asn1UtcTime {
    fn encode_content_to_writer<W: Write>(
        &self,
        _rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        let mut wire = [0u8; LEN];
        wire[0..2].copy_from_slice(&digits((self.0.year % 100) as u8));
        self.0
            .write_fields((&mut wire[2..12]).try_into().expect("ten octets"));
        wire[12] = b'Z';
        out.value(&wire)
    }

    fn content_len(&self, _rules: &EncodingOptions) -> u64 {
        LEN as u64
    }
}

impl EncodeTagged for Asn1UtcTime {}

#[cfg(feature = "zeroize")]
impl tc_zeroize::Zeroize for Asn1UtcTime {
    fn zeroize(&mut self) {
        self.0.wipe(1950);
    }
}

#[cfg(feature = "chrono")]
impl From<Asn1UtcTime> for chrono::DateTime<chrono::Utc> {
    fn from(value: Asn1UtcTime) -> Self {
        value.0.to_chrono()
    }
}

#[cfg(feature = "chrono")]
impl TryFrom<chrono::DateTime<chrono::Utc>> for Asn1UtcTime {
    type Error = io::Error;

    fn try_from(value: chrono::DateTime<chrono::Utc>) -> io::Result<Self> {
        let (year, month, day, hour, minute, second) = DateTime::fields_of(&value)?;
        Self::new(year, month, day, hour, minute, second)
    }
}

super::universal_type!(Asn1UtcTime);

#[cfg(test)]
mod tests {
    use crate::asn1_error::asn1_result;

    use super::Asn1UtcTime;
    use crate::asn1_error::Asn1Error;
    use crate::{Decode, DecodingOptions, Encode, EncodingOptions};

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn the_two_digit_year_pivots_at_50() {
        let der = EncodingOptions::DER;
        for (fields, wire, text) in [
            (
                (1950, 1, 1, 0, 0, 0),
                &b"\x17\x0D500101000000Z"[..],
                "1950-01-01T00:00:00Z",
            ),
            (
                (1999, 12, 31, 23, 59, 59),
                b"\x17\x0D991231235959Z",
                "1999-12-31T23:59:59Z",
            ),
            (
                (2000, 2, 29, 12, 0, 0),
                b"\x17\x0D000229120000Z",
                "2000-02-29T12:00:00Z",
            ),
            (
                (2049, 12, 31, 23, 59, 59),
                b"\x17\x0D491231235959Z",
                "2049-12-31T23:59:59Z",
            ),
        ] {
            let (y, mo, d, h, mi, s) = fields;
            let value = Asn1UtcTime::new(y, mo, d, h, mi, s).unwrap();
            assert_eq!(value.encode_to_vec(&der).unwrap(), wire, "{text}");
            let (used, back) = Asn1UtcTime::decode(wire, &options()).unwrap();
            assert_eq!((used, back), (wire.len(), value));
            assert_eq!(back.to_string(), text);
            assert_eq!(Asn1UtcTime::decode_der(wire, &options()).unwrap().1, value);
            assert_eq!(
                (
                    back.year(),
                    back.month(),
                    back.day(),
                    back.hour(),
                    back.minute(),
                    back.second()
                ),
                fields
            );
        }
        for year in [1949, 2050] {
            assert!(matches!(
                asn1_result(Asn1UtcTime::new(year, 1, 1, 0, 0, 0)),
                Err(Asn1Error::MalformedValue)
            ));
        }
    }

    #[test]
    fn only_the_der_form_with_seconds_and_z_is_accepted() {
        for wire in [
            &b"\x17\x0B1608011219Z"[..],  // no seconds
            b"\x17\x11160801121924+0800", // an offset instead of Z
            b"\x17\x0C160801121924",      // no Z
            b"\x17\x0D160801121924z",     // lowercase z
            b"\x17\x0D16O801121924Z",     // a letter among the digits
            b"\x17\x0F20160801121924Z",   // a four-digit year
        ] {
            assert!(
                matches!(
                    asn1_result(Asn1UtcTime::decode(wire, &options())),
                    Err(Asn1Error::MalformedValue)
                ),
                "{wire:02X?}"
            );
        }
    }

    #[test]
    fn the_calendar_is_checked_when_built_and_decoded() {
        assert!(Asn1UtcTime::new(2024, 2, 29, 0, 0, 0).is_ok());
        for (y, mo, d, h, mi, s) in [
            (2023, 2, 29, 0, 0, 0),
            (2024, 13, 1, 0, 0, 0),
            (2024, 4, 31, 0, 0, 0),
            (2024, 1, 1, 24, 0, 0),
            (2024, 1, 1, 0, 60, 0),
            (2024, 1, 1, 0, 0, 60),
        ] {
            assert!(matches!(
                asn1_result(Asn1UtcTime::new(y, mo, d, h, mi, s)),
                Err(Asn1Error::MalformedValue)
            ));
        }
        assert!(matches!(
            asn1_result(Asn1UtcTime::decode(b"\x17\x0D230229000000Z", &options())),
            Err(Asn1Error::MalformedValue)
        ));
    }

    #[test]
    fn ordering_is_chronological_and_another_tag_is_unexpected() {
        let earlier = Asn1UtcTime::new(1999, 12, 31, 23, 59, 59).unwrap();
        let later = Asn1UtcTime::new(2000, 1, 1, 0, 0, 0).unwrap();
        assert!(earlier < later);
        assert!(matches!(
            asn1_result(Asn1UtcTime::decode(b"\x18\x0F20160801121924Z", &options())),
            Err(Asn1Error::UnexpectedTag)
        ));
    }
}
