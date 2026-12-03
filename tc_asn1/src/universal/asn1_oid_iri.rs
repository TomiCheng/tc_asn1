use std::fmt;

use super::tag;
use std::io::{self, Read, Write};

use crate::asn1_error::Asn1Error;
use crate::traits::decode_content::read_primitive_contents;
use crate::{
    Asn1Reader, Asn1Writer, DecodeContent, DecodingContext, EncodeContent, EncodeTagged,
    EncodingOptions,
};

fn valid_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return label.len() == 1 || !label.starts_with('0');
    }
    if label.starts_with('-') || label.ends_with('-') {
        return false;
    }
    let mut chars = label.chars();
    if chars.nth(2) == Some('-') && chars.next() == Some('-') {
        return false;
    }
    label.chars().all(|c| {
        let n = c as u32;
        c.is_ascii_alphanumeric()
            || matches!(c, '-' | '.' | '_' | '~')
            || matches!(n, 0xA0..=0xDFFE | 0xF900..=0xFDCF | 0xFDF0..=0xFFEF)
            || ((0x10000..=0xDFFFD).contains(&n) && n & 0xFFFF <= 0xFFFD)
            || (0xE1000..=0xEFFFD).contains(&n)
    })
}

macro_rules! iri {
    ($name:ident, $tag:ident, $absolute:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, Eq, PartialEq, Hash)]
        pub struct $name {
            text: String,
        }

        impl $name {
            #[doc = concat!("The identifier octets, [`tag::", stringify!($tag), "`](crate::tag::", stringify!($tag), ").")]
            pub const TAG: &'static [u8] = tag::$tag;

            /// Validates the path and every label, then copies the text.
            /// Variable time: branches on the characters and path length.
            pub fn new(text: &str) -> io::Result<Self> {
                let labels = if $absolute {
                    text.strip_prefix('/').ok_or(Asn1Error::MalformedValue)?
                } else {
                    text
                };
                if !labels.split('/').all(valid_label) {
                    return Err(Asn1Error::MalformedValue.into());
                }
                Ok(Self {
                    text: String::from(text),
                })
            }

            /// The raw UTF-8 path; no registry lookup or A-label conversion.
            pub fn as_str(&self) -> &str {
                &self.text
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.text)
            }
        }

        impl DecodeContent for $name {
            const CONSTRUCTED: bool = false;

            fn decode_content_from_reader<R: Read>(
                reader: &mut Asn1Reader<R>,
                context: &mut DecodingContext,
            ) -> io::Result<Self> {
                Self::decode_content(&read_primitive_contents(reader)?, context)
            }

            fn decode_content(value: &[u8], _context: &mut DecodingContext) -> io::Result<Self> {
                Self::new(std::str::from_utf8(value).map_err(|_| Asn1Error::MalformedValue)?)
            }
        }

        impl EncodeContent for $name {
            fn encode_content_to_writer<W: Write>(
                &self,
                _rules: &EncodingOptions,
                out: &mut Asn1Writer<W>,
            ) -> io::Result<()> {
                out.value(self.text.as_bytes())
            }

            fn content_len(&self, _rules: &EncodingOptions) -> u64 {
                self.text.len() as u64
            }
        }

        impl EncodeTagged for $name {}

        super::universal_type!($name);

        #[cfg(feature = "zeroize")]
        impl tc_zeroize::Zeroize for $name {
            fn zeroize(&mut self) {
                crate::wipe::wipe_string(&mut self.text);
                self.text.push_str(if $absolute { "/0" } else { "0" });
            }
        }
    };
}

iri!(
    Asn1OidIri,
    OID_IRI,
    true,
    r#"An absolute OID path starting with `/`; not a general URL.

# Examples

```
use tc_asn1::{Asn1OidIri, Decode, DecodingOptions, Encode, EncodingOptions};

let oid = Asn1OidIri::new("/ISO/Registration_Authority/19785.CBEFF")?;
assert!(oid.as_str().starts_with("/ISO/"));

// The contents are the UTF-8 text itself; a tag over 30 takes two octets.
let der = oid.encode_to_vec(&EncodingOptions::DER)?;
assert_eq!(&der[..4], &[0x1F, 0x23, 0x27, b'/']);
let (_, back) = Asn1OidIri::decode(&der, &DecodingOptions::default())?;
assert_eq!(back, oid);

// An integer label may not have a leading zero, and the path must be absolute.
assert!(Asn1OidIri::new("/ISO/01").is_err());
assert!(Asn1OidIri::new("ISO/1").is_err());
# Ok::<(), std::io::Error>(())
```"#
);
iri!(
    Asn1RelativeOidIri,
    RELATIVE_OID_IRI,
    false,
    r#"A relative OID path without the leading `/`.

# Examples

```
use tc_asn1::{Asn1RelativeOidIri, Encode, EncodingOptions};

let oid = Asn1RelativeOidIri::new("\u{53F0}\u{5317}/0/TLV-encoded")?;
assert_eq!(oid.as_str(), "\u{53F0}\u{5317}/0/TLV-encoded");
let der = oid.encode_to_vec(&EncodingOptions::DER)?;
assert_eq!(der[..2], [0x1F, 0x24]);

// A leading `/` would make it absolute.
assert!(Asn1RelativeOidIri::new("/\u{53F0}\u{5317}").is_err());
# Ok::<(), std::io::Error>(())
```"#
);

#[cfg(test)]
mod tests {
    use crate::asn1_error::asn1_result;

    use super::{Asn1OidIri, Asn1RelativeOidIri, valid_label};
    use crate::asn1_error::Asn1Error;
    use crate::{Decode, DecodingOptions, Encode, EncodingOptions};

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn labels_follow_x660_section_7_5() {
        for label in [
            "ISO",
            "0",
            "19785.CBEFF",
            "a-b",
            "x_y~z",
            "\u{53F0}\u{5317}",
            "abc--d",
        ] {
            assert!(valid_label(label), "{label:?}");
        }
        // `--` in the third and fourth places is reserved for IDNA prefixes
        for label in ["", "01", "-a", "a-", "ab--cd", "a b", "a/b", "\u{FFFE}"] {
            assert!(!valid_label(label), "{label:?}");
        }
    }

    #[test]
    fn the_absolute_form_needs_the_leading_slash_and_the_relative_form_forbids_it() {
        assert!(Asn1OidIri::new("/ISO/1").is_ok());
        assert!(matches!(
            asn1_result(Asn1OidIri::new("ISO/1")),
            Err(Asn1Error::MalformedValue)
        ));
        assert!(matches!(
            asn1_result(Asn1OidIri::new("/")),
            Err(Asn1Error::MalformedValue)
        ));
        assert!(Asn1RelativeOidIri::new("ISO/1").is_ok());
        assert!(matches!(
            asn1_result(Asn1RelativeOidIri::new("/ISO/1")),
            Err(Asn1Error::MalformedValue)
        ));
        assert!(matches!(
            asn1_result(Asn1RelativeOidIri::new("")),
            Err(Asn1Error::MalformedValue)
        ));
    }

    #[test]
    fn the_wire_form_is_the_utf8_text_under_the_two_octet_tags() {
        let der = EncodingOptions::DER;
        let absolute = Asn1OidIri::new("/ISO/1").unwrap();
        let wire = absolute.encode_to_vec(&der).unwrap();
        assert_eq!(wire, b"\x1F\x23\x06/ISO/1");
        let (used, back) = Asn1OidIri::decode(&wire, &options()).unwrap();
        assert_eq!((used, &back), (wire.len(), &absolute));
        assert_eq!(back.to_string(), "/ISO/1");

        let relative = Asn1RelativeOidIri::new("\u{53F0}\u{5317}/0").unwrap();
        let wire = relative.encode_to_vec(&der).unwrap();
        assert_eq!(wire, b"\x1F\x24\x08\xE5\x8F\xB0\xE5\x8C\x97/0");
        assert_eq!(
            Asn1RelativeOidIri::decode(&wire, &options()).unwrap().1,
            relative
        );
    }

    #[test]
    fn bad_utf8_bad_labels_and_the_other_tag_are_rejected_on_decode() {
        for wire in [
            &b"\x1F\x23\x02/\xFF"[..],
            b"\x1F\x23\x03/01",
            b"\x1F\x24\x02-a",
        ] {
            let result = if wire[1] == 0x23 {
                Asn1OidIri::decode(wire, &options()).map(|_| ())
            } else {
                Asn1RelativeOidIri::decode(wire, &options()).map(|_| ())
            };
            assert!(
                matches!(asn1_result(result), Err(Asn1Error::MalformedValue)),
                "{wire:02X?}"
            );
        }
        assert!(matches!(
            asn1_result(Asn1OidIri::decode(b"\x1F\x24\x01a", &options())),
            Err(Asn1Error::UnexpectedTag)
        ));
        assert!(matches!(
            asn1_result(Asn1RelativeOidIri::decode(b"\x1F\x23\x02/a", &options())),
            Err(Asn1Error::UnexpectedTag)
        ));
    }
}
