//! PKCS #3 object identifiers.
//!
//! This table names known algorithms without restricting algorithm policy.

use tc_asn1::{Asn1Oid, NamedOid};

/// The PKCS #3 key-agreement algorithm, whose parameters are a
/// [`DhParameter`](crate::DhParameter).
///
/// ```
/// use tc_asn1_pkcs::Pkcs3Algorithm;
///
/// assert_eq!(Pkcs3Algorithm::DH_KEY_AGREEMENT.dotted(), "1.2.840.113549.1.3.1");
/// ```
pub struct Pkcs3Algorithm;

impl Pkcs3Algorithm {
    /// The dhKeyAgreement identifier.
    pub const DH_KEY_AGREEMENT: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x03, 0x01],
        "1.2.840.113549.1.3.1",
        "dhKeyAgreement",
    );

    /// Every identifier above.
    pub const ALL: &'static [NamedOid] = &[Self::DH_KEY_AGREEMENT];

    /// The entry with this identifier, if any.
    /// Variable time; for public values.
    pub fn from_oid(oid: &Asn1Oid) -> Option<NamedOid> {
        NamedOid::find(Self::ALL, oid)
    }
}

#[cfg(test)]
mod tests {
    use tc_asn1::Asn1Oid;

    use super::Pkcs3Algorithm;

    #[test]
    fn every_pkcs3_identifier_matches_its_dotted_form_and_lookup_name() {
        for entry in Pkcs3Algorithm::ALL {
            let parsed: Asn1Oid = entry.dotted().parse().unwrap();
            assert_eq!(parsed, entry.oid());
            assert_eq!(Pkcs3Algorithm::from_oid(&parsed), Some(*entry));
        }
        assert_eq!(Pkcs3Algorithm::from_oid(&"1.2.3.4".parse().unwrap()), None);
    }
}
