//! RFC 8018 key derivation, encryption scheme and PRF object identifiers.
//!
//! This table names known algorithms without restricting algorithm policy.

use tc_asn1::{Asn1Oid, NamedOid};

/// PKCS#5 algorithm names, the HMAC PRFs PBKDF2 takes and the ciphers of the RSADSI arc.
///
/// ```
/// use tc_asn1_pkcs::Pkcs5Algorithm;
///
/// assert_eq!(Pkcs5Algorithm::PBES2.dotted(), "1.2.840.113549.1.5.13");
/// assert_eq!(
///     Pkcs5Algorithm::from_oid(&Pkcs5Algorithm::HMAC_WITH_SHA256.oid()),
///     Some(Pkcs5Algorithm::HMAC_WITH_SHA256),
/// );
/// ```
pub struct Pkcs5Algorithm;

impl Pkcs5Algorithm {
    /// The pbeWithMD2AndDES-CBC identifier, a PBES1 scheme.
    pub const PBE_WITH_MD2_AND_DES_CBC: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x01],
        "1.2.840.113549.1.5.1",
        "pbeWithMD2AndDES-CBC",
    );

    /// The pbeWithMD5AndDES-CBC identifier, a PBES1 scheme.
    pub const PBE_WITH_MD5_AND_DES_CBC: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x03],
        "1.2.840.113549.1.5.3",
        "pbeWithMD5AndDES-CBC",
    );

    /// The pbeWithMD2AndRC2-CBC identifier, a PBES1 scheme.
    pub const PBE_WITH_MD2_AND_RC2_CBC: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x04],
        "1.2.840.113549.1.5.4",
        "pbeWithMD2AndRC2-CBC",
    );

    /// The pbeWithMD5AndRC2-CBC identifier, a PBES1 scheme.
    pub const PBE_WITH_MD5_AND_RC2_CBC: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x06],
        "1.2.840.113549.1.5.6",
        "pbeWithMD5AndRC2-CBC",
    );

    /// The pbeWithSHA1AndDES-CBC identifier, a PBES1 scheme.
    pub const PBE_WITH_SHA1_AND_DES_CBC: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0a],
        "1.2.840.113549.1.5.10",
        "pbeWithSHA1AndDES-CBC",
    );

    /// The pbeWithSHA1AndRC2-CBC identifier, a PBES1 scheme.
    pub const PBE_WITH_SHA1_AND_RC2_CBC: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0b],
        "1.2.840.113549.1.5.11",
        "pbeWithSHA1AndRC2-CBC",
    );

    /// The id-PBKDF2 identifier.
    pub const PBKDF2: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c],
        "1.2.840.113549.1.5.12",
        "id-PBKDF2",
    );

    /// The id-PBES2 identifier.
    pub const PBES2: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d],
        "1.2.840.113549.1.5.13",
        "id-PBES2",
    );

    /// The id-PBMAC1 identifier, a password-based MAC.
    pub const PBMAC1: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0e],
        "1.2.840.113549.1.5.14",
        "id-PBMAC1",
    );

    /// The id-scrypt identifier of RFC 7914, a PBES2 key derivation.
    pub const SCRYPT: NamedOid = NamedOid::new(
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x04, 0x0b],
        "1.3.6.1.4.1.11591.4.11",
        "id-scrypt",
    );

    /// The id-hmacWithSHA1 identifier, the default PBKDF2 PRF.
    pub const HMAC_WITH_SHA1: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07],
        "1.2.840.113549.2.7",
        "id-hmacWithSHA1",
    );

    /// The id-hmacWithSHA224 identifier.
    pub const HMAC_WITH_SHA224: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x08],
        "1.2.840.113549.2.8",
        "id-hmacWithSHA224",
    );

    /// The id-hmacWithSHA256 identifier.
    pub const HMAC_WITH_SHA256: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09],
        "1.2.840.113549.2.9",
        "id-hmacWithSHA256",
    );

    /// The id-hmacWithSHA384 identifier.
    pub const HMAC_WITH_SHA384: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a],
        "1.2.840.113549.2.10",
        "id-hmacWithSHA384",
    );

    /// The id-hmacWithSHA512 identifier.
    pub const HMAC_WITH_SHA512: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b],
        "1.2.840.113549.2.11",
        "id-hmacWithSHA512",
    );

    /// The id-hmacWithSHA512-224 identifier.
    pub const HMAC_WITH_SHA512_224: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0c],
        "1.2.840.113549.2.12",
        "id-hmacWithSHA512-224",
    );

    /// The id-hmacWithSHA512-256 identifier.
    pub const HMAC_WITH_SHA512_256: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0d],
        "1.2.840.113549.2.13",
        "id-hmacWithSHA512-256",
    );

    /// The rc2CBC identifier, a PBES2 encryption scheme.
    pub const RC2_CBC: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x02],
        "1.2.840.113549.3.2",
        "rc2CBC",
    );

    /// The rc4 identifier, from the arc of the ciphers here; RFC 8018 has no use for it.
    pub const RC4: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x04],
        "1.2.840.113549.3.4",
        "rc4",
    );

    /// The des-EDE3-CBC identifier, a PBES2 encryption scheme.
    pub const DES_EDE3_CBC: NamedOid = NamedOid::new(
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07],
        "1.2.840.113549.3.7",
        "des-EDE3-CBC",
    );

    /// Every identifier above.
    pub const ALL: &'static [NamedOid] = &[
        Self::PBE_WITH_MD2_AND_DES_CBC,
        Self::PBE_WITH_MD5_AND_DES_CBC,
        Self::PBE_WITH_MD2_AND_RC2_CBC,
        Self::PBE_WITH_MD5_AND_RC2_CBC,
        Self::PBE_WITH_SHA1_AND_DES_CBC,
        Self::PBE_WITH_SHA1_AND_RC2_CBC,
        Self::PBKDF2,
        Self::PBES2,
        Self::PBMAC1,
        Self::SCRYPT,
        Self::HMAC_WITH_SHA1,
        Self::HMAC_WITH_SHA224,
        Self::HMAC_WITH_SHA256,
        Self::HMAC_WITH_SHA384,
        Self::HMAC_WITH_SHA512,
        Self::HMAC_WITH_SHA512_224,
        Self::HMAC_WITH_SHA512_256,
        Self::RC2_CBC,
        Self::RC4,
        Self::DES_EDE3_CBC,
    ];

    /// The entry with this identifier, if any.
    /// Variable time; for public values.
    pub fn from_oid(oid: &Asn1Oid) -> Option<NamedOid> {
        NamedOid::find(Self::ALL, oid)
    }
}

#[cfg(test)]
mod tests {
    use std::string::ToString;

    use tc_asn1::Asn1Oid;

    use super::Pkcs5Algorithm;

    #[test]
    fn every_pkcs5_identifier_matches_its_dotted_form_and_lookup_name() {
        for entry in Pkcs5Algorithm::ALL {
            let parsed: Asn1Oid = entry.dotted().parse().unwrap();
            assert_eq!(parsed, entry.oid());
            assert_eq!(entry.oid().to_string(), entry.dotted());
            assert_eq!(Pkcs5Algorithm::from_oid(&parsed), Some(*entry));
        }
        assert_eq!(Pkcs5Algorithm::from_oid(&"1.2.3.4".parse().unwrap()), None);
    }
}
