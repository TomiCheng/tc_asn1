# Changelog

All notable changes to `tc_asn1_pkcs` are documented in this file.

## 0.1.0 - Unreleased

Initial release.

### Added

- PKCS #1: `RsaPublicKey`, `RsaPrivateKey`, `OtherPrimeInfo`,
  `RsassaPssParams`, `RsaesOaepParams` and `Pkcs1Algorithm`, after Bouncy
  Castle's `RsaPublicKeyStructure`, `RsaPrivateKeyStructure`,
  `RsassaPssParameters` and `RsaesOaepParameters`.
- PKCS #3: `DhParameter` and `Pkcs3Algorithm`.
- PKCS #5: `PbeParameter`, `Pbes2Params`, `Pbkdf2Params`, `Pbmac1Params`,
  `Rc2CbcParameter`, `Pkcs5Algorithm`, and `ScryptParams` (RFC 7914).
- PKCS #7: `SignedData`, whose content is a whole `ContentInfo` rather than
  the OCTET STRING of CMS.
- PKCS #8: `PrivateKeyInfo`, with the attributes and public key of RFC 5958,
  and `EncryptedPrivateKeyInfo`.
- PKCS #9: `Pkcs9Attribute`, the attribute type identifiers.
- PKCS #10: `CertificationRequest` and `CertificationRequestInfo`.
- PKCS #12: `Pfx`, `MacData`, `AuthenticatedSafe`, `SafeBag`, `CertBag`,
  `CrlBag` and `Pkcs12Algorithm`.
- Re-exports of the types PKCS shares with other crates: `ContentInfo`,
  `EncryptedData`, `IssuerAndSerialNumber` and `SignerInfo` from
  `tc_asn1_cms`, `Attribute` from `tc_asn1_x500` and `DigestInfo` from
  `tc_asn1_x509`.

### Compatibility

- Constructors return `Self` and do not check their values, unlike those of
  `tc_asn1_x509` and `tc_asn1_x9`. Checks happen when decoding, so a value
  built from parts that decoding rejects still encodes.
- Bouncy Castle's `Pkcs12PbeParams` is `PbeParameter`, which has the same
  encoding, and its `EncryptionScheme` and `KeyDerivationFunc` are
  `AlgorithmIdentifier`s.
- `CertificationRequestInfo` refuses to decode a `challengePassword`
  attribute with more than one value, as Bouncy Castle does.
- `PrivateKeyInfo` reads version 1 without a public key and a present but
  empty attribute set, as Bouncy Castle does, and writes them back as read.
