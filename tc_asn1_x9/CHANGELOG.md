# Changelog

All notable changes to `tc_asn1_x9` are documented in this file.

## 0.1.0 - 2026-12-04

Initial release.

### Added

- `ec`: `X962Parameters`, `X9EcParameters`, `FieldId`, `Curve`,
  `CharacteristicTwo`, `Basis`, `Pentanomial`, `EcPrivateKey` (RFC 5915) and
  `EcNamedCurve`, after Bouncy Castle's `X962Parameters`, `X9ECParameters`,
  `X9FieldID`, `X9Curve`, `ECPrivateKeyStructure` and the identifiers of
  `X962NamedCurves` and `SECObjectIdentifiers`; and `EcdsaSigValue`, the
  `ECDSA-Sig-Value` of X9.62 and SEC 1, which Bouncy Castle writes as a bare
  sequence of two integers.
- `dh`: `DomainParameters`, `ValidationParams` and `DhPublicKey`, after
  Bouncy Castle's `DomainParameters`, `ValidationParams` and `DHPublicKey`.
- `kdf`: `OtherInfo` and `KeySpecificInfo`, after Bouncy Castle's classes of
  the same names.
- `X9Algorithm`, after Bouncy Castle's `X9ObjectIdentifiers`.

### Compatibility

- Fallible constructors return `io::Result`, as in `tc_asn1_x509`, and check
  what decoding checks, so a value built in code encodes as one decoded
  would.
- `FieldId` and `Basis` are `#[non_exhaustive]`: their alternatives are
  told apart by OID, so a later revision of X9.62 can add one, and a value
  decoded as `Other` today would then decode as the new variant.
  `X962Parameters` is a CHOICE with no extension marker and stays exhaustive.
- `EcNamedCurve` holds identifiers only. The curve parameters of Bouncy
  Castle's `X962NamedCurves` and `ECNamedCurveTable` are not here.
- Bouncy Castle's obsolete `DHDomainParameters` and `DHValidationParms` are
  not ported.
