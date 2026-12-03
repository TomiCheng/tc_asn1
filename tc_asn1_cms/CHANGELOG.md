# Changelog

All notable changes to `tc_asn1_cms` are documented in this file.

## 0.1.0 - 2026-12-04

Initial release.

### Added

- `content`: `ContentInfo`, the `ContentType` identifiers, and the content
  types of RFC 5652 (`SignedData`, `EnvelopedData`, `DigestedData`,
  `EncryptedData`, `AuthenticatedData`), RFC 3274 (`CompressedData`) and
  RFC 5083 (`AuthEnvelopedData`), with `CertificateChoices`,
  `RevocationInfoChoice`, `OriginatorInfo` and `ScvpReqRes`.
- `signed`: `SignerInfo`, `SignerIdentifier`, `IssuerAndSerialNumber`,
  `CmsAttribute`, `CmsAlgorithmProtection` (RFC 6211) and `BinaryTime`
  (RFC 6019).
- `recipient`: `RecipientInfo` and its alternatives, key transport, key
  agreement, KEK, password, KEM (RFC 9629) and other, with the identifiers
  they use.
- `params`: `GcmParameters` and `CcmParameters` (RFC 5084).
- `ecc`: `EccCmsSharedInfo` and `MqvUserKeyingMaterial` (RFC 5753).
- `tsd`: `TimeStampedData`, `MetaData`, `Evidence`, `TimeStampAndCrl` and
  `TimeStampTokenEvidence` (RFC 5544).
- `io`: a streaming reader and writer for `ContentInfo`, each content type,
  `EncapsulatedContentInfo` and `EncryptedContentInfo`, which read and write
  content in pieces through `std::io`. The writers use indefinite lengths and
  so write BER or CER. After an error other than `InvalidInput` a reader
  fails for good, and the `Asn1Reader` underneath with it.
