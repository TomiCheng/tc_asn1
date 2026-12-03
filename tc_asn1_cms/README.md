# tc_asn1_cms

[![crates.io](https://img.shields.io/crates/v/tc_asn1_cms.svg)](https://crates.io/crates/tc_asn1_cms)
[![docs.rs](https://docs.rs/tc_asn1_cms/badge.svg)](https://docs.rs/tc_asn1_cms)
[![CI](https://github.com/TomiCheng/tc_asn1/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_asn1/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

CMS (RFC 5652) structures, after Bouncy Castle's `Asn1.Cms`: `ContentInfo`
and the content types, signers, recipients, and the parameters and
structures of the RFCs that extend CMS.

The crate is built on `tc_asn1`, `tc_asn1_x500` and `tc_asn1_x509` and, like
them, requires the standard library. Every type decodes from BER, CER or DER
and encodes under any of the three. Streaming readers and writers handle
content too large to hold in memory.

## Usage

```rust
use tc_asn1::{Decode, DecodingOptions};
use tc_asn1_cms::content::{ContentInfo, ContentType, SignedData};

let (_, info) = ContentInfo::decode(der, &DecodingOptions::default())?;
if *info.content_type() == ContentType::SIGNED_DATA.oid() {
    if let Some(content) = info.content() {
        let (_, signed) = SignedData::decode(content.raw(), &DecodingOptions::default())?;
        println!("{} signers", signed.signer_infos().len());
    }
}
```

## Types

- **`content`**: `ContentInfo`, `ContentType`, and the content types
  `SignedData`, `EnvelopedData`, `DigestedData`, `EncryptedData`,
  `AuthenticatedData`, `CompressedData` (RFC 3274) and `AuthEnvelopedData`
  (RFC 5083), with the certificate and revocation choices they carry.
- **`signed`**: `SignerInfo`, `SignerIdentifier`, `IssuerAndSerialNumber`,
  and the CMS attributes, including `CmsAlgorithmProtection` (RFC 6211) and
  `BinaryTime` (RFC 6019).
- **`recipient`**: `RecipientInfo` and each kind of recipient, including
  `KemRecipientInfo` (RFC 9629).
- **`params`**: `GcmParameters` and `CcmParameters` (RFC 5084).
- **`ecc`**: `EccCmsSharedInfo` and `MqvUserKeyingMaterial` (RFC 5753).
- **`tsd`**: `TimeStampedData` and its evidence (RFC 5544).
- **`io`**: a streaming reader and writer for `ContentInfo` and each content
  type.

## Limitations

- Structures only: no signing, verification, encryption or key agreement.
- The streaming writers use indefinite lengths, so they write BER or CER and
  refuse DER. A DER encoding comes from the in-memory types.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
