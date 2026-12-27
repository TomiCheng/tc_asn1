# tc_asn1_pkcs

[![crates.io](https://img.shields.io/crates/v/tc_asn1_pkcs.svg)](https://crates.io/crates/tc_asn1_pkcs)
[![docs.rs](https://docs.rs/tc_asn1_pkcs/badge.svg)](https://docs.rs/tc_asn1_pkcs)
[![CI](https://github.com/TomiCheng/tc_asn1/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_asn1/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

PKCS structures, after Bouncy Castle's `Asn1.Pkcs`: RSA keys and scheme
parameters, password-based encryption parameters, private key containers,
certification requests and PKCS #12 files.

The crate is built on `tc_asn1`, `tc_asn1_x500`, `tc_asn1_x509` and
`tc_asn1_cms` and, like them, requires the standard library. Every type
decodes from BER, CER or DER and encodes under any of the three.

## Usage

```rust
use tc_asn1::{Decode, DecodingOptions};
use tc_asn1_pkcs::{Pkcs1Algorithm, PrivateKeyInfo, RsaPrivateKey};

let (_, info) = PrivateKeyInfo::decode_der(der, &DecodingOptions::default())?;
if *info.algorithm().algorithm() == Pkcs1Algorithm::RSA_ENCRYPTION.oid() {
    let octets = info.private_key().as_bytes();
    let (_, key) = RsaPrivateKey::decode_der(octets, &DecodingOptions::default())?;
    println!("modulus: {}", key.modulus());
}
```

## Types

- **PKCS #1**: `RsaPublicKey`, `RsaPrivateKey` with its `OtherPrimeInfo`,
  `RsassaPssParams`, `RsaesOaepParams`, `DigestInfo` and `Pkcs1Algorithm`.
- **PKCS #3**: `DhParameter` and `Pkcs3Algorithm`.
- **PKCS #5**: `PbeParameter`, `Pbes2Params`, `Pbkdf2Params`,
  `Pbmac1Params`, `ScryptParams` (RFC 7914), `Rc2CbcParameter` and
  `Pkcs5Algorithm`.
- **PKCS #7**: `SignedData`, and `ContentInfo`, `EncryptedData`,
  `IssuerAndSerialNumber` and `SignerInfo` from `tc_asn1_cms`.
- **PKCS #8**: `PrivateKeyInfo`, with the public key of RFC 5958, and
  `EncryptedPrivateKeyInfo`.
- **PKCS #9**: `Pkcs9Attribute`, the attribute type identifiers, and
  `Attribute` from `tc_asn1_x500`.
- **PKCS #10**: `CertificationRequest` and `CertificationRequestInfo`.
- **PKCS #12**: `Pfx`, `MacData`, `AuthenticatedSafe`, `SafeBag`, `CertBag`,
  `CrlBag` and `Pkcs12Algorithm`.

## Limitations

- Structures only: no key derivation, encryption, signing or MAC.
- Constructors do not check the values they are given. Decoding rejects some
  that cannot be right, such as an RSA modulus that is not positive, but not
  all: `ScryptParams` and `DhParameter` take any integers. Whether a key or a
  parameter is safe to use is for the code that uses it to judge.

## Security

`RsaPrivateKey`, `OtherPrimeInfo`, `PrivateKeyInfo` and `SafeBag` wipe their
secret values on drop, including when decoding fails after reading them, and
leave them out of `Debug`. Their equality and hashing are not constant time.
Input and encoded buffers are the caller's to wipe, and so is the
`ContentInfo` around the bags of a PKCS #12 file, which holds a `keyBag` in
the clear when the file does not encrypt it.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
