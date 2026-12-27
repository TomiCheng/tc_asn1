# tc_asn1

A Rust workspace for ASN.1. It holds the X.690 codec crate, `tc_asn1`, which
carries no protocol knowledge of its own, and the crates that build protocol
structures on it: `tc_asn1_x500` for X.500 names, `tc_asn1_x509` for X.509
certificates and CRLs, `tc_asn1_cms` for CMS, `tc_asn1_x9` for the ANSI
X9 elliptic-curve and Diffie-Hellman structures, and `tc_asn1_pkcs` for the
PKCS keys, requests and files. Each crate is
published separately and keeps its own README, changelog, and validation
commands.

[![CI](https://github.com/TomiCheng/tc_asn1/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_asn1/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

## Crates

| Crate | Version | Description |
| --- | --- | --- |
| [`tc_asn1`](tc_asn1) | [![crates.io](https://img.shields.io/crates/v/tc_asn1.svg)](https://crates.io/crates/tc_asn1) [![docs.rs](https://docs.rs/tc_asn1/badge.svg)](https://docs.rs/tc_asn1) | BER, CER and DER codecs for the ASN.1 universal types, and the traits through which a schema's structures become Rust types with the same encoding and decoding as the built-in ones. Any BER can also be decoded into a tree without a schema. Streaming is the core: values are read and written over `std::io`, and the slice methods are helpers. No macros, and no dependencies unless an optional feature is on. |
| [`tc_asn1_x500`](tc_asn1_x500) | [![crates.io](https://img.shields.io/crates/v/tc_asn1_x500.svg)](https://crates.io/crates/tc_asn1_x500) [![docs.rs](https://docs.rs/tc_asn1_x500/badge.svg)](https://docs.rs/tc_asn1_x500) | X.500 distinguished names as used for the subject and issuer of X.509 certificates: `Name`, its relative distinguished names and attribute type-and-value pairs, the X.520 `DirectoryString`, and constants for the attribute types found in names. Converts to and from RFC 4514 text and compares strictly or with the matching of RFC 5280 §7.1. Requires `std`, depends only on `tc_asn1`. |
| [`tc_asn1_x509`](tc_asn1_x509) | [![crates.io](https://img.shields.io/crates/v/tc_asn1_x509.svg)](https://crates.io/crates/tc_asn1_x509) [![docs.rs](https://docs.rs/tc_asn1_x509/badge.svg)](https://docs.rs/tc_asn1_x509) | X.509 and PKIX structures after Bouncy Castle's `Asn1.X509`: certificates, CRLs, attribute certificates, every RFC 5280 extension value, `GeneralName` and `AlgorithmIdentifier`. Decoded certificates, CRLs and attribute certificates keep their signed octets as received. Requires `std`, depends on `tc_asn1` and `tc_asn1_x500`; a default-off `chrono` feature converts `Time`. |
| [`tc_asn1_cms`](tc_asn1_cms) | [![crates.io](https://img.shields.io/crates/v/tc_asn1_cms.svg)](https://crates.io/crates/tc_asn1_cms) [![docs.rs](https://docs.rs/tc_asn1_cms/badge.svg)](https://docs.rs/tc_asn1_cms) | CMS (RFC 5652) structures after Bouncy Castle's `Asn1.Cms`: `ContentInfo` and every content type, signers, recipients, and the structures of the RFCs that extend CMS, with streaming readers and writers for content too large to hold in memory. Requires `std`, depends on `tc_asn1`, `tc_asn1_x500` and `tc_asn1_x509`. |
| [`tc_asn1_x9`](tc_asn1_x9) | [![crates.io](https://img.shields.io/crates/v/tc_asn1_x9.svg)](https://crates.io/crates/tc_asn1_x9) [![docs.rs](https://docs.rs/tc_asn1_x9/badge.svg)](https://docs.rs/tc_asn1_x9) | ANSI X9 structures after Bouncy Castle's `Asn1.X9`: X9.62 and SEC 1 curve parameters, private keys and ECDSA signatures, the named-curve identifiers, X9.42 Diffie-Hellman domain parameters and public keys, and the X9.42 KEK derivation context. No curve or group arithmetic. Requires `std`, depends on `tc_asn1` with its `zeroize` feature. |
| [`tc_asn1_pkcs`](tc_asn1_pkcs) | [![crates.io](https://img.shields.io/crates/v/tc_asn1_pkcs.svg)](https://crates.io/crates/tc_asn1_pkcs) [![docs.rs](https://docs.rs/tc_asn1_pkcs/badge.svg)](https://docs.rs/tc_asn1_pkcs) | PKCS structures after Bouncy Castle's `Asn1.Pkcs`: PKCS #1 RSA keys and PSS and OAEP parameters, PKCS #3 and #5 parameters, PKCS #7 signed data, PKCS #8 private keys, PKCS #9 attribute types, PKCS #10 requests and PKCS #12 files. No cryptography. Requires `std`, depends on `tc_asn1` with its `zeroize` feature, `tc_asn1_x500`, `tc_asn1_x509` and `tc_asn1_cms`. |

`tc_asn1` knows the X.690 rules and nothing of any protocol; the OIDs,
attribute types and matching rules of X.500 live in `tc_asn1_x500`, which
depends on nothing but `tc_asn1`, the structures of X.509 and PKIX in
`tc_asn1_x509`, built on both, and those of CMS in `tc_asn1_cms`, built on
all three. `tc_asn1_x9` is built on `tc_asn1` alone, and `tc_asn1_pkcs` on
all of them but `tc_asn1_x9`.

## Requirements

Rust 1.85 or later, edition 2024. All six crates require the standard
library. `tc_asn1` has no
dependencies by default; its optional features add one each: `zeroize` adds
`tc_zeroize` to erase secret octets, `chrono` adds `chrono` for converting
UTCTime and GeneralizedTime. `tc_asn1_x500` has no features and depends only on
`tc_asn1`. `tc_asn1_x509` depends on `tc_asn1` and `tc_asn1_x500`; its optional
`chrono` feature adds `chrono` and turns on `tc_asn1`'s. `tc_asn1_cms` has no
features and depends on those three. `tc_asn1_x9` has no features and
depends on `tc_asn1` with `zeroize` turned on, to wipe EC private keys.
`tc_asn1_pkcs` has no features and depends on the first four, also with
`zeroize` turned on, to wipe private keys.

## Workspace checks

```text
cargo test --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo doc --locked --no-deps
```

CI additionally runs these on Linux x64, i686 and ARM64, macOS ARM64, and
Windows x64, checks the `wasm32-unknown-unknown` target and each crate's
dependency tree on it, pins an MSRV job to Rust
1.85.0, and verifies the package archives.
See [.github/workflows/ci.yml](.github/workflows/ci.yml).

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
