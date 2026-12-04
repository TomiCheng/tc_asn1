# tc_asn1_x9

[![crates.io](https://img.shields.io/crates/v/tc_asn1_x9.svg)](https://crates.io/crates/tc_asn1_x9)
[![docs.rs](https://docs.rs/tc_asn1_x9/badge.svg)](https://docs.rs/tc_asn1_x9)
[![CI](https://github.com/TomiCheng/tc_asn1/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_asn1/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

ANSI X9 structures, after Bouncy Castle's `Asn1.X9`: X9.62 and SEC 1
elliptic-curve parameters, private keys and ECDSA signatures, X9.42
Diffie-Hellman domain parameters and public keys, and the X9.42 KEK derivation
context.

The crate is built on `tc_asn1` and, like it, requires the standard library.
Every type decodes from BER, CER or DER and encodes under any of the three.

## Usage

```rust
use tc_asn1::{Decode, DecodingOptions};
use tc_asn1_x9::ec::{EcNamedCurve, EcPrivateKey, X962Parameters};

let (_, key) = EcPrivateKey::decode_der(der, &DecodingOptions::default())?;
if let Some(X962Parameters::NamedCurve(oid)) = key.parameters() {
    println!("{:?}", EcNamedCurve::from_oid(oid));
}
```

## Types

- **`ec`**: `X962Parameters`, `X9EcParameters`, `FieldId`, `Curve`,
  `CharacteristicTwo` with its `Basis` and `Pentanomial`, `EcPrivateKey`
  (RFC 5915), `EcdsaSigValue`, and `EcNamedCurve`, the X9.62 and SEC 2
  named-curve identifiers.
- **`dh`**: `DomainParameters`, `ValidationParams` and `DhPublicKey`.
- **`kdf`**: `OtherInfo` and `KeySpecificInfo` (RFC 2631).
- **`X9Algorithm`**: the X9 algorithm and key-agreement scheme identifiers.

## Limitations

- Structures only: no curve or group arithmetic. Constructors check the
  structure, such as positive integers and point lengths that match the
  field, not that a point is on its curve or a modulus is prime.
- Named curves are identifiers only; their parameters belong to curve crates.

## Security

`EcPrivateKey` wipes its private key octets on drop, including when decoding
fails after reading them. Its equality and hashing are not constant time.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
