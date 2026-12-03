# tc_asn1

BER, CER and DER codecs for the ASN.1 universal types, and a toolkit for
writing ASN.1 schemas as Rust types. Streaming is the core: `Asn1Reader`
and `Asn1Writer` work over any `std::io::Read` and `std::io::Write`, and the
slice methods are helpers around them. No macros, no dependencies unless an
optional feature is on.

## Usage

```rust
use tc_asn1::{Asn1Integer, Decode, DecodingOptions, Encode, EncodingOptions};

let der = Asn1Integer::from(300).encode_to_vec(&EncodingOptions::DER)?;
let (_, back) = Asn1Integer::decode_der(&der, &DecodingOptions::default())?;
assert_eq!(back, Asn1Integer::from(300));
# Ok::<(), std::io::Error>(())
```

## Features

- `zeroize`: implements `tc_zeroize::Zeroize` for every type that owns
  data, so a value can be erased; no value wipes itself on drop.
- `chrono`: converts `Asn1UtcTime` and `Asn1GeneralizedTime` to and from
  `chrono::DateTime<Utc>`.

## More

The full guide, with a schema written as Rust types, is the
[README on GitHub](https://github.com/TomiCheng/tc_asn1/blob/main/tc_asn1/README.md);
the API is on [docs.rs](https://docs.rs/tc_asn1).
