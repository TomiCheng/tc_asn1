# Changelog

All notable changes to `tc_asn1` are documented in this file.

## 0.3.0 - 2026-12-04

A redesign around streaming: reading and writing go through `Asn1Reader`
and `Asn1Writer`, and the methods on `&[u8]` and `Vec<u8>` are helpers
around them.

### Changed

- The standard library is required. The crate is no longer `no_std`, and
  the `std` feature is gone.
- Every fallible method returns `std::io::Result`. A rejected encoding is
  `InvalidData` carrying an `Asn1Error`, which `get_ref` and `downcast_ref`
  give back; input ending inside a value is `UnexpectedEof`; a call out of
  order is `InvalidInput`. `Asn1Error` is `#[non_exhaustive]`.
- `Asn1Reader` and `Asn1Writer` move from `io` to the crate root, concrete types over
  any `std::io::Read` and `std::io::Write`, taken by value or by `&mut`.
  - The reader goes one node at a time: `read` gives `Kind::Begin`,
    `Kind::Primitive` or `Kind::End`, then `header`, `kind`, `class`,
    `length`, `value` and `skip` act on that node, and `into_inner` gives
    the input back. It holds every `DecodingOptions` limit as the input
    arrives. `is_der_length` tells whether the length was written as DER
    requires, which `length` alone cannot show.
  - After an error other than `InvalidInput` the reader fails for good:
    every later `read`, `value` and `skip` is an error, and so are the
    streams in `io` over it and the decoding helpers, since the reader is
    then inside a value with no way back. A call out of order leaves it as
    it was. `guard` lets a decoder over the reader fail it the same way
    when its own checks fail.
  - The writer writes the TLV structure the caller describes: `begin` and
    `primitive` with identifier octets and an `Asn1Length`, `value`, `end`
    and `flush`. It takes no `EncodingOptions`; the rules belong to the
    types that write through it.
- The traits take the reader or the writer, and the rest of their methods
  are provided:
  - `EncodeContent`: `encode_content_to_writer` and `content_len`.
  - `EncodeTagged`: `encoded_len_tagged`, `encode_tagged` and
    `encode_tagged_to_writer`.
  - `Encode`: `encoded_len` and `encode_to_writer`, with `encode` and
    `encode_to_vec` provided.
  - `DecodeContent`: `decode_content_from_reader` and the `CONSTRUCTED`
    constant saying which form the contents take, with `decode_content` on
    a slice provided; a primitive type may override it to skip the copy.
  - `DecodeInner`: `decode_inner_from_reader`, called once `read` has given
    the value's node, with `decode_inner` provided.
  - `Decode`: `decode` and `decode_der`, plus `decode_from_reader` and
    `decode_der_from_reader`, which take the next value from a reader under
    its options.
- `Encode` no longer has `EncodeTagged` as a supertrait, so a CHOICE
  implements `Encode` alone and no IMPLICIT tag can be put on it.
- Lengths are `u64`: `content_len`, `encoded_len` and `encoded_len_tagged`.
- `Explicit` and `Implicit` are generic over the value they wrap, as
  `Encode` has generic methods and is no longer dyn-compatible.
- `io` keeps only `Asn1OctetReader`, `Asn1OctetWriter`,
  `Asn1BitStringReader` and `Asn1BitStringWriter`, which take the reader or
  the writer by value or by `&mut`. `finish` gives back whichever they were
  given, the bit string reader with its count of unused bits. A reader
  starts from the node `read` has just given. The writers no longer refuse
  DER and CER, since the writer underneath takes no rules.
- `Asn1OctetReader::new` and `with_reader` only take their arguments and
  return `Self`; the new `init` checks the tag and the node the reader is
  at, and reading or `finish` before it is `InvalidInput`.
- `Asn1OctetWriter::new`, `with_writer` and `with_tag` only take their
  arguments and return `Self`; the new `init` checks the tag and the buffer
  and writes the header, and writing or `finish` before it is
  `InvalidInput`.
- `Asn1BitStringReader`, `Asn1BitStringWriter` and `Asn1SequenceReader` take
  the same flow: their constructors, `from_contents` included, only take
  their arguments and return `Self`, and the new `init` does the checks and
  the first read or write. `Asn1SequenceReader::new` still takes the
  context, for whether DER applies.
- `Children::peek` returns `io::Result<Option<Asn1Ref>>`. The OPTIONAL and
  DEFAULT reads report an element that fails to parse instead of leaving it
  for `end`.
- `Asn1Ref::parse` reads through an `Asn1Reader` over the slice;
  `decode_as` no longer checks for octets after the value, as the element
  is exactly one value.

### Added

- `Kind`, the node `Asn1Reader::read` gives; `Asn1Length` moves from the
  `io` module to the crate root.
- `Asn1Reader::skip`: passes over the value of the current node, nested
  values included.
- `io::Asn1SequenceReader`: decodes the fields of a SEQUENCE one after
  another from the reader, checking the tag and, under DER, the length
  form; `finish` refuses elements after the last field. OPTIONAL, DEFAULT,
  EXPLICIT and IMPLICIT fields have the same reads as `Children`
  (`field_opt`, `field_default`, `field_any_opt`, `field_explicit*`,
  `field_implicit*`); an optional field that finds another tag leaves the
  element for the next field. `from_contents` reads the fields under a tag
  the caller has checked, as `decode_content_from_reader` needs, and
  `peek_tag` shows the next identifier for an OPTIONAL CHOICE.
- `extensions::Asn1ReaderDecode`, an extension trait on `Asn1Reader` for the
  value the reader is at: `tag` returns the identifier octets;
  `decode_contents` reads the contents once the tag is checked and
  checks the DER length form; `decode_tagged` checks the identifier and
  reads the contents; `decode_explicit` takes the one value inside an
  EXPLICIT wrapper.
- `Asn1Any::as_ref` gives the stored element as an `Asn1Ref`, and
  `From<&Asn1Ref>` keeps a borrowed element as an `Asn1Any`.

### Removed

- From the `io` module: the `Asn1Read` and `Asn1Write` traits, `Asn1Tag`,
  and the reader and writer methods built on them: `read_header`,
  `read_len`, `read_body`, `read_value`, `read_value_der`,
  `read_value_with_header`, `read_object`, `write_header`, `write_len`,
  `write_body`, `write_foot`, `write_value` and `finish`. A value is read
  with `decode_from_reader` and written with `encode_to_writer`.
- `with_header` on the octet and bit string readers.
- `EncodeContent::encode_content` and `encode_content_to_vec`: contents
  alone have no header for a writer to check.
- The `Asn1Error` variants the reader now reports as `io::Error`:
  `Truncated`, `TrailingData`, `NonMinimalTag`, `DepthExceeded`,
  `ContentLengthExceeded`, `ChildrenExceeded` and `BufferTooSmall`.

### Compatibility

- Breaking throughout: every structure implementing the traits changes its
  signatures, and every caller handles `io::Error`. The wire format, the
  universal types and their rules are unchanged.
- Requires Rust 1.85 or later.

## 0.2.1 - 2026-12-02

### Added

- `io::Asn1Read::read_value_with_header`: decodes the value whose header was
  just read, so that a field, an OPTIONAL one among them, is told apart by its
  tag before it is decoded. The provided method puts the value back together
  under a shortest definite length; `io::Asn1Reader` overrides it to decode
  the octets as read.
- `io::Asn1OctetReader::with_header` and `io::Asn1BitStringReader::with_header`:
  go on from a header already read.
- `io::Asn1OctetReader::finish` and `io::Asn1BitStringReader::finish`: read
  what is left of the contents and give the reader back at the level of the
  value, the bit string one with its count of unused bits.

## 0.2.0 - 2026-12-01

### Changed

- `io::Asn1Reader` and `io::Asn1Writer` are cursors that keep their own
  nesting: there is no separate object for the contents of a value. After
  the length of a constructed value, the next header read or written is the
  first value inside it. At the end of a level, `read_header` gives `None`,
  and `write_foot` writes the end-of-contents octets of a value of
  indefinite length; either way the cursor is back at the level around the
  value. A definite length closes its value once its contents are written.
- Reading and writing go through the new traits `io::Asn1Read` and
  `io::Asn1Write`, in scope with `use tc_asn1::io::{Asn1Read, Asn1Write}`. `read_body` reads the
  contents of a primitive value into the caller's buffer and gives the count
  read, 0 at their end; `write_body` writes the caller's octets whole as
  those contents. The reader keeps `read_value_der` and `read_object` as its
  own methods.
- `flush` on the writer flushes the writer underneath, also while a value is
  open, and no longer checks that every value is closed; `finish` does.

### Added

- `io::Asn1Read`: `options`, `read_header`,
  `read_len`, `read_body` and `read_value`, the steps of reading values one
  after another. `io::Asn1Reader` implements it, and other readers may too.
- `io::Asn1Write`: `options`, `write_header`,
  `write_len`, `write_body`, `write_foot`, `write_value` and `flush`.
  `io::Asn1Writer` implements it, and other writers may too.
- `io::Asn1OctetWriter`: an OCTET STRING whose size is not known in advance,
  written in the segmented form BER allows, as Bouncy Castle's
  `BerOctetStringGenerator` does. `new` writes the constructed identifier
  octets it is given, `24`, or `A0` for the `[0] IMPLICIT OCTET STRING` of
  CMS encrypted content, and an indefinite length; the contents taken
  through `std::io::Write` are cut into segments the size of its buffer,
  each a primitive OCTET STRING, and `finish` writes the last segment and
  the end-of-contents octets. The buffer is a type parameter, anything that
  gives `&mut [u8]`: one the caller lends, which may live on the stack, or a
  `Vec<u8>`, the default, which `with_writer` and `with_tag` allocate with
  1000 octets. It writes through any `Asn1Write` at the level its cursor is
  at. DER and CER, which cannot segment contents of unknown length, a `tag`
  that is not constructed and an empty buffer are refused with nothing
  written. With the `zeroize` feature its buffer, owned or lent, is wiped on
  drop.
- `io::Asn1OctetReader`: the contents of one OCTET STRING as a single stream
  through `std::io::Read`, whether primitive or segmented, segments inside
  segments included, with the identifier, length and end-of-contents octets
  of the segments taken out. `new` takes the constructed identifier octets
  to expect, `24` for `04` or `24`, `A0` for `80` or `A0`; `with_reader`
  takes `24`. It reads through any `Asn1Read`, and once it gives 0 the
  cursor is at the level of the OCTET STRING again.

- `io::Asn1Writer::finish`, its own method: checks that every value is
  closed, flushes the writer underneath and gives it back, the last call of a
  writing.
- `io::Asn1BitStringWriter` and `io::Asn1BitStringReader`: a BIT STRING
  streamed as `Asn1OctetWriter` and `Asn1OctetReader` stream an OCTET STRING.
  The writer cuts the bits into segments the size of its buffer, each
  counting no unused bits but the last, and `finish` takes the count of the
  last octet; a full buffer is written only once more octets come, so the
  last segment is never empty. The reader takes the count out of each
  segment, refuses a count before the last segment, over 7 or without
  octets, and gives the count of the last octet with `unused_bits` once the
  value is read. CER puts a BIT STRING over 1000 octets in segments.

### Removed

- `io::Asn1Body`, `io::Asn1BodyWriter` and `io::Asn1Item`, with
  `Asn1Reader::read`.
- The helpers that opened a value and gave its body: `read_sequence`,
  `read_set`, `read_constructed`, `read_octet` and `read_bit_string` on the
  reader, `write_sequence`, `write_set`, `write_constructed`, `write_octet`
  and `write_bit_string` on the writer. A value is opened with
  `read_header` and `read_len`, or `write_header` and `write_len`.
- The methods of the reader and the writer that the traits now carry; they
  are called through the traits.

### Compatibility

- Breaking for the `io` module, which is why the version is 0.2.0. Without
  the `std` feature, and for the `&[u8]` API, nothing changes.
- The contents of a primitive value are octets to the cursor: an encoding an
  OCTET STRING or a BIT STRING carries, such as an X.509 extension value or
  a public key, is read with `read_body` or `read_value` and decoded, rather
  than read as values in place. `write_body` writes the contents of a
  primitive value only, so contents encoded beforehand are written into a
  constructed value as values, not copied in as octets.

## 0.1.4 - 2026-11-11

### Added

- `Encode::encode_to_writer`, behind the `std` feature below: writes the
  whole TLV to a borrowed `dyn std::io::Write`, so `dyn Encode` stays
  possible. The provided method encodes in memory and writes the result; a
  type that may be large can write its parts as it goes instead.
  `Asn1OctetString` does: it writes its identifier and length octets, then
  its contents straight from the value.
- An optional `std` feature, off by default, with the `io` module and
  `io::Asn1Writer`: it wraps any `std::io::Write` and writes under the rules it was
  created with, a value whole with `write_value` or in steps, `write_header`,
  `write_len` and `write_body`, an `io::Asn1BodyWriter` taking the same steps
  for the values of a constructed value and `std::io::Write` for the octets of
  a primitive one or octets encoded beforehand, so a value larger than memory
  can be written part by part. `write_sequence`, `write_set`,
  `write_constructed`, `write_octet` and `write_bit_string` take the three
  steps of one value at once, checking the whole header before writing any
  of it, and the body of a primitive value takes values too, for the
  encoding an OCTET STRING or a BIT STRING carries. A definite length closes its value once the
  contents are written, an indefinite one closes with `write_foot`, and
  `flush` comes last, checking that every value is closed. Each level keeps a
  state machine: a call out of order, contents past a length, identifier
  octets that are not one tag, and an indefinite length on a primitive value
  or under DER are `InvalidInput` and write nothing. An encoding failure is
  `InvalidData` carrying the `Asn1Error`, with nothing written; a failure of
  the writer underneath fails the writer for good.
- `io::Asn1Reader`, also behind `std`: it wraps any `std::io::Read` and reads a value in
  steps, `read_header` for its identifier octets as an `io::Asn1Tag`,
  `read_len` for its length as an `io::Asn1Length` and `read_body` for its
  contents, or with `read`, which gives whichever comes next as an
  `io::Asn1Item`, or whole in one, `read_value::<T>` for a known type,
  `read_value_der::<T>` for one that must be DER, and `read_object` for an
  unknown one. `read_sequence`, `read_set`,
  `read_constructed`, `read_octet` and `read_bit_string` read the header and
  length of a value that must carry the expected tag and give its body,
  `read_bit_string` with its count of unused bits; another tag is
  `UnexpectedTag` and the reader goes on past that value. The body of a
  primitive value reads as values too, for the encoding an OCTET STRING or a
  BIT STRING carries. `read_body` gives an
  `io::Asn1Body` limited to the contents, with the same steps for the values
  of a constructed value and `std::io::Read` for the octets of a primitive
  one, so a value larger than memory can be read part by part. The next read
  of a level closes the value before it, skipping what was left unread. Each level keeps a state machine: a call out
  of order is `InvalidInput` and reads nothing, and an error in the input
  fails the reader for good. It reads exactly the octets of a value and
  nothing past them, under the header rules `Asn1Ref::parse` applies. Every
  definite length is held to `max_content_len` when it is read, before its
  contents, whether the value is read whole or its body streamed, and the
  contents of an indefinite length are held to it in total, memory grows with the octets that arrive rather than with the length
  a peer claims, and nesting is held to `depth`. Input ending inside a value
  is `UnexpectedEof`; a value over a limit or of another type is
  `InvalidData` carrying the `Asn1Error`.

### Compatibility

- Additive. Without `std` the crate is `no_std` as before and has the same
  API; with it, it links the standard library and adds no dependency.
  `encode_to_writer` is a provided method, so every existing `Encode`
  implementation keeps compiling; a crate that overrides it does so under
  `tc_asn1/std`.

## 0.1.3 - 2026-11-10

### Added

- Fractional seconds in `Asn1GeneralizedTime`, to the nanosecond:
  `with_nanosecond`, `with_microsecond` and `with_millisecond` set them, and
  `nanosecond`, `microsecond` and `millisecond` read them, the last two
  rounding down. Decoding accepts
  one to nine digits after a full stop; under DER a comma, a trailing zero or
  a zero fraction is `NotDer`, and BER accepts them. More than nine digits, or
  a separator without digits, is `MalformedValue`. Encoding always writes the
  DER form, leaving a zero fraction out, and `Display` adds the digits before
  the `Z`. RFC 3161 timestamps carry such times.

### Compatibility

- Additive in the API: `new` and the accessors are unchanged, and a time
  without a fraction encodes, displays and compares as before.
- Decoding accepts the fractional seconds that 0.1.2 refused as
  `MalformedValue`. RFC 5280 forbids them in certificates, so a certificate
  reader that relied on the refusal checks `nanosecond() == 0` itself.
- With `chrono`, converting to `chrono::DateTime<Utc>` now carries the
  fraction, which was always zero before. Converting from chrono still
  truncates to the second; `with_nanosecond` adds the fraction back.

## 0.1.2 - 2026-10-25

### Added

- An optional `zeroize` feature, off by default, implementing
  `tc_zeroize::Zeroize` for every type that owns data: `Asn1Integer`,
  `Asn1Enumerated`, `Asn1OctetString`, `Asn1BitString`, `Asn1Boolean`,
  `Asn1Null`, `Asn1Oid`, `Asn1RelativeOid`, `Asn1Real`, the string types,
  the time types, `Asn1OidIri`, `Asn1RelativeOidIri` and `Asn1Any`, and
  `Asn1SequenceOf<T>`, `Asn1SetOf<T>`, `Asn1Constructed<T>` and
  `Asn1Object` when their elements are `Zeroize`. A key container can now
  erase the secret octets it decoded from its own `Drop`.
- A zeroized value remains a valid value of its type: integers,
  enumerations and REAL become zero, strings and containers empty,
  identifiers their shortest value, times the earliest value of their type,
  and `Asn1Any` keeps its tag with empty contents. No type erases itself on
  drop; that policy belongs to the container that knows it holds a secret.
- An optional `chrono` feature, off by default, converting `Asn1UtcTime`
  and `Asn1GeneralizedTime` to `chrono::DateTime<Utc>` with `From`, and
  back with `TryFrom`, which truncates to the second, turns a leap second
  into `:59`, and returns `MalformedValue` for a year outside the type's
  range.

### Compatibility

- Additive. Both features are off by default; every 0.1.x program compiles
  and behaves the same, and the default build still has no dependencies.

## 0.1.1 - 2026-09-22

### Added

- `Children::from_contents` for reading fields directly from contents
  octets with the decoding context's depth, length and child count limits.
- `Children::collect_all` for decoding all remaining elements into a vector.
- `DecodeContent` for `Asn1SequenceOf<T>` and `Asn1SetOf<T>`, enabling
  IMPLICIT container fields through the tagged readers.
- `Children::get_explicit` for required EXPLICIT fields, checking the
  wrapper tag and requiring exactly one inner element.
- `Children::get_implicit` for required IMPLICIT fields, decoding the
  contents under the caller's tag and decoding context.
- `Children::get_implicit_default` for IMPLICIT fields with a DEFAULT,
  rejecting explicitly encoded default values under DER.
- All three readers accept `impl AsRef<[u8]>`, matching the existing
  tagged readers and supporting both tag arrays and borrowed slices.

### Compatibility

- Additive. Every 0.1.0 program compiles and behaves the same.

## 0.1.0 - 2026-09-21

Initial release.

### Added

- BER, CER and DER codecs for the ASN.1 universal types of X.690, each as
  its own struct: `Asn1Boolean`, `Asn1Integer`, `Asn1BitString`,
  `Asn1OctetString`, `Asn1Null`, `Asn1Oid`, `Asn1RelativeOid`, `Asn1Real`,
  `Asn1Enumerated`, the string types (`Asn1Utf8String`, `Asn1NumericString`,
  `Asn1PrintableString`, `Asn1Ia5String`, `Asn1VisibleString`,
  `Asn1UniversalString`, `Asn1BmpString`), the time types (`Asn1UtcTime`,
  `Asn1GeneralizedTime`, `Asn1Time`, `Asn1Date`, `Asn1TimeOfDay`,
  `Asn1DateTime`, `Asn1Duration`), `Asn1OidIri`, `Asn1RelativeOidIri`,
  `Asn1SequenceOf<T>` and `Asn1SetOf<T>`. Each keeps the value the way the
  wire does, validates its contents on input, and applies the DER rules on
  output and, when decoding under DER, on input.
- The trait layers a structure implements to become a type of its own:
  `DecodeContent` and `EncodeContent` for the contents octets, `EncodeTagged`
  for a complete TLV under a caller-chosen tag, `DecodeInner` and `Encode`
  for one under the type's own tag, `Decode` for the standalone entry points
  `decode` and `decode_der`, and `Tagged` naming the type's tag.
- The tagging wrappers `Explicit` and `Implicit` for writing `[n] EXPLICIT`
  and `[n] IMPLICIT` fields, and `Children::get_explicit_opt`,
  `get_explicit_default` and `get_implicit_opt` for reading them, beside
  `get`, `get_opt`, `get_default` and `end` for plain, OPTIONAL and DEFAULT
  fields and for rejecting leftovers.
- The structural layer for reading without a schema: `Asn1Ref` for one TLV
  borrowed from the input with its tag, class, contents and raw octets;
  `Children` for the elements of a constructed value; `Asn1Any` to keep an
  element as the octets it was read with; `Asn1Constructed<T>` for a
  constructed value under any tag; `Asn1Object` for a whole decoded tree,
  with a `Display` dump.
- `NamedOid`, an OID constant with its dotted form and a name whose content
  octets are checked when compiled, and `Arcs` for iterating an OID.
- `EncodingOptions` with the `BER`, `CER` and `DER` constants, and
  `EncodingType` and `LengthForm` for the places where X.690 leaves the
  encoder a choice: the length form of a constructed value, the order of a
  SET OF, and the segmentation of strings over 1000 octets under CER.
- `DecodingOptions` bounding the nesting depth, the contents length of a
  single value and the element count of a constructed one, checked before
  anything is allocated, with `DecodingContext` carrying the state of a
  decoding; the defaults are depth 32, 16 MiB and 65 536 elements.
- `Asn1Error` naming every rejection, with `NotDer` for what a DER decoding
  refuses beyond the checks every element gets.
- The `tag` module of universal tag constants, including the `CONSTRUCTED_*`
  forms of the string types.
- Dependency-free, `no_std` + `alloc` builds with no feature flags, no
  macros and no I/O.

### Compatibility

- Requires Rust 1.85 or later and uses Rust edition 2024.
- Decoding accepts any BER; `Decode::decode_der` rejects what is not the
  canonical form. Encoding never produces the looser forms BER permits: the
  three rule sets differ only in the length form, SET OF order and CER
  string segmentation.
- Nothing in this crate handles secret data, so every method runs in
  variable time and documents it.
- Not represented: TeletexString, VideotexString, GraphicString,
  GeneralString and ObjectDescriptor, which stay opaque as `Asn1Any`, and
  the constructed form of the string types beyond `Asn1Constructed`.
  UTCTime and GeneralizedTime accept the RFC 5280 forms only: a UTC offset,
  omitted seconds or fractional seconds are rejected even under BER.
- No derive macro or schema language, no streaming or incremental decoding,
  and no knowledge of any particular protocol; OIDs, extensions and profiles
  belong to the crates built on this one.
- Licensed under MIT OR Apache-2.0; both license texts are included in the
  published package.
