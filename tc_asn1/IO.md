# Reading and writing over `std::io`

The `io` module, behind the `std` feature, reads and writes encoded values
over `std::io::Read` and `std::io::Write`. The rest of the crate works on
`&[u8]`, which needs the whole encoding in memory; the `io` module is for
what that cannot do:

- reading exactly one value from a stream, a socket or a file of values one
  after another, and leaving what follows it unread;
- data larger than memory, such as a CRL of millions of entries or CMS
  content of several gigabytes;
- input that is not trusted, whose lengths are checked before anything is
  held for them;
- output produced as it goes.

```toml
[dependencies]
tc_asn1 = { version = "0.2", features = ["std"] }
```

`Asn1Reader` and `Asn1Writer` are cursors: they move through the encoding
one value at a time and keep the nesting themselves. Their steps are the
methods of the `Asn1Read` and `Asn1Write` traits, so bring those into scope:

```rust
use tc_asn1::io::{Asn1Read, Asn1Write};
```

## Reading

### One value at a time

`read_value` reads the next value whole and decodes it; `None` means the
level, here the input, ended. Nothing past the value is read, so the next
call, or other code, starts right after it.

```rust
use std::fs::File;
use std::io::BufReader;

use tc_asn1::io::{Asn1Read, Asn1Reader};
use tc_asn1::{Asn1Integer, DecodingOptions};

let file = BufReader::new(File::open("serials.der")?);
let mut reader = Asn1Reader::new(file, DecodingOptions::default());
while let Some(serial) = reader.read_value::<Asn1Integer>()? {
    println!("{serial}");
}
```

`read_value_der` reads the same way but refuses anything that is not DER, as
a certificate requires. `read_object` reads a value whose type is not known,
as an `Asn1Object` tree.

The reader reads a header an octet at a time: wrap a file or a socket in a
`BufReader`, as above.

### Limits for input that is not trusted

`DecodingOptions` bounds every read: nesting depth, the length of a value,
and the number of children of a value decoded whole. Every definite length is
checked when it is read, before anything is held for it, and the contents of
an indefinite length are held to the same limit in total. Set the limits to
what the input should be:

```rust
// Messages of at most 64 KiB, nested 16 deep
let options = DecodingOptions::new(16, 64 * 1024, 256);
let mut reader = Asn1Reader::new(BufReader::new(stream), options);
```

A larger value is refused with `ContentLengthExceeded` before its contents
are read. To stream a value larger than the default, raise the limit.

### In steps

A value is made of a header, a length and contents. `read_header` reads the
identifier octets and `read_len` the length. Then:

- the contents of a primitive value are read with `read_body` into a buffer
  of the caller's, as `std::io::Read` does, 0 at their end;
- for a constructed value, the cursor is inside it: the next `read_header`
  reads the first value inside, and at the end of those values it gives
  `None` and the cursor is back at the level around them.

A SEQUENCE OF too many entries to hold, taken one at a time:

```rust
reader.read_header()?.expect("a SEQUENCE");
reader.read_len()?;
while let Some(serial) = reader.read_value::<Asn1Integer>()? {
    println!("{serial}");
}
// `None`: the SEQUENCE ended, and the cursor is after it
```

A value need not be read to its end: the next read at its level skips what is
left of it.

### A large OCTET STRING

`Asn1OctetReader` reads the contents of one OCTET STRING as a single
`std::io::Read`, whether primitive or in the segmented form BER allows, so
CMS content of any size is copied without holding it:

```rust
use tc_asn1::io::Asn1OctetReader;

let mut contents = Asn1OctetReader::with_reader(&mut reader)?;
std::io::copy(&mut contents, &mut File::create("content.bin")?)?;
```

It works at the level the cursor is at, so it reads an OCTET STRING inside
other values too; `new` takes the identifier octets to expect, `A0` for the
`[0] IMPLICIT OCTET STRING` of CMS encrypted content.

### Encodings inside OCTET STRING and BIT STRING

To the cursor, the contents of a primitive value are octets. An encoding an
OCTET STRING or a BIT STRING carries, such as the value of an X.509
extension or the public key of a certificate, is read whole and decoded:

```rust
let key = reader.read_value::<Asn1BitString>()?.expect("a BIT STRING");
let rsa = RsaPublicKey::decode_der(key.as_bytes(), &options)?;
```

### Data of unknown structure

Walking every value, as `openssl asn1parse` does:

```rust
let mut depth = 0;
loop {
    match reader.read_header()? {
        Some(tag) => {
            let length = reader.read_len()?;
            println!("{:indent$}{:02X?} {length:?}", "", tag.as_bytes(), indent = depth * 2);
            if tag.is_constructed() {
                depth += 1;
            }
        }
        None if depth == 0 => break,
        None => depth -= 1,
    }
}
```

## Writing

### One value at a time

`write_value` encodes a value under the rules the writer was created with and
writes it whole. `finish` comes last: it checks that every value is closed,
flushes the writer underneath and gives it back. `flush` pushes out what is
written so far, also while a value is open.

```rust
use tc_asn1::io::{Asn1Write, Asn1Writer};
use tc_asn1::{Asn1Integer, EncodingOptions};

let mut writer = Asn1Writer::new(BufWriter::new(file), EncodingOptions::DER);
writer.write_value(&Asn1Integer::from(5))?;
let file = writer.finish()?;
```

### In steps

`write_header` writes the identifier octets and `write_len` the length.
Then the contents of a primitive value are written with `write_body`, which
may be called again for the next part, and for a constructed value the cursor
is inside it, so the values written next go into it.

A definite length closes its value once its contents are written, and
nothing is written past it:

```rust
writer.write_header(&[0x30])?;
writer.write_len(Asn1Length::Definite(6))?;
writer.write_value(&Asn1Integer::from(1))?;
writer.write_value(&Asn1Integer::from(2))?;
// The SEQUENCE is closed; the cursor is after it
```

An indefinite length, BER or CER only, is closed with `write_foot`, so the
size need not be known in advance:

```rust
writer.write_header(&[0x30])?;
writer.write_len(Asn1Length::Indefinite)?;
for entry in source {
    writer.write_value(&entry)?;
}
writer.write_foot()?;
```

A primitive value of known size, written as its contents arrive:

```rust
let size = source.metadata()?.len() as usize;
writer.write_header(&[0x04])?;
writer.write_len(Asn1Length::Definite(size))?;
let mut buffer = [0u8; 32 * 1024];
loop {
    let read = source.read(&mut buffer)?;
    if read == 0 {
        break;
    }
    writer.write_body(&buffer[..read])?;
}
```

### A large OCTET STRING of unknown size

`Asn1OctetWriter` writes an OCTET STRING in the segmented form BER allows, so
the size need not be known: it takes the contents through `std::io::Write`
and cuts them into segments the size of its buffer. `finish` closes it.

```rust
use tc_asn1::io::Asn1OctetWriter;

let mut contents = Asn1OctetWriter::with_writer(&mut writer)?;
std::io::copy(&mut File::open("content.bin")?, &mut contents)?;
contents.finish()?;
```

DER needs the length first; write a primitive OCTET STRING in steps then.

## Errors

Every level of a reader or a writer keeps a state machine.

- A call out of order, such as `read_len` before `read_header` or contents
  past a length, is `InvalidInput`, and nothing is read or written for it.
- Input that is malformed or over a limit is `InvalidData` carrying the
  `Asn1Error`; input that ends inside a value is `UnexpectedEof`.
- After an error in the input, or a failure of the writer underneath, the
  position is lost inside a value, so the reader or writer fails for good and
  every call gives that error again.
- A value read whole that does not decode as the type asked for, or a value
  that fails to encode, does not fail the reader or writer: the value has
  been read, or nothing was written, and the next call goes on.
- `finish` refuses with `InvalidInput` when a value is not closed, such as a
  SEQUENCE of indefinite length without its `write_foot`; `flush` and
  `into_inner` do not check.
