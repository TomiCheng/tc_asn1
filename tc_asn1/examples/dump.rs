use std::io::{self, Read};

use tc_asn1::{Asn1Reader, DecodingOptions, Kind};

fn dump(input: impl Read) -> io::Result<()> {
    let mut reader = Asn1Reader::new(input, DecodingOptions::default());
    let mut depth = 0;
    let mut buf = [0u8; 16];

    while let Some(kind) = reader.read()? {
        let indent = "  ".repeat(depth);
        match kind {
            Kind::Begin => {
                println!(
                    "{indent}{:02X?} {:?} {:?}",
                    reader.header(),
                    reader.class().unwrap(),
                    reader.length().unwrap()
                );
                depth += 1;
            }
            Kind::Primitive => {
                print!("{indent}{:02X?} =", reader.header());
                loop {
                    let count = reader.value(&mut buf)?;
                    if count == 0 {
                        break;
                    }
                    print!(" {:02X?}", &buf[..count]);
                }
                println!();
            }
            Kind::End => depth -= 1,
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    // SEQUENCE { INTEGER 5, [0] { OCTET STRING AA BB } }, [0] with an indefinite length
    let input = [
        0x30, 0x0B, 0x02, 0x01, 0x05, 0xA0, 0x80, 0x04, 0x02, 0xAA, 0xBB, 0x00, 0x00,
    ];
    dump(&input[..])
}
