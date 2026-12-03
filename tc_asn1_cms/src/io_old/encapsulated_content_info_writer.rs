//! 串流寫出 RFC 5652 §5.2 `EncapsulatedContentInfo`，方法依下列欄位順序呼叫。
//!
//! ```text
//! EncapsulatedContentInfo ::= SEQUENCE {            -- begin
//!     eContentType ContentType,                     -- write_content_type
//!     eContent [0] EXPLICIT OCTET STRING OPTIONAL } -- content_octet／content，或不寫
//!                                                   -- end
//! ```
//!
//! PKCS #7 的 eContent 可以不是 OCTET STRING（例如 Authenticode），這時用 `content`。

use std::io;

use tc_asn1::Asn1Oid;
use tc_asn1::io::{Asn1Length, Asn1Write};

use super::Asn1OctetWriter;
use super::field::{Lender, Lent};

use super::field::failed;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    ContentType,
    InContent,
    InRaw,
    Ended,
    Failed,
}

pub struct EncapsulatedContentInfoWriter<'a, T: Asn1Write + ?Sized> {
    out: Lender<'a, T, Asn1OctetWriter<'a, T>>,
    step: Step,
}

impl<'a, T: Asn1Write + ?Sized> EncapsulatedContentInfoWriter<'a, T> {
    pub fn new(writer: &'a mut T) -> Self {
        Self {
            out: Lender::new(writer),
            step: Step::Start,
        }
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Start, "begin once, first")?;
            this.out.get()?.write_header(&[0x30])?;
            this.out.get()?.write_len(Asn1Length::Indefinite)?;
            this.step = Step::Begun;
            Ok(())
        })
    }

    pub fn write_content_type(&mut self, content_type: &Asn1Oid) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Begun, "write_content_type right after begin")?;
            this.out.get()?.write_value(content_type)?;
            this.step = Step::ContentType;
            Ok(())
        })
    }

    pub fn content(&mut self) -> io::Result<&mut T> {
        const MESSAGE: &str = "content after write_content_type";
        if self.step != Step::InRaw {
            self.guard(|this| this.open_content(MESSAGE, Step::InRaw))?;
        }
        self.out.get()
    }

    pub fn content_octet(&mut self) -> io::Result<&mut Asn1OctetWriter<'a, T>> {
        const MESSAGE: &str = "content_octet after write_content_type";
        if self.step != Step::InContent {
            self.guard(|this| {
                this.open_content(MESSAGE, Step::InContent)?;
                if let Err(error) = this.out.lend(Asn1OctetWriter::with_writer) {
                    this.step = Step::Failed;
                    return Err(error);
                }
                Ok(())
            })?;
        }
        self.lent(MESSAGE)
    }

    fn open_content(&mut self, message: &'static str, step: Step) -> io::Result<()> {
        self.expect(Step::ContentType, message)?;
        let writer = self.out.get()?;
        writer.write_header(&[0xA0])?;
        writer.write_len(Asn1Length::Indefinite)?;
        self.step = step;
        Ok(())
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            if !matches!(this.step, Step::ContentType | Step::InContent | Step::InRaw) {
                return Err(misuse("end after write_content_type, once"));
            }
            if this.step != Step::ContentType {
                this.out.get()?.write_foot()?;
            }
            this.out.get()?.write_foot()?;
            this.step = Step::Ended;
            Ok(())
        })
    }

    // 讀寫出錯後停在 Failed，之後都拒絕；呼叫順序錯誤（InvalidInput）什麼都沒動，不算
    fn guard<V>(&mut self, f: impl FnOnce(&mut Self) -> io::Result<V>) -> io::Result<V> {
        if self.step == Step::Failed {
            return Err(failed());
        }
        let result = f(self);
        if matches!(&result, Err(error) if error.kind() != io::ErrorKind::InvalidInput) {
            self.step = Step::Failed;
        }
        result
    }

    fn expect(&self, step: Step, message: &'static str) -> io::Result<()> {
        if self.step != step {
            return Err(misuse(message));
        }
        Ok(())
    }
}

fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl<'a, T: Asn1Write + ?Sized> EncapsulatedContentInfoWriter<'a, T> {
    fn lent(&mut self, message: &'static str) -> io::Result<&mut Asn1OctetWriter<'a, T>> {
        if self.step == Step::Failed {
            return Err(super::field::failed());
        }
        self.out.lent().ok_or_else(|| super::field::misuse(message))
    }
}

impl<'a, T: Asn1Write + ?Sized> Lent<'a, T> for EncapsulatedContentInfoWriter<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        self.out.into_inner()
    }
}
