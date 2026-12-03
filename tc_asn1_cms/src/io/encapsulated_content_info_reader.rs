//! 串流讀取 RFC 5652 §5.2 `EncapsulatedContentInfo`，方法依下列欄位順序呼叫，每個都要呼叫。
//!
//! ```text
//! EncapsulatedContentInfo ::= SEQUENCE {            -- begin
//!     eContentType ContentType,                     -- content_type
//!     eContent [0] EXPLICIT OCTET STRING OPTIONAL } -- has_content，再 content_octet／content
//!                                                   -- end
//! ```
//!
//! PKCS #7 的 eContent 可以不是 OCTET STRING（例如 Authenticode），這時用 `content`。

use std::io;

use tc_asn1::{Asn1Error, Asn1Oid};

use super::Asn1OctetReader;
use super::Asn1PeekRead;
use super::field::failed;
use super::field::{Lender, Lent};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    ContentType,
    NoContent,
    HasContent,
    InContent,
    InRaw,
    Ended,
    Failed,
}

pub struct EncapsulatedContentInfoReader<'a, T: Asn1PeekRead> {
    out: Lender<'a, T, Asn1OctetReader<'a, T>>,
    step: Step,
}

impl<'a, T: Asn1PeekRead> EncapsulatedContentInfoReader<'a, T> {
    pub fn new(reader: &'a mut T) -> Self {
        Self {
            out: Lender::new(reader),
            step: Step::Start,
        }
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Start, Step::Start, "begin once, first")?;
            let tag = this
                .out
                .get()?
                .read_header()?
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            if tag.as_bytes() != [0x30] {
                return Err(invalid(Asn1Error::UnexpectedTag));
            }
            this.out.get()?.read_len()?;
            this.step = Step::Begun;
            Ok(())
        })
    }

    pub fn content_type(&mut self) -> io::Result<Asn1Oid> {
        self.guard(|this| {
            this.expect(Step::Begun, Step::Begun, "content_type right after begin")?;
            let content_type = this
                .out
                .get()?
                .read_value::<Asn1Oid>()?
                .ok_or_else(|| invalid(Asn1Error::MalformedValue))?;
            this.step = Step::ContentType;
            Ok(content_type)
        })
    }

    pub fn has_content(&mut self) -> io::Result<bool> {
        self.guard(|this| {
            this.expect(
                Step::ContentType,
                Step::HasContent,
                "has_content after content_type",
            )?;
            if this.step == Step::ContentType {
                let present =
                    matches!(this.out.get()?.peek_header()?, Some(tag) if tag.as_bytes() == [0xA0]);
                this.step = if present {
                    Step::HasContent
                } else {
                    Step::NoContent
                };
            }
            Ok(this.step == Step::HasContent)
        })
    }

    pub fn content(&mut self) -> io::Result<&mut T> {
        if self.step != Step::InRaw {
            self.guard(|this| {
                this.open_content("content after has_content gives true", Step::InRaw)
            })?;
        }
        if self.step == Step::Failed {
            return Err(failed());
        }
        self.out.get()
    }

    pub fn content_octet(&mut self) -> io::Result<&mut Asn1OctetReader<'a, T>> {
        const MESSAGE: &str = "content_octet after has_content gives true";
        if self.step != Step::InContent {
            self.guard(|this| {
                this.open_content(MESSAGE, Step::InContent)?;
                if let Err(error) = this.out.lend(Asn1OctetReader::with_reader) {
                    this.step = Step::Failed;
                    return Err(error);
                }
                Ok(())
            })?;
        }
        self.lent(MESSAGE)
    }

    fn open_content(&mut self, message: &'static str, step: Step) -> io::Result<()> {
        self.expect(Step::HasContent, Step::HasContent, message)?;
        let reader = self.out.get()?;
        reader.read_header()?;
        reader.read_len()?;
        self.step = step;
        Ok(())
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            if !matches!(this.step, Step::NoContent | Step::InContent | Step::InRaw) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "end after has_content, and content_xxx when it gives true",
                ));
            }
            if this.step != Step::NoContent {
                while this.out.get()?.read_header()?.is_some() {}
            }
            while this.out.get()?.read_header()?.is_some() {}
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

    fn expect(&self, from: Step, to: Step, message: &'static str) -> io::Result<()> {
        if self.step < from || self.step > to {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, message));
        }
        Ok(())
    }
}

fn invalid(error: Asn1Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

impl<'a, T: Asn1PeekRead> EncapsulatedContentInfoReader<'a, T> {
    fn lent(&mut self, message: &'static str) -> io::Result<&mut Asn1OctetReader<'a, T>> {
        if self.step == Step::Failed {
            return Err(super::field::failed());
        }
        self.out.lent().ok_or_else(|| super::field::misuse(message))
    }
}

impl<'a, T: Asn1PeekRead> Lent<'a, T> for EncapsulatedContentInfoReader<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        self.out.into_inner()
    }
}
