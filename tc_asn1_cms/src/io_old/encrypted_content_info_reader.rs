//! 串流讀取 RFC 5652 §6.1 `EncryptedContentInfo`，方法依下列欄位順序呼叫，每個都要呼叫。
//!
//! ```text
//! EncryptedContentInfo ::= SEQUENCE {               -- begin
//!     contentType ContentType,                      -- content_type
//!     contentEncryptionAlgorithm ContentEncryptionAlgorithmIdentifier,
//!                                                   -- read_content_encryption_algorithm
//!     encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL }
//!                                                   -- has_content，再 content_octet
//!                                                   -- end
//! EncryptedContent ::= OCTET STRING
//! ```

use std::io;

use tc_asn1::Asn1Oid;
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::Asn1OctetReader;
use super::Asn1PeekRead;
use super::field::{Lender, Lent};
use super::field::{drain, enter, failed, misuse, peek_is, read_required};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    ContentType,
    Algorithm,
    NoContent,
    HasContent,
    InContent,
    Ended,
    Failed,
}

pub struct EncryptedContentInfoReader<'a, T: Asn1PeekRead> {
    out: Lender<'a, T, Asn1OctetReader<'a, T>>,
    step: Step,
}

impl<'a, T: Asn1PeekRead> EncryptedContentInfoReader<'a, T> {
    pub fn new(reader: &'a mut T) -> Self {
        Self {
            out: Lender::new(reader),
            step: Step::Start,
        }
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Start, Step::Start, "begin once, first")?;
            enter(this.out.get()?, 0x30)?;
            this.step = Step::Begun;
            Ok(())
        })
    }

    pub fn content_type(&mut self) -> io::Result<Asn1Oid> {
        self.guard(|this| {
            this.expect(Step::Begun, Step::Begun, "content_type right after begin")?;
            let content_type = read_required(this.out.get()?)?;
            this.step = Step::ContentType;
            Ok(content_type)
        })
    }

    pub fn read_content_encryption_algorithm(&mut self) -> io::Result<AlgorithmIdentifier> {
        self.guard(|this| {
            this.expect(
                Step::ContentType,
                Step::ContentType,
                "read_content_encryption_algorithm right after content_type",
            )?;
            let algorithm = read_required(this.out.get()?)?;
            this.step = Step::Algorithm;
            Ok(algorithm)
        })
    }

    pub fn has_content(&mut self) -> io::Result<bool> {
        self.guard(|this| {
            this.expect(
                Step::Algorithm,
                Step::HasContent,
                "has_content after read_content_encryption_algorithm",
            )?;
            if this.step == Step::Algorithm {
                this.step = if peek_is(this.out.get()?, &[0x80, 0xA0])? {
                    Step::HasContent
                } else {
                    Step::NoContent
                };
            }
            Ok(this.step == Step::HasContent)
        })
    }

    pub fn content_octet(&mut self) -> io::Result<&mut Asn1OctetReader<'a, T>> {
        const MESSAGE: &str = "content_octet after has_content gives true";
        if self.step != Step::InContent {
            self.guard(|this| {
                this.expect(Step::HasContent, Step::HasContent, MESSAGE)?;
                this.step = Step::InContent;
                if let Err(error) = this
                    .out
                    .lend(|reader| Asn1OctetReader::new(reader, &[0xA0]))
                {
                    this.step = Step::Failed;
                    return Err(error);
                }
                Ok(())
            })?;
        }
        self.lent(MESSAGE)
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            if this.step != Step::NoContent && this.step != Step::InContent {
                return Err(misuse(
                    "end after has_content, and content_octet when it gives true",
                ));
            }
            drain(this.out.get()?)?;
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
            return Err(misuse(message));
        }
        Ok(())
    }
}

impl<'a, T: Asn1PeekRead> EncryptedContentInfoReader<'a, T> {
    fn lent(&mut self, message: &'static str) -> io::Result<&mut Asn1OctetReader<'a, T>> {
        if self.step == Step::Failed {
            return Err(super::field::failed());
        }
        self.out.lent().ok_or_else(|| super::field::misuse(message))
    }
}

impl<'a, T: Asn1PeekRead> Lent<'a, T> for EncryptedContentInfoReader<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        self.out.into_inner()
    }
}
