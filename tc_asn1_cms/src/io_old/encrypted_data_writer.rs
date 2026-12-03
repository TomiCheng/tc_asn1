//! 串流寫出 RFC 5652 §8 `EncryptedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! EncryptedData ::= SEQUENCE {                      -- begin
//!     version CMSVersion,                           -- write_version
//!     encryptedContentInfo EncryptedContentInfo,    -- encrypted_content_info
//!     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }
//!                                                   -- write_unprotected_attrs，或不寫
//!                                                   -- end
//! UnprotectedAttributes ::= SET SIZE (1..MAX) OF Attribute
//! ```

use std::io;

use tc_asn1::io::{Asn1Length, Asn1Write};
use tc_asn1::{Asn1Integer, Asn1SetOf, Implicit};
use tc_asn1_x500::Attribute;

use super::EncryptedContentInfoWriter;
use super::field::{Lender, Lent};
use super::field::{failed, misuse};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    EncryptedContentInfo,
    UnprotectedAttrs,
    Ended,
    Failed,
}

pub struct EncryptedDataWriter<'a, T: Asn1Write + ?Sized> {
    out: Lender<'a, T, EncryptedContentInfoWriter<'a, T>>,
    step: Step,
}

impl<'a, T: Asn1Write + ?Sized> EncryptedDataWriter<'a, T> {
    pub fn new(writer: &'a mut T) -> Self {
        Self {
            out: Lender::new(writer),
            step: Step::Start,
        }
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Start, Step::Start, "begin once, first")?;
            this.out.get()?.write_header(&[0x30])?;
            this.out.get()?.write_len(Asn1Length::Indefinite)?;
            this.step = Step::Begun;
            Ok(())
        })
    }

    pub fn write_version(&mut self, version: &Asn1Integer) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Begun, Step::Begun, "write_version right after begin")?;
            this.out.get()?.write_value(version)?;
            this.step = Step::Version;
            Ok(())
        })
    }

    pub fn encrypted_content_info(&mut self) -> io::Result<&mut EncryptedContentInfoWriter<'a, T>> {
        if self.step != Step::EncryptedContentInfo {
            self.guard(|this| {
                this.expect(
                    Step::Version,
                    Step::Version,
                    "encrypted_content_info right after write_version",
                )?;
                this.step = Step::EncryptedContentInfo;
                if let Err(error) = this
                    .out
                    .lend(|writer| Ok(EncryptedContentInfoWriter::new(writer)))
                {
                    this.step = Step::Failed;
                    return Err(error);
                }
                Ok(())
            })?;
        }
        self.lent("encrypted_content_info again before the next field")
    }

    pub fn write_unprotected_attrs(&mut self, attrs: &[Attribute]) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::EncryptedContentInfo,
                Step::EncryptedContentInfo,
                "write_unprotected_attrs after encrypted_content_info, once",
            )?;
            let attrs = Asn1SetOf::new(attrs.to_vec());
            this.out
                .get()?
                .write_value(&Implicit::new(&[0xA1], &attrs))?;
            this.step = Step::UnprotectedAttrs;
            Ok(())
        })
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::EncryptedContentInfo,
                Step::UnprotectedAttrs,
                "end after encrypted_content_info, once",
            )?;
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

    fn expect(&self, from: Step, to: Step, message: &'static str) -> io::Result<()> {
        if self.step < from || self.step > to {
            return Err(misuse(message));
        }
        Ok(())
    }
}

impl<'a, T: Asn1Write + ?Sized> EncryptedDataWriter<'a, T> {
    fn lent(
        &mut self,
        message: &'static str,
    ) -> io::Result<&mut EncryptedContentInfoWriter<'a, T>> {
        if self.step == Step::Failed {
            return Err(super::field::failed());
        }
        self.out.lent().ok_or_else(|| super::field::misuse(message))
    }
}

impl<'a, T: Asn1Write + ?Sized> Lent<'a, T> for EncryptedDataWriter<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        self.out.into_inner()
    }
}
