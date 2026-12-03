//! 串流讀取 RFC 5652 §6.1 `EnvelopedData`，方法依下列欄位順序呼叫，每個都要呼叫。
//!
//! ```text
//! EnvelopedData ::= SEQUENCE {                      -- begin
//!     version CMSVersion,                           -- read_version
//!     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
//!                                                   -- read_originator_info
//!     recipientInfos RecipientInfos,                -- next_recipient_info，讀到 None
//!     encryptedContentInfo EncryptedContentInfo,    -- encrypted_content_info
//!     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }
//!                                                   -- read_unprotected_attrs
//!                                                   -- end
//! RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo
//! UnprotectedAttributes ::= SET SIZE (1..MAX) OF Attribute
//! ```

use std::io;
use std::vec::Vec;

use tc_asn1::{Asn1Integer, Asn1SetOf};
use tc_asn1_x500::Attribute;

use super::field::{Lender, Lent};
use super::field::{drain, enter, failed, misuse, read_implicit_opt, read_required};
use super::{Asn1PeekRead, EncryptedContentInfoReader};
use crate::content::OriginatorInfo;
use crate::recipient::RecipientInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    OriginatorInfo,
    RecipientInfos,
    RecipientInfosEnded,
    EncryptedContentInfo,
    UnprotectedAttrs,
    Ended,
    Failed,
}

pub struct EnvelopedDataReader<'a, T: Asn1PeekRead> {
    out: Lender<'a, T, EncryptedContentInfoReader<'a, T>>,
    step: Step,
}

impl<'a, T: Asn1PeekRead> EnvelopedDataReader<'a, T> {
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

    pub fn read_version(&mut self) -> io::Result<Asn1Integer> {
        self.guard(|this| {
            this.expect(Step::Begun, Step::Begun, "read_version right after begin")?;
            let version = read_required(this.out.get()?)?;
            this.step = Step::Version;
            Ok(version)
        })
    }

    pub fn read_originator_info(&mut self) -> io::Result<Option<OriginatorInfo>> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::Version,
                "read_originator_info right after read_version",
            )?;
            let originator_info = read_implicit_opt(this.out.get()?, 0xA0)?;
            this.step = Step::OriginatorInfo;
            Ok(originator_info)
        })
    }

    pub fn next_recipient_info(&mut self) -> io::Result<Option<RecipientInfo>> {
        self.guard(|this| {
            this.expect(
                Step::OriginatorInfo,
                Step::RecipientInfosEnded,
                "next_recipient_info after read_originator_info",
            )?;
            if this.step == Step::RecipientInfosEnded {
                return Ok(None);
            }
            if this.step == Step::OriginatorInfo {
                enter(this.out.get()?, 0x31)?;
                this.step = Step::RecipientInfos;
            }
            let recipient_info = this.out.get()?.read_value::<RecipientInfo>()?;
            if recipient_info.is_none() {
                this.step = Step::RecipientInfosEnded;
            }
            Ok(recipient_info)
        })
    }

    pub fn encrypted_content_info(&mut self) -> io::Result<&mut EncryptedContentInfoReader<'a, T>> {
        if self.step != Step::EncryptedContentInfo {
            self.guard(|this| {
                this.expect(
                    Step::RecipientInfosEnded,
                    Step::RecipientInfosEnded,
                    "encrypted_content_info after next_recipient_info gives None",
                )?;
                this.step = Step::EncryptedContentInfo;
                if let Err(error) = this
                    .out
                    .lend(|reader| Ok(EncryptedContentInfoReader::new(reader)))
                {
                    this.step = Step::Failed;
                    return Err(error);
                }
                Ok(())
            })?;
        }
        self.lent("encrypted_content_info again before the next field")
    }

    pub fn read_unprotected_attrs(&mut self) -> io::Result<Option<Vec<Attribute>>> {
        self.guard(|this| {
            this.expect(
                Step::EncryptedContentInfo,
                Step::EncryptedContentInfo,
                "read_unprotected_attrs right after encrypted_content_info",
            )?;
            let attrs = read_implicit_opt::<Asn1SetOf<Attribute>, _>(this.out.get()?, 0xA1)?;
            this.step = Step::UnprotectedAttrs;
            Ok(attrs.map(Asn1SetOf::into_members))
        })
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::UnprotectedAttrs,
                Step::UnprotectedAttrs,
                "end right after read_unprotected_attrs",
            )?;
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

impl<'a, T: Asn1PeekRead> EnvelopedDataReader<'a, T> {
    fn lent(
        &mut self,
        message: &'static str,
    ) -> io::Result<&mut EncryptedContentInfoReader<'a, T>> {
        if self.step == Step::Failed {
            return Err(super::field::failed());
        }
        self.out.lent().ok_or_else(|| super::field::misuse(message))
    }
}

impl<'a, T: Asn1PeekRead> Lent<'a, T> for EnvelopedDataReader<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        self.out.into_inner()
    }
}
