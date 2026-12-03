//! 串流讀取 RFC 5083 `AuthEnvelopedData`，方法依下列欄位順序呼叫，每個都要呼叫。
//!
//! ```text
//! AuthEnvelopedData ::= SEQUENCE {                  -- begin
//!     version CMSVersion,                           -- read_version
//!     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
//!                                                   -- read_originator_info
//!     recipientInfos RecipientInfos,                -- next_recipient_info，讀到 None
//!     authEncryptedContentInfo EncryptedContentInfo,
//!                                                   -- auth_encrypted_content_info
//!     authAttrs [1] IMPLICIT AuthAttributes OPTIONAL,
//!                                                   -- read_auth_attrs
//!     mac MessageAuthenticationCode,                -- read_mac
//!     unauthAttrs [2] IMPLICIT UnauthAttributes OPTIONAL }
//!                                                   -- read_unauth_attrs
//!                                                   -- end
//! RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo
//! MessageAuthenticationCode ::= OCTET STRING
//! ```

use std::io;
use std::vec::Vec;

use tc_asn1::{Asn1Integer, Asn1OctetString, Asn1SetOf};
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
    AuthEncryptedContentInfo,
    AuthAttrs,
    Mac,
    UnauthAttrs,
    Ended,
    Failed,
}

pub struct AuthEnvelopedDataReader<'a, T: Asn1PeekRead> {
    out: Lender<'a, T, EncryptedContentInfoReader<'a, T>>,
    step: Step,
}

impl<'a, T: Asn1PeekRead> AuthEnvelopedDataReader<'a, T> {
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

    pub fn auth_encrypted_content_info(
        &mut self,
    ) -> io::Result<&mut EncryptedContentInfoReader<'a, T>> {
        if self.step != Step::AuthEncryptedContentInfo {
            self.guard(|this| {
                this.expect(
                    Step::RecipientInfosEnded,
                    Step::RecipientInfosEnded,
                    "auth_encrypted_content_info after next_recipient_info gives None",
                )?;
                this.step = Step::AuthEncryptedContentInfo;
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
        self.lent("auth_encrypted_content_info again before the next field")
    }

    pub fn read_auth_attrs(&mut self) -> io::Result<Option<Vec<Attribute>>> {
        self.guard(|this| {
            this.expect(
                Step::AuthEncryptedContentInfo,
                Step::AuthEncryptedContentInfo,
                "read_auth_attrs right after auth_encrypted_content_info",
            )?;
            let attrs = read_implicit_opt::<Asn1SetOf<Attribute>, _>(this.out.get()?, 0xA1)?;
            this.step = Step::AuthAttrs;
            Ok(attrs.map(Asn1SetOf::into_members))
        })
    }

    pub fn read_mac(&mut self) -> io::Result<Asn1OctetString> {
        self.guard(|this| {
            this.expect(
                Step::AuthAttrs,
                Step::AuthAttrs,
                "read_mac right after read_auth_attrs",
            )?;
            let mac = read_required(this.out.get()?)?;
            this.step = Step::Mac;
            Ok(mac)
        })
    }

    pub fn read_unauth_attrs(&mut self) -> io::Result<Option<Vec<Attribute>>> {
        self.guard(|this| {
            this.expect(
                Step::Mac,
                Step::Mac,
                "read_unauth_attrs right after read_mac",
            )?;
            let attrs = read_implicit_opt::<Asn1SetOf<Attribute>, _>(this.out.get()?, 0xA2)?;
            this.step = Step::UnauthAttrs;
            Ok(attrs.map(Asn1SetOf::into_members))
        })
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::UnauthAttrs,
                Step::UnauthAttrs,
                "end right after read_unauth_attrs",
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

impl<'a, T: Asn1PeekRead> AuthEnvelopedDataReader<'a, T> {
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

impl<'a, T: Asn1PeekRead> Lent<'a, T> for AuthEnvelopedDataReader<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        self.out.into_inner()
    }
}
