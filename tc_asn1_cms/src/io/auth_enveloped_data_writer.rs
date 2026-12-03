//! 串流寫出 RFC 5083 `AuthEnvelopedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! AuthEnvelopedData ::= SEQUENCE {                  -- begin
//!     version CMSVersion,                           -- write_version
//!     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
//!                                                   -- write_originator_info，或不寫
//!     recipientInfos RecipientInfos,                -- write_recipient_info，至少一次
//!     authEncryptedContentInfo EncryptedContentInfo,
//!                                                   -- auth_encrypted_content_info
//!     authAttrs [1] IMPLICIT AuthAttributes OPTIONAL,
//!                                                   -- write_auth_attrs，或不寫
//!     mac MessageAuthenticationCode,                -- write_mac
//!     unauthAttrs [2] IMPLICIT UnauthAttributes OPTIONAL }
//!                                                   -- write_unauth_attrs，或不寫
//!                                                   -- end
//! RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo
//! MessageAuthenticationCode ::= OCTET STRING
//! ```

use std::io;

use tc_asn1::io::{Asn1Length, Asn1Write};
use tc_asn1::{Asn1Integer, Asn1OctetString, Asn1SetOf, Implicit};
use tc_asn1_x500::Attribute;

use super::EncryptedContentInfoWriter;
use super::field::{Lender, Lent};
use super::field::{failed, misuse};
use crate::content::OriginatorInfo;
use crate::recipient::RecipientInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    OriginatorInfo,
    RecipientInfos,
    AuthEncryptedContentInfo,
    AuthAttrs,
    Mac,
    UnauthAttrs,
    Ended,
    Failed,
}

pub struct AuthEnvelopedDataWriter<'a, T: Asn1Write + ?Sized> {
    out: Lender<'a, T, EncryptedContentInfoWriter<'a, T>>,
    step: Step,
}

impl<'a, T: Asn1Write + ?Sized> AuthEnvelopedDataWriter<'a, T> {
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

    pub fn write_originator_info(&mut self, originator_info: &OriginatorInfo) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::Version,
                "write_originator_info right after write_version",
            )?;
            this.out
                .get()?
                .write_value(&Implicit::new(&[0xA0], originator_info))?;
            this.step = Step::OriginatorInfo;
            Ok(())
        })
    }

    pub fn write_recipient_info(&mut self, recipient_info: &RecipientInfo) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::RecipientInfos,
                "write_recipient_info after write_version, before auth_encrypted_content_info",
            )?;
            if this.step != Step::RecipientInfos {
                this.out.get()?.write_header(&[0x31])?;
                this.out.get()?.write_len(Asn1Length::Indefinite)?;
                this.step = Step::RecipientInfos;
            }
            this.out.get()?.write_value(recipient_info)
        })
    }

    pub fn auth_encrypted_content_info(
        &mut self,
    ) -> io::Result<&mut EncryptedContentInfoWriter<'a, T>> {
        if self.step != Step::AuthEncryptedContentInfo {
            self.guard(|this| {
                this.expect(
                    Step::RecipientInfos,
                    Step::RecipientInfos,
                    "auth_encrypted_content_info after write_recipient_info, once",
                )?;
                this.out.get()?.write_foot()?;
                this.step = Step::AuthEncryptedContentInfo;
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
        self.lent("auth_encrypted_content_info again before the next field")
    }

    pub fn write_auth_attrs(&mut self, attrs: &[Attribute]) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::AuthEncryptedContentInfo,
                Step::AuthEncryptedContentInfo,
                "write_auth_attrs right after auth_encrypted_content_info",
            )?;
            let attrs = Asn1SetOf::new(attrs.to_vec());
            this.out
                .get()?
                .write_value(&Implicit::new(&[0xA1], &attrs))?;
            this.step = Step::AuthAttrs;
            Ok(())
        })
    }

    pub fn write_mac(&mut self, mac: &Asn1OctetString) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::AuthEncryptedContentInfo,
                Step::AuthAttrs,
                "write_mac after auth_encrypted_content_info, once",
            )?;
            this.out.get()?.write_value(mac)?;
            this.step = Step::Mac;
            Ok(())
        })
    }

    pub fn write_unauth_attrs(&mut self, attrs: &[Attribute]) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Mac,
                Step::Mac,
                "write_unauth_attrs right after write_mac",
            )?;
            let attrs = Asn1SetOf::new(attrs.to_vec());
            this.out
                .get()?
                .write_value(&Implicit::new(&[0xA2], &attrs))?;
            this.step = Step::UnauthAttrs;
            Ok(())
        })
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Mac, Step::UnauthAttrs, "end after write_mac, once")?;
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

impl<'a, T: Asn1Write + ?Sized> AuthEnvelopedDataWriter<'a, T> {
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

impl<'a, T: Asn1Write + ?Sized> Lent<'a, T> for AuthEnvelopedDataWriter<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        self.out.into_inner()
    }
}
