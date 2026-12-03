//! 串流寫出 RFC 5652 §5.1 `SignedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! SignedData ::= SEQUENCE {                         -- begin
//!     version CMSVersion,                           -- write_version
//!     digestAlgorithms DigestAlgorithmIdentifiers,  -- write_digest_algorithms
//!     encapContentInfo EncapsulatedContentInfo,     -- encap_content_info
//!     certificates [0] IMPLICIT CertificateSet OPTIONAL,
//!                                                   -- write_certificate，可重複或不寫
//!     crls [1] IMPLICIT RevocationInfoChoices OPTIONAL,
//!                                                   -- write_crl，可重複或不寫
//!     signerInfos SignerInfos }                     -- write_signer_info，可重複或不寫
//!                                                   -- end
//! DigestAlgorithmIdentifiers ::= SET OF DigestAlgorithmIdentifier
//! SignerInfos ::= SET OF SignerInfo
//! ```

use std::io;

use tc_asn1::io::{Asn1Length, Asn1Write};
use tc_asn1::{Asn1Integer, Asn1SetOf, Encode};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::EncapsulatedContentInfoWriter;
use super::field::{Lender, Lent};
use crate::content::{CertificateChoices, RevocationInfoChoice};
use crate::signed::SignerInfo;

use super::field::failed;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    DigestAlgorithms,
    EncapContentInfo,
    Certificates,
    Crls,
    SignerInfos,
    Ended,
    Failed,
}

/// ```
/// use std::io::Write;
///
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1::{Asn1Integer, EncodingOptions};
/// use tc_asn1_cms::content::ContentType;
/// use tc_asn1_cms::io::ContentInfoWriter;
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// let sha256 = AlgorithmIdentifier::new("2.16.840.1.101.3.4.2.1".parse()?);
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
///
/// let mut info = ContentInfoWriter::new(&mut cursor);
/// info.begin()?;
/// info.write_content_type(&ContentType::SIGNED_DATA.oid())?;
///
/// let mut signed = info.content_signed_data()?;
/// signed.begin()?;
/// signed.write_version(&Asn1Integer::from(1))?;
/// signed.write_digest_algorithms(&[sha256])?;
///
/// let mut encap = signed.encap_content_info()?;
/// encap.begin()?;
/// encap.write_content_type(&ContentType::DATA.oid())?;
/// let mut content = encap.content_octet()?;
/// content.write_all(b"hello")?;
/// content.end()?;
/// encap.end()?;
///
/// // 這裡依序 write_certificate、write_crl、write_signer_info
/// signed.end()?;
/// info.end()?;
///
/// let encoding: Vec<u8> = cursor.finish()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SignedDataWriter<'a, T: Asn1Write + ?Sized> {
    out: Lender<'a, T, EncapsulatedContentInfoWriter<'a, T>>,
    step: Step,
}

impl<'a, T: Asn1Write + ?Sized> SignedDataWriter<'a, T> {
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

    pub fn write_digest_algorithms(
        &mut self,
        algorithms: &[AlgorithmIdentifier],
    ) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::Version,
                "write_digest_algorithms right after write_version",
            )?;
            this.out
                .get()?
                .write_value(&Asn1SetOf::new(algorithms.to_vec()))?;
            this.step = Step::DigestAlgorithms;
            Ok(())
        })
    }

    pub fn encap_content_info(&mut self) -> io::Result<&mut EncapsulatedContentInfoWriter<'a, T>> {
        if self.step != Step::EncapContentInfo {
            self.guard(|this| {
                this.expect(
                    Step::DigestAlgorithms,
                    Step::DigestAlgorithms,
                    "encap_content_info right after write_digest_algorithms",
                )?;
                this.step = Step::EncapContentInfo;
                if let Err(error) = this
                    .out
                    .lend(|writer| Ok(EncapsulatedContentInfoWriter::new(writer)))
                {
                    this.step = Step::Failed;
                    return Err(error);
                }
                Ok(())
            })?;
        }
        self.lent("encap_content_info again before the next field")
    }

    pub fn write_certificate(&mut self, certificate: &CertificateChoices) -> io::Result<()> {
        self.guard(|this| {
            this.write_in(
                certificate,
                0xA0,
                Step::Certificates,
                "write_certificate after encap_content_info, before crls",
            )
        })
    }

    pub fn write_crl(&mut self, crl: &RevocationInfoChoice) -> io::Result<()> {
        self.guard(|this| {
            this.write_in(
                crl,
                0xA1,
                Step::Crls,
                "write_crl after encap_content_info, before signer infos",
            )
        })
    }

    pub fn write_signer_info(&mut self, signer_info: &SignerInfo) -> io::Result<()> {
        self.guard(|this| {
            this.write_in(
                signer_info,
                0x31,
                Step::SignerInfos,
                "write_signer_info after encap_content_info",
            )
        })
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::EncapContentInfo,
                Step::SignerInfos,
                "end after encap_content_info, once",
            )?;
            if this.step != Step::SignerInfos {
                this.open_set(0x31, Step::SignerInfos)?;
            }
            this.out.get()?.write_foot()?;
            this.out.get()?.write_foot()?;
            this.step = Step::Ended;
            Ok(())
        })
    }

    fn write_in<V: Encode>(
        &mut self,
        value: &V,
        tag: u8,
        set: Step,
        message: &'static str,
    ) -> io::Result<()> {
        self.expect(Step::EncapContentInfo, set, message)?;
        if self.step != set {
            self.open_set(tag, set)?;
        }
        self.out.get()?.write_value(value)
    }

    // 關掉目前所在的 SET（如果有），再開新的
    fn open_set(&mut self, tag: u8, set: Step) -> io::Result<()> {
        if self.step >= Step::Certificates {
            self.out.get()?.write_foot()?;
        }
        self.out.get()?.write_header(&[tag])?;
        self.out.get()?.write_len(Asn1Length::Indefinite)?;
        self.step = set;
        Ok(())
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

impl<'a, T: Asn1Write + ?Sized> SignedDataWriter<'a, T> {
    fn lent(
        &mut self,
        message: &'static str,
    ) -> io::Result<&mut EncapsulatedContentInfoWriter<'a, T>> {
        if self.step == Step::Failed {
            return Err(super::field::failed());
        }
        self.out.lent().ok_or_else(|| super::field::misuse(message))
    }
}

impl<'a, T: Asn1Write + ?Sized> Lent<'a, T> for SignedDataWriter<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        self.out.into_inner()
    }
}
