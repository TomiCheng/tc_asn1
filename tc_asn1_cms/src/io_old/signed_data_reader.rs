//! 串流讀取 RFC 5652 §5.1 `SignedData`，方法依下列欄位順序呼叫，每個都要呼叫。
//!
//! ```text
//! SignedData ::= SEQUENCE {                         -- begin
//!     version CMSVersion,                           -- read_version
//!     digestAlgorithms DigestAlgorithmIdentifiers,  -- read_digest_algorithms
//!     encapContentInfo EncapsulatedContentInfo,     -- encap_content_info
//!     certificates [0] IMPLICIT CertificateSet OPTIONAL,
//!                                                   -- next_certificate，讀到 None
//!     crls [1] IMPLICIT RevocationInfoChoices OPTIONAL,
//!                                                   -- next_crl，讀到 None
//!     signerInfos SignerInfos }                     -- next_signer_info，讀到 None
//!                                                   -- end
//! DigestAlgorithmIdentifiers ::= SET OF DigestAlgorithmIdentifier
//! SignerInfos ::= SET OF SignerInfo
//! ```

use std::io;
use std::vec::Vec;

use tc_asn1::{Asn1Error, Asn1Integer, Asn1SetOf, Decode};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::field::{Lender, Lent};
use super::{Asn1PeekRead, EncapsulatedContentInfoReader};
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
    CertificatesEnded,
    Crls,
    CrlsEnded,
    SignerInfos,
    SignerInfosEnded,
    Ended,
    Failed,
}

// 三個 SET 的 tag、讀到一半與讀完的狀態，依 schema 順序
const SETS: [(u8, Step, Step); 3] = [
    (0xA0, Step::Certificates, Step::CertificatesEnded),
    (0xA1, Step::Crls, Step::CrlsEnded),
    (0x31, Step::SignerInfos, Step::SignerInfosEnded),
];

/// ```
/// use std::io::Read;
///
/// use tc_asn1::DecodingOptions;
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1_cms::io::{Asn1PeekReader, ContentInfoReader};
/// # use std::io::Write;
/// # use tc_asn1::io::Asn1Writer;
/// # use tc_asn1::{Asn1Integer, EncodingOptions};
/// # use tc_asn1_cms::content::ContentType;
/// # use tc_asn1_cms::io::ContentInfoWriter;
/// # use tc_asn1_x509::alg::AlgorithmIdentifier;
/// # let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
/// # let mut info = ContentInfoWriter::new(&mut cursor);
/// # info.begin()?;
/// # info.write_content_type(&ContentType::SIGNED_DATA.oid())?;
/// # let signed = info.content_signed_data()?;
/// # signed.begin()?;
/// # signed.write_version(&Asn1Integer::from(1))?;
/// # signed.write_digest_algorithms(&[AlgorithmIdentifier::new("2.16.840.1.101.3.4.2.1".parse()?)])?;
/// # let encap = signed.encap_content_info()?;
/// # encap.begin()?;
/// # encap.write_content_type(&ContentType::DATA.oid())?;
/// # let content = encap.content_octet()?;
/// # content.write_all(b"hello")?;
/// # content.end()?;
/// # encap.end()?;
/// # signed.end()?;
/// # info.end()?;
/// # let input = cursor.finish()?;
///
/// // input：一個 ContentInfo 包著的 SignedData
/// let mut cursor = Asn1PeekReader::new(Asn1Reader::new(&input[..], DecodingOptions::default()));
///
/// let mut info = ContentInfoReader::new(&mut cursor);
/// info.begin()?;
/// info.content_type()?;
/// if info.has_content()? {
///     let signed = info.content_signed_data()?;
///     signed.begin()?;
///     let version = signed.read_version()?;
///     let digest_algorithms = signed.read_digest_algorithms()?;
///
///     let encap = signed.encap_content_info()?;
///     encap.begin()?;
///     encap.content_type()?;
///     if encap.has_content()? {
///         let mut data = Vec::new();
///         encap.content_octet()?.read_to_end(&mut data)?;
///         encap.content_octet()?.end()?;
///         println!("{}", String::from_utf8_lossy(&data));
///     }
///     encap.end()?;
///
///     while let Some(certificate) = signed.next_certificate()? {
///         // 收集憑證
///     }
///     while let Some(_crl) = signed.next_crl()? {}
///     while let Some(signer_info) = signed.next_signer_info()? {
///         // 用憑證驗證每個簽章者
///     }
///     signed.end()?;
/// }
/// info.end()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SignedDataReader<'a, T: Asn1PeekRead> {
    out: Lender<'a, T, EncapsulatedContentInfoReader<'a, T>>,
    step: Step,
}

impl<'a, T: Asn1PeekRead> SignedDataReader<'a, T> {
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

    pub fn read_version(&mut self) -> io::Result<Asn1Integer> {
        self.guard(|this| {
            this.expect(Step::Begun, Step::Begun, "read_version right after begin")?;
            let version = this
                .out
                .get()?
                .read_value::<Asn1Integer>()?
                .ok_or_else(|| invalid(Asn1Error::MalformedValue))?;
            this.step = Step::Version;
            Ok(version)
        })
    }

    pub fn read_digest_algorithms(&mut self) -> io::Result<Vec<AlgorithmIdentifier>> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::Version,
                "read_digest_algorithms right after read_version",
            )?;
            let algorithms = this
                .out
                .get()?
                .read_value::<Asn1SetOf<AlgorithmIdentifier>>()?
                .ok_or_else(|| invalid(Asn1Error::MalformedValue))?;
            this.step = Step::DigestAlgorithms;
            Ok(algorithms.into_members())
        })
    }

    pub fn encap_content_info(&mut self) -> io::Result<&mut EncapsulatedContentInfoReader<'a, T>> {
        if self.step != Step::EncapContentInfo {
            self.guard(|this| {
                this.expect(
                    Step::DigestAlgorithms,
                    Step::DigestAlgorithms,
                    "encap_content_info right after read_digest_algorithms",
                )?;
                this.step = Step::EncapContentInfo;
                if let Err(error) = this
                    .out
                    .lend(|reader| Ok(EncapsulatedContentInfoReader::new(reader)))
                {
                    this.step = Step::Failed;
                    return Err(error);
                }
                Ok(())
            })?;
        }
        self.lent("encap_content_info again before the next field")
    }

    pub fn next_certificate(&mut self) -> io::Result<Option<CertificateChoices>> {
        self.guard(|this| this.next_in(0, "next_certificate after encap_content_info"))
    }

    pub fn next_crl(&mut self) -> io::Result<Option<RevocationInfoChoice>> {
        self.guard(|this| this.next_in(1, "next_crl after next_certificate gives None"))
    }

    pub fn next_signer_info(&mut self) -> io::Result<Option<SignerInfo>> {
        self.guard(|this| this.next_in(2, "next_signer_info after next_crl gives None"))
    }

    // 每個 SET 都要呼叫，讀到 None 才能往下；可選的 SET 不存在時第一次就回 None
    fn next_in<V: Decode>(&mut self, index: usize, message: &'static str) -> io::Result<Option<V>> {
        let (tag, inside, ended) = SETS[index];
        let before = if index == 0 {
            Step::EncapContentInfo
        } else {
            SETS[index - 1].2
        };
        self.expect(before, ended, message)?;
        if self.step == ended {
            return Ok(None);
        }
        if self.step == before {
            let present =
                matches!(self.out.get()?.peek_header()?, Some(found) if found.as_bytes() == [tag]);
            if !present {
                if index == 2 {
                    return Err(invalid(Asn1Error::UnexpectedTag));
                }
                self.step = ended;
                return Ok(None);
            }
            self.out.get()?.read_header()?;
            self.out.get()?.read_len()?;
            self.step = inside;
        }
        let value = self.out.get()?.read_value::<V>()?;
        if value.is_none() {
            self.step = ended;
        }
        Ok(value)
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::SignerInfosEnded,
                Step::SignerInfosEnded,
                "end after next_signer_info gives None",
            )?;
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

impl<'a, T: Asn1PeekRead> SignedDataReader<'a, T> {
    fn lent(
        &mut self,
        message: &'static str,
    ) -> io::Result<&mut EncapsulatedContentInfoReader<'a, T>> {
        if self.step == Step::Failed {
            return Err(super::field::failed());
        }
        self.out.lent().ok_or_else(|| super::field::misuse(message))
    }
}

impl<'a, T: Asn1PeekRead> Lent<'a, T> for SignedDataReader<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        self.out.into_inner()
    }
}
