//! 串流寫出 RFC 3274 `CompressedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! CompressedData ::= SEQUENCE {                     -- begin
//!     version CMSVersion,                           -- write_version
//!     compressionAlgorithm CompressionAlgorithmIdentifier,
//!                                                   -- write_compression_algorithm
//!     encapContentInfo EncapsulatedContentInfo }    -- encap_content_info
//!                                                   -- end
//! ```

use std::io;

use tc_asn1::Asn1Integer;
use tc_asn1::io::{Asn1Length, Asn1Write};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::EncapsulatedContentInfoWriter;
use super::field::{Lender, Lent};
use super::field::{failed, misuse};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    CompressionAlgorithm,
    EncapContentInfo,
    Ended,
    Failed,
}

pub struct CompressedDataWriter<'a, T: Asn1Write + ?Sized> {
    out: Lender<'a, T, EncapsulatedContentInfoWriter<'a, T>>,
    step: Step,
}

impl<'a, T: Asn1Write + ?Sized> CompressedDataWriter<'a, T> {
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

    pub fn write_version(&mut self, version: &Asn1Integer) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Begun, "write_version right after begin")?;
            this.out.get()?.write_value(version)?;
            this.step = Step::Version;
            Ok(())
        })
    }

    pub fn write_compression_algorithm(
        &mut self,
        algorithm: &AlgorithmIdentifier,
    ) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                "write_compression_algorithm right after write_version",
            )?;
            this.out.get()?.write_value(algorithm)?;
            this.step = Step::CompressionAlgorithm;
            Ok(())
        })
    }

    pub fn encap_content_info(&mut self) -> io::Result<&mut EncapsulatedContentInfoWriter<'a, T>> {
        if self.step != Step::EncapContentInfo {
            self.guard(|this| {
                this.expect(
                    Step::CompressionAlgorithm,
                    "encap_content_info right after write_compression_algorithm",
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

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::EncapContentInfo, "end after encap_content_info, once")?;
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

impl<'a, T: Asn1Write + ?Sized> CompressedDataWriter<'a, T> {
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

impl<'a, T: Asn1Write + ?Sized> Lent<'a, T> for CompressedDataWriter<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        self.out.into_inner()
    }
}
