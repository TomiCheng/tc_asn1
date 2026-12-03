//! 串流讀取 RFC 3274 `CompressedData`，方法依下列欄位順序呼叫，每個都要呼叫。
//!
//! ```text
//! CompressedData ::= SEQUENCE {                     -- begin
//!     version CMSVersion,                           -- read_version
//!     compressionAlgorithm CompressionAlgorithmIdentifier,
//!                                                   -- read_compression_algorithm
//!     encapContentInfo EncapsulatedContentInfo }    -- encap_content_info
//!                                                   -- end
//! ```

use std::io;

use tc_asn1::Asn1Integer;
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::field::{Lender, Lent};
use super::field::{drain, enter, failed, misuse, read_required};
use super::{Asn1PeekRead, EncapsulatedContentInfoReader};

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

pub struct CompressedDataReader<'a, T: Asn1PeekRead> {
    out: Lender<'a, T, EncapsulatedContentInfoReader<'a, T>>,
    step: Step,
}

impl<'a, T: Asn1PeekRead> CompressedDataReader<'a, T> {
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

    pub fn read_compression_algorithm(&mut self) -> io::Result<AlgorithmIdentifier> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::Version,
                "read_compression_algorithm right after read_version",
            )?;
            let algorithm = read_required(this.out.get()?)?;
            this.step = Step::CompressionAlgorithm;
            Ok(algorithm)
        })
    }

    pub fn encap_content_info(&mut self) -> io::Result<&mut EncapsulatedContentInfoReader<'a, T>> {
        if self.step != Step::EncapContentInfo {
            self.guard(|this| {
                this.expect(
                    Step::CompressionAlgorithm,
                    Step::CompressionAlgorithm,
                    "encap_content_info right after read_compression_algorithm",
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

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::EncapContentInfo,
                Step::EncapContentInfo,
                "end right after encap_content_info",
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

impl<'a, T: Asn1PeekRead> CompressedDataReader<'a, T> {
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

impl<'a, T: Asn1PeekRead> Lent<'a, T> for CompressedDataReader<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        self.out.into_inner()
    }
}
