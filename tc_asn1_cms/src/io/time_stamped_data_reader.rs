//! 串流讀取 RFC 5544 `TimeStampedData`，方法依下列欄位順序呼叫，每個都要呼叫。
//!
//! ```text
//! TimeStampedData ::= SEQUENCE {                    -- begin
//!     version INTEGER { v1(1) },                    -- read_version
//!     dataUri IA5String OPTIONAL,                   -- read_data_uri
//!     metaData MetaData OPTIONAL,                   -- read_meta_data
//!     content OCTET STRING OPTIONAL,                -- has_content，再 content_octet
//!     temporalEvidence Evidence }                   -- read_temporal_evidence
//!                                                   -- end
//! ```

use std::io;

use tc_asn1::{Asn1Ia5String, Asn1Integer};

use super::Asn1OctetReader;
use super::Asn1PeekRead;
use super::field::{Lender, Lent};
use super::field::{drain, enter, failed, misuse, peek_is, read_opt, read_required};
use crate::tsd::{Evidence, MetaData};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    DataUri,
    MetaData,
    NoContent,
    HasContent,
    InContent,
    TemporalEvidence,
    Ended,
    Failed,
}

pub struct TimeStampedDataReader<'a, T: Asn1PeekRead> {
    out: Lender<'a, T, Asn1OctetReader<'a, T>>,
    step: Step,
}

impl<'a, T: Asn1PeekRead> TimeStampedDataReader<'a, T> {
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

    pub fn read_data_uri(&mut self) -> io::Result<Option<Asn1Ia5String>> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::Version,
                "read_data_uri right after read_version",
            )?;
            let data_uri = read_opt(this.out.get()?, &[0x16])?;
            this.step = Step::DataUri;
            Ok(data_uri)
        })
    }

    pub fn read_meta_data(&mut self) -> io::Result<Option<MetaData>> {
        self.guard(|this| {
            this.expect(
                Step::DataUri,
                Step::DataUri,
                "read_meta_data right after read_data_uri",
            )?;
            let meta_data = read_opt(this.out.get()?, &[0x30])?;
            this.step = Step::MetaData;
            Ok(meta_data)
        })
    }

    pub fn has_content(&mut self) -> io::Result<bool> {
        self.guard(|this| {
            this.expect(
                Step::MetaData,
                Step::HasContent,
                "has_content after read_meta_data",
            )?;
            if this.step == Step::MetaData {
                this.step = if peek_is(this.out.get()?, &[0x04, 0x24])? {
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
                if let Err(error) = this.out.lend(Asn1OctetReader::with_reader) {
                    this.step = Step::Failed;
                    return Err(error);
                }
                Ok(())
            })?;
        }
        self.lent(MESSAGE)
    }

    pub fn read_temporal_evidence(&mut self) -> io::Result<Evidence> {
        self.guard(|this| {
            if this.step != Step::NoContent && this.step != Step::InContent {
                return Err(misuse("read_temporal_evidence after has_content, and content_octet when it gives true"));
            }
            let evidence = read_required(this.out.get()?)?;
            this.step = Step::TemporalEvidence;
            Ok(evidence)
        })
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::TemporalEvidence,
                Step::TemporalEvidence,
                "end right after read_temporal_evidence",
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

impl<'a, T: Asn1PeekRead> TimeStampedDataReader<'a, T> {
    fn lent(&mut self, message: &'static str) -> io::Result<&mut Asn1OctetReader<'a, T>> {
        if self.step == Step::Failed {
            return Err(super::field::failed());
        }
        self.out.lent().ok_or_else(|| super::field::misuse(message))
    }
}

impl<'a, T: Asn1PeekRead> Lent<'a, T> for TimeStampedDataReader<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        self.out.into_inner()
    }
}
