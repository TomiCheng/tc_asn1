//! 串流寫出 RFC 5544 `TimeStampedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! TimeStampedData ::= SEQUENCE {                    -- begin
//!     version INTEGER { v1(1) },                    -- write_version
//!     dataUri IA5String OPTIONAL,                   -- write_data_uri，或不寫
//!     metaData MetaData OPTIONAL,                   -- write_meta_data，或不寫
//!     content OCTET STRING OPTIONAL,                -- content_octet，或不寫
//!     temporalEvidence Evidence }                   -- write_temporal_evidence
//!                                                   -- end
//! ```

use std::io;

use tc_asn1::io::{Asn1Length, Asn1Write};

use super::Asn1OctetWriter;
use super::field::{Lender, Lent};
use tc_asn1::{Asn1Ia5String, Asn1Integer};

use super::field::{failed, misuse};
use crate::tsd::{Evidence, MetaData};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    DataUri,
    MetaData,
    Content,
    TemporalEvidence,
    Ended,
    Failed,
}

pub struct TimeStampedDataWriter<'a, T: Asn1Write + ?Sized> {
    out: Lender<'a, T, Asn1OctetWriter<'a, T>>,
    step: Step,
}

impl<'a, T: Asn1Write + ?Sized> TimeStampedDataWriter<'a, T> {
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

    pub fn write_data_uri(&mut self, data_uri: &Asn1Ia5String) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::Version,
                "write_data_uri right after write_version",
            )?;
            this.out.get()?.write_value(data_uri)?;
            this.step = Step::DataUri;
            Ok(())
        })
    }

    pub fn write_meta_data(&mut self, meta_data: &MetaData) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::DataUri,
                "write_meta_data after write_version, once",
            )?;
            this.out.get()?.write_value(meta_data)?;
            this.step = Step::MetaData;
            Ok(())
        })
    }

    pub fn content_octet(&mut self) -> io::Result<&mut Asn1OctetWriter<'a, T>> {
        const MESSAGE: &str = "content_octet after write_version";
        if self.step != Step::Content {
            self.guard(|this| {
                this.expect(Step::Version, Step::MetaData, MESSAGE)?;
                this.step = Step::Content;
                if let Err(error) = this.out.lend(Asn1OctetWriter::with_writer) {
                    this.step = Step::Failed;
                    return Err(error);
                }
                Ok(())
            })?;
        }
        self.lent(MESSAGE)
    }

    pub fn write_temporal_evidence(&mut self, evidence: &Evidence) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::Content,
                "write_temporal_evidence after write_version, once",
            )?;
            this.out.get()?.write_value(evidence)?;
            this.step = Step::TemporalEvidence;
            Ok(())
        })
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::TemporalEvidence,
                Step::TemporalEvidence,
                "end after write_temporal_evidence, once",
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

impl<'a, T: Asn1Write + ?Sized> TimeStampedDataWriter<'a, T> {
    fn lent(&mut self, message: &'static str) -> io::Result<&mut Asn1OctetWriter<'a, T>> {
        if self.step == Step::Failed {
            return Err(super::field::failed());
        }
        self.out.lent().ok_or_else(|| super::field::misuse(message))
    }
}

impl<'a, T: Asn1Write + ?Sized> Lent<'a, T> for TimeStampedDataWriter<'a, T> {
    fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    fn into_inner(self) -> Option<&'a mut T> {
        self.out.into_inner()
    }
}
