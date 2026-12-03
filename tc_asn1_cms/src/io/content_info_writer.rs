//! 串流寫出 RFC 5652 §3 `ContentInfo`，方法依下列欄位順序呼叫。
//!
//! ```text
//! ContentInfo ::= SEQUENCE {                        -- begin
//!     contentType ContentType,                      -- write_content_type
//!     content [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL }
//!                                                   -- content_xxx／content_octet／content，或不寫
//!                                                   -- end
//! ```

use std::io;

use tc_asn1::Asn1Oid;
use tc_asn1::io::{Asn1Length, Asn1Write};

use super::field::{Lender, Lent, failed};
use super::{
    Asn1OctetWriter, AuthEnvelopedDataWriter, AuthenticatedDataWriter, CompressedDataWriter,
    DigestedDataWriter, EncryptedDataWriter, EnvelopedDataWriter, SignedDataWriter,
    TimeStampedDataWriter,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    ContentType,
    InContent,
    InRaw,
    Ended,
    Failed,
}

/// ```
/// use std::io::Write;
///
/// use tc_asn1::EncodingOptions;
/// use tc_asn1::io::Asn1Writer;
/// use tc_asn1_cms::content::ContentType;
/// use tc_asn1_cms::io::ContentInfoWriter;
///
/// let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
///
/// let mut info = ContentInfoWriter::new(&mut cursor);
/// info.begin()?;
/// info.write_content_type(&ContentType::DATA.oid())?;
/// info.content_octet()?.write_all(b"hello")?;
/// info.content_octet()?.end()?;
/// info.end()?;
///
/// let encoding: Vec<u8> = cursor.finish()?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct ContentInfoWriter<'a, T: Asn1Write + ?Sized> {
    out: Lender<'a, T, Content<'a, T>>,
    step: Step,
}

enum Content<'a, T: Asn1Write + ?Sized> {
    SignedData(SignedDataWriter<'a, T>),
    EnvelopedData(EnvelopedDataWriter<'a, T>),
    DigestedData(DigestedDataWriter<'a, T>),
    EncryptedData(EncryptedDataWriter<'a, T>),
    AuthenticatedData(AuthenticatedDataWriter<'a, T>),
    CompressedData(CompressedDataWriter<'a, T>),
    AuthEnvelopedData(AuthEnvelopedDataWriter<'a, T>),
    TimeStampedData(TimeStampedDataWriter<'a, T>),
    Octet(Asn1OctetWriter<'a, T>),
}

impl<'a, T: Asn1Write + ?Sized> Lent<'a, T> for Content<'a, T> {
    fn is_ended(&self) -> bool {
        match self {
            Self::SignedData(child) => child.is_ended(),
            Self::EnvelopedData(child) => child.is_ended(),
            Self::DigestedData(child) => child.is_ended(),
            Self::EncryptedData(child) => child.is_ended(),
            Self::AuthenticatedData(child) => child.is_ended(),
            Self::CompressedData(child) => child.is_ended(),
            Self::AuthEnvelopedData(child) => child.is_ended(),
            Self::TimeStampedData(child) => child.is_ended(),
            Self::Octet(child) => child.is_ended(),
        }
    }

    fn into_inner(self) -> Option<&'a mut T> {
        match self {
            Self::SignedData(child) => child.into_inner(),
            Self::EnvelopedData(child) => child.into_inner(),
            Self::DigestedData(child) => child.into_inner(),
            Self::EncryptedData(child) => child.into_inner(),
            Self::AuthenticatedData(child) => child.into_inner(),
            Self::CompressedData(child) => child.into_inner(),
            Self::AuthEnvelopedData(child) => child.into_inner(),
            Self::TimeStampedData(child) => child.into_inner(),
            Self::Octet(child) => child.into_inner(),
        }
    }
}

impl<'a, T: Asn1Write + ?Sized> ContentInfoWriter<'a, T> {
    pub fn new(writer: &'a mut T) -> Self {
        Self {
            out: Lender::new(writer),
            step: Step::Start,
        }
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Start, "begin once, first")?;
            let writer = this.writer()?;
            writer.write_header(&[0x30])?;
            writer.write_len(Asn1Length::Indefinite)?;
            this.step = Step::Begun;
            Ok(())
        })
    }

    pub fn write_content_type(&mut self, content_type: &Asn1Oid) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Begun, "write_content_type right after begin")?;
            this.writer()?.write_value(content_type)?;
            this.step = Step::ContentType;
            Ok(())
        })
    }

    pub fn content(&mut self) -> io::Result<&mut T> {
        if self.step != Step::InRaw {
            self.guard(|this| this.open_content("content after write_content_type", Step::InRaw))?;
        }
        self.writer()
    }

    pub fn content_signed_data(&mut self) -> io::Result<&mut SignedDataWriter<'a, T>> {
        self.child(
            "content_signed_data after write_content_type",
            |writer| Ok(Content::SignedData(SignedDataWriter::new(writer))),
            |child| match child {
                Content::SignedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_enveloped_data(&mut self) -> io::Result<&mut EnvelopedDataWriter<'a, T>> {
        self.child(
            "content_enveloped_data after write_content_type",
            |writer| Ok(Content::EnvelopedData(EnvelopedDataWriter::new(writer))),
            |child| match child {
                Content::EnvelopedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_digested_data(&mut self) -> io::Result<&mut DigestedDataWriter<'a, T>> {
        self.child(
            "content_digested_data after write_content_type",
            |writer| Ok(Content::DigestedData(DigestedDataWriter::new(writer))),
            |child| match child {
                Content::DigestedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_encrypted_data(&mut self) -> io::Result<&mut EncryptedDataWriter<'a, T>> {
        self.child(
            "content_encrypted_data after write_content_type",
            |writer| Ok(Content::EncryptedData(EncryptedDataWriter::new(writer))),
            |child| match child {
                Content::EncryptedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_authenticated_data(
        &mut self,
    ) -> io::Result<&mut AuthenticatedDataWriter<'a, T>> {
        self.child(
            "content_authenticated_data after write_content_type",
            |writer| {
                Ok(Content::AuthenticatedData(AuthenticatedDataWriter::new(
                    writer,
                )))
            },
            |child| match child {
                Content::AuthenticatedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_compressed_data(&mut self) -> io::Result<&mut CompressedDataWriter<'a, T>> {
        self.child(
            "content_compressed_data after write_content_type",
            |writer| Ok(Content::CompressedData(CompressedDataWriter::new(writer))),
            |child| match child {
                Content::CompressedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_auth_enveloped_data(
        &mut self,
    ) -> io::Result<&mut AuthEnvelopedDataWriter<'a, T>> {
        self.child(
            "content_auth_enveloped_data after write_content_type",
            |writer| {
                Ok(Content::AuthEnvelopedData(AuthEnvelopedDataWriter::new(
                    writer,
                )))
            },
            |child| match child {
                Content::AuthEnvelopedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_timestamped_data(&mut self) -> io::Result<&mut TimeStampedDataWriter<'a, T>> {
        self.child(
            "content_timestamped_data after write_content_type",
            |writer| Ok(Content::TimeStampedData(TimeStampedDataWriter::new(writer))),
            |child| match child {
                Content::TimeStampedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_octet(&mut self) -> io::Result<&mut Asn1OctetWriter<'a, T>> {
        self.child(
            "content_octet after write_content_type",
            |writer| Ok(Content::Octet(Asn1OctetWriter::with_writer(writer)?)),
            |child| match child {
                Content::Octet(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            if !matches!(this.step, Step::ContentType | Step::InContent | Step::InRaw) {
                return Err(misuse("end after write_content_type, once"));
            }
            let in_content = this.step != Step::ContentType;
            let writer = this.writer()?;
            if in_content {
                writer.write_foot()?;
            }
            writer.write_foot()?;
            this.step = Step::Ended;
            Ok(())
        })
    }

    // 第一次呼叫開啟子 writer，之後再呼叫借回同一個；種類不同就拒絕
    fn child<W>(
        &mut self,
        message: &'static str,
        open: fn(&'a mut T) -> io::Result<Content<'a, T>>,
        get: for<'c> fn(&'c mut Content<'a, T>) -> Option<&'c mut W>,
    ) -> io::Result<&mut W> {
        if self.step != Step::InContent {
            self.guard(|this| {
                this.open_content(message, Step::InContent)?;
                if let Err(error) = this.out.lend(open) {
                    this.step = Step::Failed;
                    return Err(error);
                }
                Ok(())
            })?;
        }
        match self.out.lent().and_then(get) {
            Some(child) => Ok(child),
            None => Err(misuse(message)),
        }
    }

    fn open_content(&mut self, message: &'static str, step: Step) -> io::Result<()> {
        self.expect(Step::ContentType, message)?;
        let writer = self.writer()?;
        writer.write_header(&[0xA0])?;
        writer.write_len(Asn1Length::Indefinite)?;
        self.step = step;
        Ok(())
    }

    fn writer(&mut self) -> io::Result<&mut T> {
        if self.step == Step::Failed {
            return Err(failed());
        }
        self.out.get()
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

fn misuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
