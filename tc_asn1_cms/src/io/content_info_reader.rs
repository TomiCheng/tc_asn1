//! 串流讀取 RFC 5652 §3 `ContentInfo`，方法依下列欄位順序呼叫，每個都要呼叫。
//!
//! ```text
//! ContentInfo ::= SEQUENCE {                        -- begin
//!     contentType ContentType,                      -- content_type
//!     content [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL }
//!                                                   -- has_content，再 content_xxx／content_octet／content
//!                                                   -- end
//! ```

use std::io;

use tc_asn1::{Asn1Error, Asn1Oid};

use super::field::{Lender, Lent, failed};
use super::{
    Asn1OctetReader, Asn1PeekRead, AuthEnvelopedDataReader, AuthenticatedDataReader,
    CompressedDataReader, DigestedDataReader, EncryptedDataReader, EnvelopedDataReader,
    SignedDataReader, TimeStampedDataReader,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    ContentType,
    NoContent,
    HasContent,
    InContent,
    InRaw,
    Ended,
    Failed,
}

/// ```
/// use std::io::Read;
///
/// use tc_asn1::DecodingOptions;
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1_cms::content::ContentType;
/// use tc_asn1_cms::io::{Asn1PeekReader, ContentInfoReader};
///
/// // ContentInfo { id-data, [0] OCTET STRING "hello" }
/// let input: &[u8] = &[
///     0x30, 0x14, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
///     0xA0, 0x07, 0x04, 0x05, b'h', b'e', b'l', b'l', b'o',
/// ];
/// let mut cursor = Asn1PeekReader::new(Asn1Reader::new(input, DecodingOptions::default()));
///
/// let mut info = ContentInfoReader::new(&mut cursor);
/// info.begin()?;
/// let content_type = info.content_type()?;
/// if info.has_content()? {
///     if content_type == ContentType::DATA.oid() {
///         let mut data = Vec::new();
///         info.content_octet()?.read_to_end(&mut data)?;
///         info.content_octet()?.end()?;
///         println!("{}", String::from_utf8_lossy(&data));
///     } else {
///         info.content()?; // 不認識的內容不讀，交給 end 跳過
///     }
/// }
/// info.end()?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct ContentInfoReader<'a, T: Asn1PeekRead> {
    out: Lender<'a, T, Content<'a, T>>,
    step: Step,
}

enum Content<'a, T: Asn1PeekRead> {
    SignedData(SignedDataReader<'a, T>),
    EnvelopedData(EnvelopedDataReader<'a, T>),
    DigestedData(DigestedDataReader<'a, T>),
    EncryptedData(EncryptedDataReader<'a, T>),
    AuthenticatedData(AuthenticatedDataReader<'a, T>),
    CompressedData(CompressedDataReader<'a, T>),
    AuthEnvelopedData(AuthEnvelopedDataReader<'a, T>),
    TimeStampedData(TimeStampedDataReader<'a, T>),
    Octet(Asn1OctetReader<'a, T>),
}

impl<'a, T: Asn1PeekRead> Lent<'a, T> for Content<'a, T> {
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

impl<'a, T: Asn1PeekRead> ContentInfoReader<'a, T> {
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

    pub fn content_type(&mut self) -> io::Result<Asn1Oid> {
        self.guard(|this| {
            this.expect(Step::Begun, Step::Begun, "content_type right after begin")?;
            let content_type = this
                .out
                .get()?
                .read_value::<Asn1Oid>()?
                .ok_or_else(|| invalid(Asn1Error::MalformedValue))?;
            this.step = Step::ContentType;
            Ok(content_type)
        })
    }

    pub fn has_content(&mut self) -> io::Result<bool> {
        self.guard(|this| {
            this.expect(
                Step::ContentType,
                Step::HasContent,
                "has_content after content_type",
            )?;
            if this.step == Step::ContentType {
                let present =
                    matches!(this.out.get()?.peek_header()?, Some(tag) if tag.as_bytes() == [0xA0]);
                this.step = if present {
                    Step::HasContent
                } else {
                    Step::NoContent
                };
            }
            Ok(this.step == Step::HasContent)
        })
    }

    pub fn content_signed_data(&mut self) -> io::Result<&mut SignedDataReader<'a, T>> {
        self.child(
            "content_signed_data after has_content gives true",
            |reader| Ok(Content::SignedData(SignedDataReader::new(reader))),
            |child| match child {
                Content::SignedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_enveloped_data(&mut self) -> io::Result<&mut EnvelopedDataReader<'a, T>> {
        self.child(
            "content_enveloped_data after has_content gives true",
            |reader| Ok(Content::EnvelopedData(EnvelopedDataReader::new(reader))),
            |child| match child {
                Content::EnvelopedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_digested_data(&mut self) -> io::Result<&mut DigestedDataReader<'a, T>> {
        self.child(
            "content_digested_data after has_content gives true",
            |reader| Ok(Content::DigestedData(DigestedDataReader::new(reader))),
            |child| match child {
                Content::DigestedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_encrypted_data(&mut self) -> io::Result<&mut EncryptedDataReader<'a, T>> {
        self.child(
            "content_encrypted_data after has_content gives true",
            |reader| Ok(Content::EncryptedData(EncryptedDataReader::new(reader))),
            |child| match child {
                Content::EncryptedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_authenticated_data(
        &mut self,
    ) -> io::Result<&mut AuthenticatedDataReader<'a, T>> {
        self.child(
            "content_authenticated_data after has_content gives true",
            |reader| {
                Ok(Content::AuthenticatedData(AuthenticatedDataReader::new(
                    reader,
                )))
            },
            |child| match child {
                Content::AuthenticatedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_compressed_data(&mut self) -> io::Result<&mut CompressedDataReader<'a, T>> {
        self.child(
            "content_compressed_data after has_content gives true",
            |reader| Ok(Content::CompressedData(CompressedDataReader::new(reader))),
            |child| match child {
                Content::CompressedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_auth_enveloped_data(
        &mut self,
    ) -> io::Result<&mut AuthEnvelopedDataReader<'a, T>> {
        self.child(
            "content_auth_enveloped_data after has_content gives true",
            |reader| {
                Ok(Content::AuthEnvelopedData(AuthEnvelopedDataReader::new(
                    reader,
                )))
            },
            |child| match child {
                Content::AuthEnvelopedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content_timestamped_data(&mut self) -> io::Result<&mut TimeStampedDataReader<'a, T>> {
        self.child(
            "content_timestamped_data after has_content gives true",
            |reader| Ok(Content::TimeStampedData(TimeStampedDataReader::new(reader))),
            |child| match child {
                Content::TimeStampedData(child) => Some(child),
                _ => None,
            },
        )
    }

    pub fn content(&mut self) -> io::Result<&mut T> {
        if self.step != Step::InRaw {
            self.guard(|this| {
                this.open_content("content after has_content gives true", Step::InRaw)
            })?;
        }
        if self.step == Step::Failed {
            return Err(failed());
        }
        self.out.get()
    }

    pub fn content_octet(&mut self) -> io::Result<&mut Asn1OctetReader<'a, T>> {
        self.child(
            "content_octet after has_content gives true",
            |reader| Ok(Content::Octet(Asn1OctetReader::with_reader(reader)?)),
            |child| match child {
                Content::Octet(child) => Some(child),
                _ => None,
            },
        )
    }

    // 第一次呼叫開啟子 reader，之後再呼叫借回同一個；種類不同就拒絕
    fn child<R>(
        &mut self,
        message: &'static str,
        open: fn(&'a mut T) -> io::Result<Content<'a, T>>,
        get: for<'c> fn(&'c mut Content<'a, T>) -> Option<&'c mut R>,
    ) -> io::Result<&mut R> {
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
            None => Err(io::Error::new(io::ErrorKind::InvalidInput, message)),
        }
    }

    fn open_content(&mut self, message: &'static str, step: Step) -> io::Result<()> {
        self.expect(Step::HasContent, Step::HasContent, message)?;
        let reader = self.out.get()?;
        reader.read_header()?;
        reader.read_len()?;
        self.step = step;
        Ok(())
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            if !matches!(this.step, Step::NoContent | Step::InContent | Step::InRaw) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "end after has_content, and content_xxx when it gives true",
                ));
            }
            if this.step != Step::NoContent {
                while this.out.get()?.read_header()?.is_some() {}
            }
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
