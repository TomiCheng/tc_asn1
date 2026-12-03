use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;

use tc_asn1::extensions::Asn1ReaderDecode;
use tc_asn1::io::Asn1OctetReader;
use tc_asn1::{
    Asn1Any, Asn1Error, Asn1Oid, Asn1Reader, DecodeInner, DecodingContext, Kind, NamedOid,
};

use super::support::{
    Ahead, Child, Slot, check_sequence, guard_read, left_over, misuse, read_end, read_failed,
};
use super::{
    AuthEnvelopedDataReader, AuthenticatedDataReader, CompressedDataReader, DigestedDataReader,
    EncryptedDataReader, EnvelopedDataReader, SignedDataReader, TimeStampedDataReader,
};
use crate::content::ContentType;

// The [0] EXPLICIT around the content
const CONTENT: &[u8] = &[0xA0];

const CHILD_NOT_DONE: &str = "finish once the content reader has read its last field";

const MISMATCH: &str = "a content_ method of the type read_content_type gave";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    ContentType,
    // the content is open in a child reader
    Content,
    NoContent,
    // read_content has read the content whole
    Read,
}

/// Reads a `ContentInfo` (RFC 5652 §3) field by field from the reader: the
/// outer layer of every CMS message.
///
/// [`read_content_type`](Self::read_content_type) comes first; the content is
/// then read through the `content_` method of that type, a child reader that
/// reads it as a stream, or whole through
/// [`read_content`](Self::read_content) for any type. DER, CER and BER are
/// all read.
///
/// ```text
/// ContentInfo ::= SEQUENCE {                        -- init
///     contentType ContentType,                      -- read_content_type
///     content [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL }
///                                                   -- content_ of the type, or read_content
///                                                   -- finish
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Read};
/// use tc_asn1::{Asn1Any, Asn1OctetString, Asn1Reader, DecodingContext, DecodingOptions};
/// use tc_asn1::{Decode, Encode, EncodingOptions, tag};
/// use tc_asn1_cms::content::{ContentInfo, ContentType, DigestedData};
/// use tc_asn1_cms::io::ContentInfoReader;
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The input may be a file or a socket; DER from memory here
/// let digested = DigestedData::new(
///     AlgorithmIdentifier::new("2.16.840.1.101.3.4.2.1".parse()?),
///     ContentInfo::new(ContentType::DATA.oid())
///         .with_content(Asn1Any::primitive(tag::OCTET_STRING, b"hello")),
///     Asn1OctetString::new(&[0x11; 32]),
/// );
/// let digested = digested.encode_to_vec(&EncodingOptions::DER)?;
/// let encoded = ContentInfo::new(ContentType::DIGESTED_DATA.oid())
///     .with_content(Asn1Any::decode(&digested, &DecodingOptions::default())?.1)
///     .encode_to_vec(&EncodingOptions::DER)?;
///
/// let mut context = DecodingContext::new(DecodingOptions::default());
/// let mut reader = Asn1Reader::new(&encoded[..], DecodingOptions::default());
/// reader.read()?;
///
/// let mut message = ContentInfoReader::new(&mut reader, &context);
/// message.init()?;
/// let content_type = message.read_content_type(&mut context)?;
/// if content_type == ContentType::DIGESTED_DATA.oid() {
///     // The DigestedData is a stream of its own, and so is the content inside it
///     if let Some(digested) = message.content_digested_data()? {
///         let version = digested.read_version(&mut context)?;
///         let algorithm = digested.read_digest_algorithm(&mut context)?;
///         let info = digested.encap_content_info()?;
///         info.read_content_type(&mut context)?;
///         if let Some(content) = info.content()? {
///             let mut octets = Vec::new();
///             content.read_to_end(&mut octets)?;
///         }
///         let digest = digested.read_digest(&mut context)?;
///     }
/// }
///
/// // finish ends the DigestedData first
/// message.finish()?;
/// # Ok::<(), io::Error>(())
/// ```
pub struct ContentInfoReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    slot: Slot<A, Content<R, A>>,
    ahead: Ahead,
    // Whether DER applies, from the context new was given
    der: bool,
    content_type: Option<Asn1Oid>,
    step: Step,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> ContentInfoReader<R, A> {
    /// Takes the reader, and from `context` whether DER applies; the fields
    /// take the context again, and so do those of the child readers. Nothing
    /// is read until [`init`](Self::init). Constant time: reads nothing.
    pub fn new(reader: A, context: &DecodingContext) -> Self {
        Self {
            slot: Slot::Here(reader),
            ahead: Ahead::Unread,
            der: context.is_der(),
            content_type: None,
            step: Step::New,
            _read: PhantomData,
        }
    }

    /// Checks the SEQUENCE the reader is at, once `read` has given its
    /// `Begin`. Called once, first. Another tag is `UnexpectedTag`; under DER
    /// a length not in the DER form is `NotDer`. Variable time: branches only
    /// on the encoding structure.
    pub fn init(&mut self) -> io::Result<()> {
        if self.step != Step::New {
            return Err(misuse("init once, first"));
        }
        let der = self.der;
        let result = check_sequence(self.reader()?, der);
        guard_read(&mut self.slot, result)?;
        self.step = Step::Init;
        Ok(())
    }

    /// The `contentType` field, decoded under `context`, right after
    /// [`init`](Self::init); it tells which `content_` method reads the
    /// content. A SEQUENCE that ends first is `UnexpectedEof`. Variable time:
    /// branches only on the encoding structure.
    pub fn read_content_type(&mut self, context: &mut DecodingContext) -> io::Result<Asn1Oid> {
        if self.step != Step::Init {
            return Err(misuse("read_content_type right after init"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let content_type = self.ahead.field::<_, Asn1Oid>(reader, context);
        let content_type = guard_read(&mut self.slot, content_type)?;
        self.content_type = Some(content_type.clone());
        self.step = Step::ContentType;
        Ok(content_type)
    }

    /// The id-data content as a stream, after
    /// [`read_content_type`](Self::read_content_type) gave `id-data`; `None`
    /// when the content is absent. Every call gives the same stream. Both the
    /// primitive OCTET STRING `04` and the segmented form `24` are read; under
    /// DER the segmented form, or a length not in the DER form, is `NotDer`.
    /// Another content type is `InvalidInput`. Variable time: branches only on
    /// the encoding structure.
    pub fn content_data(&mut self) -> io::Result<Option<&mut Asn1OctetReader<R, A>>> {
        let opened = self.open(&ContentType::DATA, |reader| {
            let mut octets = Asn1OctetReader::with_reader(reader);
            octets.init()?;
            Ok(Content::Data(octets))
        })?;
        match opened {
            Some(Content::Data(octets)) => Ok(Some(octets)),
            Some(_) => Err(misuse(MISMATCH)),
            None => Ok(None),
        }
    }

    /// The content decoded whole under `context`, of any type, right after
    /// [`read_content_type`](Self::read_content_type); `None` when it is
    /// absent. Variable time: branches only on the encoding structure.
    pub fn read_content(&mut self, context: &mut DecodingContext) -> io::Result<Option<Asn1Any>> {
        if self.step != Step::ContentType {
            return Err(misuse("read_content right after read_content_type"));
        }
        if !self.enter_content(false)? {
            self.step = Step::NoContent;
            return Ok(None);
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let content = Asn1Any::decode_inner_from_reader(reader, context)
            .and_then(|content| read_end(reader).map(|()| content));
        let content = guard_read(&mut self.slot, content)?;
        self.step = Step::Read;
        Ok(Some(content))
    }

    // Opens the content as the child `open` makes, once; the child afterwards
    fn open(
        &mut self,
        expected: &NamedOid,
        open: impl FnOnce(A) -> io::Result<Content<R, A>>,
    ) -> io::Result<Option<&mut Content<R, A>>> {
        if !matches!(
            self.step,
            Step::ContentType | Step::Content | Step::NoContent
        ) {
            return Err(misuse("content_ methods right after read_content_type"));
        }
        if self.content_type.as_ref() != Some(&expected.oid()) {
            return Err(misuse(MISMATCH));
        }
        if self.step == Step::ContentType {
            let data = expected.oid() == ContentType::DATA.oid();
            if self.enter_content(data)? {
                let opened = self.slot.open(read_failed, open);
                guard_read(&mut self.slot, opened)?;
                self.step = Step::Content;
            } else {
                self.step = Step::NoContent;
            }
        }
        if self.step == Step::NoContent {
            return Ok(None);
        }
        self.slot.child(read_failed).map(Some)
    }

    // Reads the element after contentType; when it is [0], reads the value inside
    // it, the OCTET STRING of id-data when `data`. False when the SEQUENCE ends
    fn enter_content(&mut self, data: bool) -> io::Result<bool> {
        let entered = self.enter(data);
        guard_read(&mut self.slot, entered)
    }

    fn enter(&mut self, data: bool) -> io::Result<bool> {
        let reader = self.slot.here(read_failed)?.borrow_mut();
        if !self.ahead.advance(reader)? {
            return Ok(false);
        }
        if reader.tag() != CONTENT {
            return Err(left_over());
        }
        if reader.kind() != Some(Kind::Begin) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "primitive encoding of an EXPLICIT tag",
            ));
        }
        if self.der && !reader.is_der_length() {
            return Err(Asn1Error::NotDer.into());
        }
        self.ahead.take(reader)?;
        match reader.read()? {
            Some(Kind::Begin) if data && self.der => Err(Asn1Error::NotDer.into()),
            Some(Kind::Primitive) if data && self.der && !reader.is_der_length() => {
                Err(Asn1Error::NotDer.into())
            }
            Some(Kind::Begin | Kind::Primitive) => Ok(true),
            // an EXPLICIT tag with nothing inside
            Some(Kind::End) => Err(Asn1Error::MalformedValue.into()),
            None => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }

    /// Reads the end of the SEQUENCE and gives back the reader, past this
    /// value. Called after [`read_content_type`](Self::read_content_type): a
    /// content not read is skipped, and a child reader is ended once it has
    /// read its last field. An element after the content is `InvalidData`.
    /// Variable time: branches only on the encoding structure.
    pub fn finish(mut self) -> io::Result<A> {
        if !matches!(
            self.step,
            Step::ContentType | Step::Content | Step::NoContent | Step::Read
        ) {
            return Err(misuse("finish after read_content_type"));
        }
        if self.step == Step::Content {
            self.slot.close(read_failed, CHILD_NOT_DONE)?;
        }
        let ended = self.end();
        guard_read(&mut self.slot, ended)?;
        self.slot.into_held(read_failed, CHILD_NOT_DONE)
    }

    // Reads past the content left unread and through the end of the SEQUENCE
    fn end(&mut self) -> io::Result<()> {
        let reader = self.slot.here(read_failed)?.borrow_mut();
        match self.step {
            Step::ContentType => {
                if self.ahead.next_is(reader, CONTENT)? {
                    self.ahead.take(reader)?;
                    reader.skip()?;
                }
            }
            Step::Content => read_end(reader)?,
            _ => {}
        }
        self.ahead.end(reader)
    }

    fn reader(&mut self) -> io::Result<&mut Asn1Reader<R>> {
        Ok(self.slot.here(read_failed)?.borrow_mut())
    }
}

// The typed contents: the child reader of each, and the content_ method opening it
macro_rules! contents {
    ($($variant:ident($reader:ident) = $content_type:ident, $method:ident, $name:literal;)*) => {
        // The content open in a child reader
        enum Content<R: Read, A: BorrowMut<Asn1Reader<R>>> {
            Data(Asn1OctetReader<R, A>),
            $($variant($reader<R, A>),)*
        }

        impl<R: Read, A: BorrowMut<Asn1Reader<R>>> Child<A> for Content<R, A> {
            fn is_finishable(&self) -> bool {
                match self {
                    Content::Data(_) => true,
                    $(Content::$variant(child) => child.is_finishable(),)*
                }
            }

            fn finish(self) -> io::Result<A> {
                match self {
                    Content::Data(child) => child.finish(),
                    $(Content::$variant(child) => child.finish(),)*
                }
            }
        }

        impl<R: Read, A: BorrowMut<Asn1Reader<R>>> ContentInfoReader<R, A> {
            $(
                #[doc = concat!("The ", $name, " content as a child reader, after")]
                #[doc = "[`read_content_type`](Self::read_content_type) gave its type, already"]
                #[doc = concat!("[`init`](", stringify!($reader), "::init)ed; `None` when the content")]
                #[doc = "is absent. Every call gives the same reader, and [`finish`](Self::finish)"]
                #[doc = "ends it. Another content type is `InvalidInput`; the child's `init`"]
                #[doc = "refusals are its own. Variable time: branches only on the encoding"]
                #[doc = "structure."]
                pub fn $method(&mut self) -> io::Result<Option<&mut $reader<R, A>>> {
                    let der = self.der;
                    let opened = self.open(&ContentType::$content_type, |reader| {
                        let mut child = $reader::with_der(reader, der);
                        child.init()?;
                        Ok(Content::$variant(child))
                    })?;
                    match opened {
                        Some(Content::$variant(child)) => Ok(Some(child)),
                        Some(_) => Err(misuse(MISMATCH)),
                        None => Ok(None),
                    }
                }
            )*
        }
    };
}

contents! {
    SignedData(SignedDataReader) = SIGNED_DATA, content_signed_data, "SignedData";
    EnvelopedData(EnvelopedDataReader) = ENVELOPED_DATA, content_enveloped_data, "EnvelopedData";
    DigestedData(DigestedDataReader) = DIGESTED_DATA, content_digested_data, "DigestedData";
    EncryptedData(EncryptedDataReader) = ENCRYPTED_DATA, content_encrypted_data, "EncryptedData";
    AuthenticatedData(AuthenticatedDataReader) =
        AUTHENTICATED_DATA, content_authenticated_data, "AuthenticatedData";
    CompressedData(CompressedDataReader) =
        COMPRESSED_DATA, content_compressed_data, "CompressedData";
    AuthEnvelopedData(AuthEnvelopedDataReader) =
        AUTH_ENVELOPED_DATA, content_auth_enveloped_data, "AuthEnvelopedData";
    TimeStampedData(TimeStampedDataReader) =
        TIMESTAMPED_DATA, content_time_stamped_data, "TimeStampedData";
}

#[cfg(test)]
mod tests {
    use tc_asn1::{Asn1Writer, Decode, DecodingOptions, Encode, EncodingOptions, tag};

    use super::*;
    use crate::content::{ContentInfo, EncryptedData, EnvelopedData};
    use crate::fixtures::{encrypted_content, recipients};
    use crate::io::ContentInfoWriter;
    use crate::io::testing::{
        ber, der, read_encrypted, read_to_vec, started, with_null_after, write_encrypted,
    };
    use crate::test_util::{Failure, failure};

    fn wrapped(content_type: &NamedOid, content: &impl Encode) -> Vec<u8> {
        let content = content.encode_to_vec(&EncodingOptions::DER).unwrap();
        let content = Asn1Any::decode(&content, &DecodingOptions::default())
            .unwrap()
            .1;
        ContentInfo::new(content_type.oid())
            .with_content(content)
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap()
    }

    fn data(content: Option<&[u8]>) -> Vec<u8> {
        let info = ContentInfo::new(ContentType::DATA.oid());
        let info = match content {
            Some(content) => info.with_content(Asn1Any::primitive(tag::OCTET_STRING, content)),
            None => info,
        };
        info.encode_to_vec(&EncodingOptions::DER).unwrap()
    }

    fn read_data(encoding: &[u8], context: &mut DecodingContext) -> io::Result<Option<Vec<u8>>> {
        let mut reader = started(encoding);
        let mut message = ContentInfoReader::new(&mut reader, context);
        message.init()?;
        message.read_content_type(context)?;
        let content = match message.content_data()? {
            Some(content) => Some(read_to_vec(content)?),
            None => None,
        };
        message.finish()?;
        Ok(content)
    }

    fn read_enveloped(encoding: &[u8], context: &mut DecodingContext) -> io::Result<EnvelopedData> {
        let mut reader = started(encoding);
        let mut message = ContentInfoReader::new(&mut reader, context);
        message.init()?;
        assert_eq!(
            message.read_content_type(context)?,
            ContentType::ENVELOPED_DATA.oid()
        );
        let enveloped = message.content_enveloped_data()?.unwrap();
        enveloped.read_version(context)?;
        enveloped.read_originator_info(context)?;
        let recipients = enveloped.read_recipient_infos(context)?;
        let info = read_encrypted(enveloped.encrypted_content_info()?, context)?;
        enveloped.read_unprotected_attrs(context)?;
        message.finish()?;
        Ok(EnvelopedData::new(recipients.members().to_vec(), info))
    }

    #[test]
    fn id_data_reads_back_as_a_stream_with_or_without_content() {
        for content in [None, Some(&b"hello"[..])] {
            let read = read_data(&data(content), &mut der()).unwrap();
            assert_eq!(read.as_deref(), content);
        }
    }

    #[test]
    fn a_typed_content_reads_back_through_its_child_reader_under_der() {
        let value = EnvelopedData::new(recipients(), encrypted_content());
        let encoding = wrapped(&ContentType::ENVELOPED_DATA, &value);
        assert_eq!(read_enveloped(&encoding, &mut der()).unwrap(), value);
    }

    #[test]
    fn a_stream_written_under_cer_reads_back_through_the_child_reader() {
        let value = EnvelopedData::new(recipients(), encrypted_content());
        let mut writer = Asn1Writer::new(Vec::new());
        let mut message = ContentInfoWriter::new(&mut writer, &EncodingOptions::CER);
        message.init().unwrap();
        message
            .write_content_type(&ContentType::ENVELOPED_DATA.oid())
            .unwrap();
        let enveloped = message.content_enveloped_data().unwrap();
        enveloped.write_version(&value.version()).unwrap();
        enveloped
            .write_recipient_infos(&tc_asn1::Asn1SetOf::new(recipients()))
            .unwrap();
        write_encrypted(
            enveloped.encrypted_content_info().unwrap(),
            &encrypted_content(),
        )
        .unwrap();
        message.finish().unwrap();

        let encoding = writer.into_inner();
        assert_eq!(read_enveloped(&encoding, &mut ber()).unwrap(), value);
    }

    #[test]
    fn a_content_method_of_another_type_is_invalid_input_and_keeps_the_reader() {
        let value = EncryptedData::new(encrypted_content());
        let encoding = wrapped(&ContentType::ENCRYPTED_DATA, &value);
        let mut context = der();
        let mut reader = started(&encoding);
        let mut message = ContentInfoReader::new(&mut reader, &context);
        message.init().unwrap();
        message.read_content_type(&mut context).unwrap();
        assert_eq!(
            message
                .content_enveloped_data()
                .map(drop)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            message.content_data().map(drop).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let data = message.content_encrypted_data().unwrap().unwrap();
        data.read_version(&mut context).unwrap();
        let info = read_encrypted(data.encrypted_content_info().unwrap(), &mut context).unwrap();
        assert_eq!(info, encrypted_content());
        assert_eq!(
            message.content_signed_data().map(drop).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        message
            .content_encrypted_data()
            .unwrap()
            .unwrap()
            .read_unprotected_attrs(&mut context)
            .unwrap();
        message.finish().unwrap();
        assert_eq!(reader.read().unwrap(), None);
    }

    #[test]
    fn finish_skips_a_content_left_unread_but_not_a_child_left_unfinished() {
        let value = EncryptedData::new(encrypted_content());
        let encoding = wrapped(&ContentType::ENCRYPTED_DATA, &value);
        let mut context = der();
        let mut reader = started(&encoding);
        let mut message = ContentInfoReader::new(&mut reader, &context);
        message.init().unwrap();
        message.read_content_type(&mut context).unwrap();
        message.finish().unwrap();
        assert_eq!(reader.read().unwrap(), None);

        let mut reader = started(&encoding);
        let mut message = ContentInfoReader::new(&mut reader, &context);
        message.init().unwrap();
        message.read_content_type(&mut context).unwrap();
        message.content_encrypted_data().unwrap();
        assert_eq!(
            message.finish().map(drop).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn read_content_gives_any_content_whole() {
        let value = EncryptedData::new(encrypted_content());
        let encoding = wrapped(&ContentType::ENCRYPTED_DATA, &value);
        let mut context = der();
        let mut reader = started(&encoding);
        let mut message = ContentInfoReader::new(&mut reader, &context);
        message.init().unwrap();
        message.read_content_type(&mut context).unwrap();
        let content = message.read_content(&mut context).unwrap().unwrap();
        message.finish().unwrap();
        let read = EncryptedData::decode(content.raw(), &DecodingOptions::default())
            .unwrap()
            .1;
        assert_eq!(read, value);
    }

    #[test]
    fn segmented_data_under_der_is_not_der() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut message = ContentInfoWriter::new(&mut writer, &EncodingOptions::CER);
        message.init().unwrap();
        message
            .write_content_type(&ContentType::DATA.oid())
            .unwrap();
        std::io::Write::write_all(message.content_data().unwrap(), b"hello").unwrap();
        message.finish().unwrap();
        let encoding = writer.into_inner();

        assert_eq!(read_data(&encoding, &mut ber()).unwrap().unwrap(), b"hello");
        assert_eq!(
            failure(read_data(&encoding, &mut der())),
            Err(Failure::Asn1(Asn1Error::NotDer))
        );
    }

    #[test]
    fn an_element_after_the_content_is_invalid_data() {
        let encoding = with_null_after(&data(Some(b"hello")));
        assert_eq!(
            failure(read_data(&encoding, &mut ber())),
            Err(Failure::Kind(io::ErrorKind::InvalidData))
        );
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let encoding = data(None);
        let mut context = der();
        let mut reader = started(&encoding);
        let mut message = ContentInfoReader::new(&mut reader, &context);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        message.init().unwrap();
        assert_eq!(
            kind(message.content_data().map(drop)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(message.read_content(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        message.read_content_type(&mut context).unwrap();
        assert!(message.content_data().unwrap().is_none());
        assert_eq!(
            kind(message.read_content(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        message.finish().unwrap();
    }
}
