use std::borrow::BorrowMut;
use std::io::{self, Write};
use std::marker::PhantomData;

use tc_asn1::io::Asn1OctetWriter;
use tc_asn1::{
    Asn1Any, Asn1Length, Asn1Oid, Asn1Writer, Encode, EncodingOptions, EncodingType, NamedOid, tag,
};

use super::support::{Child, Slot, misuse, write_failed};
use super::{
    AuthEnvelopedDataWriter, AuthenticatedDataWriter, CompressedDataWriter, DigestedDataWriter,
    EncryptedDataWriter, EnvelopedDataWriter, SignedDataWriter, TimeStampedDataWriter,
};
use crate::content::ContentType;

// The [0] EXPLICIT around the content
const CONTENT: &[u8] = &[0xA0];

const CHILD_NOT_DONE: &str = "finish once the content writer has written its last field";

const MISMATCH: &str = "a content_ method of the type write_content_type wrote";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    ContentType,
    // the content is open in a child writer
    Content,
    // write_content has written the content whole
    Written,
}

/// Writes a `ContentInfo` (RFC 5652 §3) field by field to the writer: the
/// outer layer of every CMS message.
///
/// [`write_content_type`](Self::write_content_type) comes first; the content
/// is then written through the `content_` method of that type, a child writer
/// that writes it as a stream, or whole through
/// [`write_content`](Self::write_content) for any type. The lengths are
/// indefinite: BER or CER, not DER. For DER, encode a
/// [`ContentInfo`](crate::content::ContentInfo) instead.
///
/// ```text
/// ContentInfo ::= SEQUENCE {                        -- init
///     contentType ContentType,                      -- write_content_type
///     content [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL }
///                                                   -- content_ of the type, or write_content,
///                                                   -- or left out
///                                                   -- finish
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Write};
/// use tc_asn1::{Asn1OctetString, Asn1Writer, EncodingOptions};
/// use tc_asn1_cms::content::ContentType;
/// use tc_asn1_cms::io::ContentInfoWriter;
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The output may be a file or a socket; a Vec here
/// let mut writer = Asn1Writer::new(Vec::new());
///
/// let mut message = ContentInfoWriter::new(&mut writer, &EncodingOptions::CER);
/// message.init()?;
/// message.write_content_type(&ContentType::DIGESTED_DATA.oid())?;
///
/// // The DigestedData is a stream of its own, and so is the content inside it
/// let digested = message.content_digested_data()?;
/// digested.write_version(&0.into())?;
/// digested.write_digest_algorithm(&AlgorithmIdentifier::new(
///     "2.16.840.1.101.3.4.2.1".parse()?,
/// ))?;
/// let info = digested.encap_content_info()?;
/// info.write_content_type(&ContentType::DATA.oid())?;
/// info.content()?.write_all(b"hello")?;
/// digested.write_digest(&Asn1OctetString::new(&[0x11; 32]))?;
///
/// // finish ends the DigestedData first, and gives the writer back
/// message.finish()?;
/// let encoded = writer.into_inner();
/// # Ok::<(), io::Error>(())
/// ```
pub struct ContentInfoWriter<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> {
    slot: Slot<A, Content<'r, W, A>>,
    rules: &'r EncodingOptions,
    content_type: Option<Asn1Oid>,
    step: Step,
    _write: PhantomData<W>,
}

impl<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> ContentInfoWriter<'r, W, A> {
    /// Takes the writer and the rules every field is encoded under, those of
    /// the child writers included; nothing is written until
    /// [`init`](Self::init). Constant time: writes nothing.
    pub fn new(writer: A, rules: &'r EncodingOptions) -> Self {
        Self {
            slot: Slot::Here(writer),
            rules,
            content_type: None,
            step: Step::New,
            _write: PhantomData,
        }
    }

    /// Writes the SEQUENCE header with an indefinite length, as the length
    /// is not known while streaming. Called once, first. Under DER, which
    /// requires definite lengths, it is `InvalidInput` with nothing written.
    /// Variable time: branches only on the encoding structure.
    pub fn init(&mut self) -> io::Result<()> {
        if self.step != Step::New {
            return Err(misuse("init once, first"));
        }
        if matches!(self.rules.encoding_type(), EncodingType::Der) {
            return Err(misuse(
                "DER needs definite lengths, which a stream cannot write",
            ));
        }
        self.writer()?
            .begin(tag::SEQUENCE, Asn1Length::Indefinite)?;
        self.step = Step::Init;
        Ok(())
    }

    /// Writes the `contentType` field, right after [`init`](Self::init); it
    /// tells which `content_` method writes the content. Variable time:
    /// branches only on the encoding structure.
    pub fn write_content_type(&mut self, content_type: &Asn1Oid) -> io::Result<()> {
        if self.step != Step::Init {
            return Err(misuse("write_content_type right after init"));
        }
        let rules = self.rules;
        content_type.encode_to_writer(rules, self.writer()?)?;
        self.content_type = Some(content_type.clone());
        self.step = Step::ContentType;
        Ok(())
    }

    /// The id-data content as a stream, after
    /// [`write_content_type`](Self::write_content_type) wrote `id-data`,
    /// written in segments of 1000 octets, valid for BER and CER. Every call
    /// gives the same stream, and [`finish`](Self::finish) ends it. Another
    /// content type is `InvalidInput`. Variable time: branches only on the
    /// encoding structure.
    pub fn content_data(&mut self) -> io::Result<&mut Asn1OctetWriter<W, A>> {
        let opened = self.open(&ContentType::DATA, |writer, _| {
            let mut octets = Asn1OctetWriter::with_writer(writer);
            octets.init()?;
            Ok(Content::Data(octets))
        })?;
        match opened {
            Content::Data(octets) => Ok(octets),
            _ => Err(misuse(MISMATCH)),
        }
    }

    /// Writes the content whole, of any type, right after
    /// [`write_content_type`](Self::write_content_type); its encoding is
    /// written as it is. Leaving the content unwritten leaves it absent.
    /// Variable time: branches only on the encoding structure.
    pub fn write_content(&mut self, content: &Asn1Any) -> io::Result<()> {
        if self.step != Step::ContentType {
            return Err(misuse("write_content right after write_content_type"));
        }
        let rules = self.rules;
        let writer = self.writer()?;
        writer.begin(CONTENT, Asn1Length::Indefinite)?;
        content.encode_to_writer(rules, writer)?;
        writer.end()?;
        self.step = Step::Written;
        Ok(())
    }

    // Opens the content as the child `open` makes, inside its [0], once; the child afterwards
    fn open(
        &mut self,
        expected: &NamedOid,
        open: impl FnOnce(A, &'r EncodingOptions) -> io::Result<Content<'r, W, A>>,
    ) -> io::Result<&mut Content<'r, W, A>> {
        if !matches!(self.step, Step::ContentType | Step::Content) {
            return Err(misuse("content_ methods right after write_content_type"));
        }
        if self.content_type.as_ref() != Some(&expected.oid()) {
            return Err(misuse(MISMATCH));
        }
        if self.step == Step::ContentType {
            self.writer()?.begin(CONTENT, Asn1Length::Indefinite)?;
            let rules = self.rules;
            self.slot.open(write_failed, |writer| open(writer, rules))?;
            self.step = Step::Content;
        }
        self.slot.child(write_failed)
    }

    /// Ends the content, if open, once its child writer has written its last
    /// field, then the SEQUENCE, and gives back the writer, past this value.
    /// Called after [`write_content_type`](Self::write_content_type).
    /// Variable time: branches only on the encoding structure.
    pub fn finish(self) -> io::Result<A> {
        if !matches!(self.step, Step::ContentType | Step::Content | Step::Written) {
            return Err(misuse("finish after write_content_type"));
        }
        let open = self.step == Step::Content;
        let mut writer = self.slot.into_held(write_failed, CHILD_NOT_DONE)?;
        if open {
            writer.borrow_mut().end()?;
        }
        writer.borrow_mut().end()?;
        Ok(writer)
    }

    fn writer(&mut self) -> io::Result<&mut Asn1Writer<W>> {
        Ok(self.slot.here(write_failed)?.borrow_mut())
    }
}

// The typed contents: the child writer of each, and the content_ method opening it
macro_rules! contents {
    ($($variant:ident($writer:ident) = $content_type:ident, $method:ident, $name:literal;)*) => {
        // The content open in a child writer
        enum Content<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> {
            Data(Asn1OctetWriter<W, A>),
            $($variant($writer<'r, W, A>),)*
        }

        impl<W: Write, A: BorrowMut<Asn1Writer<W>>> Child<A> for Content<'_, W, A> {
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

        impl<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> ContentInfoWriter<'r, W, A> {
            $(
                #[doc = concat!("The ", $name, " content as a child writer, after")]
                #[doc = "[`write_content_type`](Self::write_content_type) wrote its type, already"]
                #[doc = concat!("[`init`](", stringify!($writer), "::init)ed. Every call gives the")]
                #[doc = "same writer, and [`finish`](Self::finish) ends it. Another content type is"]
                #[doc = "`InvalidInput`. Variable time: branches only on the encoding structure."]
                pub fn $method(&mut self) -> io::Result<&mut $writer<'r, W, A>> {
                    let opened = self.open(&ContentType::$content_type, |writer, rules| {
                        let mut child = $writer::new(writer, rules);
                        child.init()?;
                        Ok(Content::$variant(child))
                    })?;
                    match opened {
                        Content::$variant(child) => Ok(child),
                        _ => Err(misuse(MISMATCH)),
                    }
                }
            )*
        }
    };
}

contents! {
    SignedData(SignedDataWriter) = SIGNED_DATA, content_signed_data, "SignedData";
    EnvelopedData(EnvelopedDataWriter) = ENVELOPED_DATA, content_enveloped_data, "EnvelopedData";
    DigestedData(DigestedDataWriter) = DIGESTED_DATA, content_digested_data, "DigestedData";
    EncryptedData(EncryptedDataWriter) = ENCRYPTED_DATA, content_encrypted_data, "EncryptedData";
    AuthenticatedData(AuthenticatedDataWriter) =
        AUTHENTICATED_DATA, content_authenticated_data, "AuthenticatedData";
    CompressedData(CompressedDataWriter) =
        COMPRESSED_DATA, content_compressed_data, "CompressedData";
    AuthEnvelopedData(AuthEnvelopedDataWriter) =
        AUTH_ENVELOPED_DATA, content_auth_enveloped_data, "AuthEnvelopedData";
    TimeStampedData(TimeStampedDataWriter) =
        TIMESTAMPED_DATA, content_time_stamped_data, "TimeStampedData";
}

#[cfg(test)]
mod tests {
    use tc_asn1::{Asn1SetOf, Decode, DecodingOptions};

    use super::*;
    use crate::content::{ContentInfo, EncryptedData};
    use crate::fixtures::encrypted_content;
    use crate::io::testing::{decoded, write_encrypted};

    #[test]
    fn id_data_is_written_as_a_segmented_octet_string_under_ber_and_cer() {
        for rules in [EncodingOptions::BER, EncodingOptions::CER] {
            let mut writer = Asn1Writer::new(Vec::new());
            let mut message = ContentInfoWriter::new(&mut writer, &rules);
            message.init().unwrap();
            message
                .write_content_type(&ContentType::DATA.oid())
                .unwrap();
            message.content_data().unwrap().write_all(b"hello").unwrap();
            message.finish().unwrap();

            let encoding = writer.into_inner();
            assert_eq!(&encoding[..2], [0x30, 0x80]);
            let value = decoded::<ContentInfo>(&encoding);
            assert_eq!(value.content_type(), &ContentType::DATA.oid());
            assert_eq!(value.content().unwrap().as_ref().tag(), [0x24]);
        }
    }

    #[test]
    fn a_typed_content_written_through_its_child_decodes_as_the_value() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut message = ContentInfoWriter::new(&mut writer, &EncodingOptions::CER);
        message.init().unwrap();
        message
            .write_content_type(&ContentType::ENCRYPTED_DATA.oid())
            .unwrap();
        let data = message.content_encrypted_data().unwrap();
        data.write_version(&0.into()).unwrap();
        write_encrypted(data.encrypted_content_info().unwrap(), &encrypted_content()).unwrap();
        message.finish().unwrap();

        let value = decoded::<ContentInfo>(&writer.into_inner());
        assert_eq!(value.content_type(), &ContentType::ENCRYPTED_DATA.oid());
        let content = value.content().unwrap();
        assert_eq!(
            decoded::<EncryptedData>(content.raw()),
            EncryptedData::new(encrypted_content())
        );
    }

    #[test]
    fn write_content_writes_any_content_whole_and_leaving_it_out_leaves_it_absent() {
        let any = Asn1Any::decode(
            &EncryptedData::new(encrypted_content())
                .encode_to_vec(&EncodingOptions::DER)
                .unwrap(),
            &DecodingOptions::default(),
        )
        .unwrap()
        .1;
        for content in [None, Some(&any)] {
            let mut writer = Asn1Writer::new(Vec::new());
            let mut message = ContentInfoWriter::new(&mut writer, &EncodingOptions::BER);
            message.init().unwrap();
            message
                .write_content_type(&ContentType::ENCRYPTED_DATA.oid())
                .unwrap();
            if let Some(content) = content {
                message.write_content(content).unwrap();
            }
            message.finish().unwrap();

            let value = decoded::<ContentInfo>(&writer.into_inner());
            assert_eq!(value.content(), content);
        }
    }

    #[test]
    fn a_content_method_of_another_type_is_invalid_input_and_keeps_the_writer() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut message = ContentInfoWriter::new(&mut writer, &EncodingOptions::CER);
        message.init().unwrap();
        message
            .write_content_type(&ContentType::DATA.oid())
            .unwrap();
        assert_eq!(
            message.content_signed_data().map(drop).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        message.content_data().unwrap().write_all(b"hello").unwrap();
        assert_eq!(
            message
                .content_enveloped_data()
                .map(drop)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        message.finish().unwrap();

        let value = decoded::<ContentInfo>(&writer.into_inner());
        assert_eq!(value.content_type(), &ContentType::DATA.oid());
    }

    #[test]
    fn finish_before_the_child_writes_its_last_field_is_invalid_input() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut message = ContentInfoWriter::new(&mut writer, &EncodingOptions::CER);
        message.init().unwrap();
        message
            .write_content_type(&ContentType::SIGNED_DATA.oid())
            .unwrap();
        let signed = message.content_signed_data().unwrap();
        signed.write_version(&1.into()).unwrap();
        signed
            .write_digest_algorithms(&Asn1SetOf::new(vec![]))
            .unwrap();
        assert_eq!(
            message.finish().map(drop).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn der_is_refused_by_init_with_nothing_written() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut message = ContentInfoWriter::new(&mut writer, &EncodingOptions::DER);
        assert_eq!(
            message.init().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        drop(message);
        assert!(writer.into_inner().is_empty());
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut message = ContentInfoWriter::new(&mut writer, &EncodingOptions::BER);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        message.init().unwrap();
        assert_eq!(
            kind(message.content_data().map(drop)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(message.finish().map(drop)),
            io::ErrorKind::InvalidInput
        );
    }
}
