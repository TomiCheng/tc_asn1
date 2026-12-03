use std::borrow::BorrowMut;
use std::io::{self, Write};
use std::marker::PhantomData;
use std::mem;

use tc_asn1::io::Asn1OctetWriter;
use tc_asn1::{Asn1Length, Asn1Oid, Asn1Writer, Encode, EncodingOptions, EncodingType, tag};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::support::{misuse, write_failed};

// encryptedContent [0] IMPLICIT OCTET STRING, written segmented
const CONTENT: &[u8] = &[0xA0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    ContentType,
    Algorithm,
    // encryptedContent is open in a child writer
    Content,
}

// The writer, or the child writing encryptedContent that holds it
enum Sink<W: Write, A: BorrowMut<Asn1Writer<W>>> {
    Writer(A),
    Content(Asn1OctetWriter<W, A>),
    // a child that failed to open took the writer with it
    Gone,
}

/// Writes an `EncryptedContentInfo` field by field to the writer.
///
/// The encrypted content is written as the cipher produces it, so the lengths
/// are indefinite: BER or CER, not DER. For DER, encode an
/// [`EncryptedContentInfo`](crate::content::EncryptedContentInfo) instead.
///
/// ```text
/// EncryptedContentInfo ::= SEQUENCE {               -- init
///     contentType ContentType,                      -- write_content_type
///     contentEncryptionAlgorithm ContentEncryptionAlgorithmIdentifier,
///                                                   -- write_content_encryption_algorithm
///     encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL }
///                                                   -- encrypted_content, or left out
///                                                   -- finish
/// EncryptedContent ::= OCTET STRING
/// ```
///
/// # Examples
///
/// ```
/// use std::io;
/// use tc_asn1::{Asn1OctetString, Asn1Writer, EncodingOptions};
/// use tc_asn1_cms::content::ContentType;
/// use tc_asn1_cms::io::EncryptedContentInfoWriter;
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The output may be a file or a socket; a Vec here
/// let mut writer = Asn1Writer::new(Vec::new());
///
/// // AES-256-CBC with its IV
/// let algorithm = AlgorithmIdentifier::with_parameters(
///     "2.16.840.1.101.3.4.1.42".parse()?,
///     Asn1OctetString::new(&[0x5A; 16]),
/// );
///
/// let mut info = EncryptedContentInfoWriter::new(&mut writer, &EncodingOptions::CER);
/// info.init()?;
/// info.write_content_type(&ContentType::DATA.oid())?;
/// info.write_content_encryption_algorithm(&algorithm)?;
///
/// // The ciphertext of unknown size, written as it comes
/// let mut ciphertext: &[u8] = &[0xC3; 2500];
/// io::copy(&mut ciphertext, info.encrypted_content()?)?;
///
/// // finish ends encryptedContent and the SEQUENCE, and gives the writer back
/// info.finish()?;
/// let encoded = writer.into_inner();
/// # Ok::<(), io::Error>(())
/// ```
pub struct EncryptedContentInfoWriter<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> {
    sink: Sink<W, A>,
    rules: &'r EncodingOptions,
    step: Step,
    _write: PhantomData<W>,
}

impl<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> EncryptedContentInfoWriter<'r, W, A> {
    /// Takes the writer and the rules every field is encoded under; nothing
    /// is written until [`init`](Self::init). Constant time: writes nothing.
    pub fn new(writer: A, rules: &'r EncodingOptions) -> Self {
        Self {
            sink: Sink::Writer(writer),
            rules,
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
        writer_of(&mut self.sink)?.begin(tag::SEQUENCE, Asn1Length::Indefinite)?;
        self.step = Step::Init;
        Ok(())
    }

    /// Writes the `contentType` field, right after [`init`](Self::init).
    /// Variable time: branches only on the encoding structure.
    pub fn write_content_type(&mut self, content_type: &Asn1Oid) -> io::Result<()> {
        if self.step != Step::Init {
            return Err(misuse("write_content_type right after init"));
        }
        content_type.encode_to_writer(self.rules, writer_of(&mut self.sink)?)?;
        self.step = Step::ContentType;
        Ok(())
    }

    /// Writes the `contentEncryptionAlgorithm` field, right after
    /// [`write_content_type`](Self::write_content_type). Variable time:
    /// branches only on the encoding structure.
    pub fn write_content_encryption_algorithm(
        &mut self,
        algorithm: &AlgorithmIdentifier,
    ) -> io::Result<()> {
        if self.step != Step::ContentType {
            return Err(misuse(
                "write_content_encryption_algorithm right after write_content_type",
            ));
        }
        algorithm.encode_to_writer(self.rules, writer_of(&mut self.sink)?)?;
        self.step = Step::Algorithm;
        Ok(())
    }

    /// The `encryptedContent` field as a stream, after
    /// [`write_content_encryption_algorithm`](Self::write_content_encryption_algorithm);
    /// the first call writes its `A0` header with an indefinite length, and
    /// every call gives the same stream. It is cut into segments of 1000
    /// octets, the last one shorter, as both BER and CER allow. Not calling it
    /// leaves the field absent. Variable time: branches only on the encoding
    /// structure.
    pub fn encrypted_content(&mut self) -> io::Result<&mut Asn1OctetWriter<W, A>> {
        match self.step {
            Step::Algorithm => self.open_content()?,
            Step::Content => {}
            _ => {
                return Err(misuse(
                    "encrypted_content after write_content_encryption_algorithm",
                ));
            }
        }
        match &mut self.sink {
            Sink::Content(octets) => Ok(octets),
            _ => Err(write_failed()),
        }
    }

    fn open_content(&mut self) -> io::Result<()> {
        let Sink::Writer(writer) = mem::replace(&mut self.sink, Sink::Gone) else {
            return Err(write_failed());
        };
        // Segments of 1000 octets, which CER requires
        let mut octets = Asn1OctetWriter::with_tag(writer, CONTENT);
        octets.init()?;
        self.sink = Sink::Content(octets);
        self.step = Step::Content;
        Ok(())
    }

    // Whether finish can be called: a parent checks before taking the writer back
    pub(super) fn is_finishable(&self) -> bool {
        matches!(self.step, Step::Algorithm | Step::Content)
    }

    /// Ends `encryptedContent` when it was opened, then the SEQUENCE, and
    /// gives back the writer, past this value. Called after
    /// [`write_content_encryption_algorithm`](Self::write_content_encryption_algorithm).
    /// Variable time: branches only on the encoding structure.
    pub fn finish(self) -> io::Result<A> {
        if !matches!(self.step, Step::Algorithm | Step::Content) {
            return Err(misuse("finish after write_content_encryption_algorithm"));
        }
        let mut writer = match self.sink {
            Sink::Writer(writer) => writer,
            Sink::Content(octets) => octets.finish()?,
            Sink::Gone => return Err(write_failed()),
        };
        writer.borrow_mut().end()?;
        Ok(writer)
    }
}

fn writer_of<W: Write, A: BorrowMut<Asn1Writer<W>>>(
    sink: &mut Sink<W, A>,
) -> io::Result<&mut Asn1Writer<W>> {
    match sink {
        Sink::Writer(writer) => Ok(writer.borrow_mut()),
        Sink::Content(_) => Err(misuse("the writer is lent to encryptedContent")),
        Sink::Gone => Err(write_failed()),
    }
}

#[cfg(test)]
mod tests {
    use tc_asn1::{Asn1OctetString, Decode, DecodingOptions};

    use super::*;
    use crate::content::{ContentType, EncryptedContentInfo};
    use crate::fixtures::alg;

    fn info(content: Option<&[u8]>) -> EncryptedContentInfo {
        let info = EncryptedContentInfo::new(ContentType::DATA.oid(), alg("1.2.3"));
        match content {
            Some(content) => info.with_encrypted_content(Asn1OctetString::new(content)),
            None => info,
        }
    }

    // Every field through the writer; the content, when given, in one write
    fn written(rules: &EncodingOptions, content: Option<&[u8]>) -> io::Result<Vec<u8>> {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut fields = EncryptedContentInfoWriter::new(&mut writer, rules);
        fields.init()?;
        fields.write_content_type(&ContentType::DATA.oid())?;
        fields.write_content_encryption_algorithm(&alg("1.2.3"))?;
        if let Some(content) = content {
            fields.encrypted_content()?.write_all(content)?;
        }
        fields.finish()?;
        Ok(writer.into_inner())
    }

    fn decoded(encoding: &[u8]) -> EncryptedContentInfo {
        let (read, value) =
            EncryptedContentInfo::decode(encoding, &DecodingOptions::default()).unwrap();
        assert_eq!(read, encoding.len());
        value
    }

    // How many times `pattern` occurs in `encoding`
    fn count(encoding: &[u8], pattern: &[u8]) -> usize {
        encoding
            .windows(pattern.len())
            .filter(|window| *window == pattern)
            .count()
    }

    #[test]
    fn the_fields_and_the_content_decode_as_an_encrypted_content_info_under_ber_and_cer() {
        let content: Vec<u8> = (0..2500u32).map(|i| i as u8).collect();
        for rules in [EncodingOptions::BER, EncodingOptions::CER] {
            for content in [None, Some(&[][..]), Some(&content[..])] {
                let encoding = written(&rules, content).unwrap();
                assert_eq!(&encoding[..2], [0x30, 0x80]);
                assert_eq!(decoded(&encoding), info(content));
            }
        }
    }

    #[test]
    fn the_content_is_cut_into_segments_of_1000_octets_the_last_one_shorter() {
        let encoding = written(&EncodingOptions::CER, Some(&[0xC3; 2500])).unwrap();
        assert_eq!(count(&encoding, &[0xA0, 0x80]), 1);
        assert_eq!(count(&encoding, &[0x04, 0x82, 0x03, 0xE8]), 2);
        assert_eq!(count(&encoding, &[0x04, 0x82, 0x01, 0xF4]), 1);
    }

    #[test]
    fn leaving_encrypted_content_uncalled_leaves_the_field_absent() {
        let encoding = written(&EncodingOptions::CER, None).unwrap();
        assert_eq!(count(&encoding, &[0xA0]), 0);
        assert_eq!(decoded(&encoding).encrypted_content(), None);
    }

    #[test]
    fn every_call_of_encrypted_content_gives_the_same_stream() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut fields = EncryptedContentInfoWriter::new(&mut writer, &EncodingOptions::BER);
        fields.init().unwrap();
        fields.write_content_type(&ContentType::DATA.oid()).unwrap();
        fields
            .write_content_encryption_algorithm(&alg("1.2.3"))
            .unwrap();
        fields
            .encrypted_content()
            .unwrap()
            .write_all(b"ab")
            .unwrap();
        fields
            .encrypted_content()
            .unwrap()
            .write_all(b"cd")
            .unwrap();
        fields.finish().unwrap();
        assert_eq!(decoded(&writer.into_inner()), info(Some(b"abcd")));
    }

    #[test]
    fn an_owned_writer_comes_back_from_finish() {
        let mut fields =
            EncryptedContentInfoWriter::new(Asn1Writer::new(Vec::new()), &EncodingOptions::BER);
        fields.init().unwrap();
        fields.write_content_type(&ContentType::DATA.oid()).unwrap();
        fields
            .write_content_encryption_algorithm(&alg("1.2.3"))
            .unwrap();
        let encoding = fields.finish().unwrap().into_inner();
        assert_eq!(decoded(&encoding), info(None));
    }

    #[test]
    fn der_is_refused_by_init_with_nothing_written() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut fields = EncryptedContentInfoWriter::new(&mut writer, &EncodingOptions::DER);
        let error = fields.init().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        drop(fields);
        assert!(writer.into_inner().is_empty());
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut fields = EncryptedContentInfoWriter::new(&mut writer, &EncodingOptions::BER);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();
        let oid = ContentType::DATA.oid();

        assert_eq!(
            kind(fields.write_content_type(&oid)),
            io::ErrorKind::InvalidInput
        );
        fields.init().unwrap();
        assert_eq!(kind(fields.init()), io::ErrorKind::InvalidInput);
        assert_eq!(
            kind(fields.write_content_encryption_algorithm(&alg("1.2.3"))),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(fields.encrypted_content().map(drop)),
            io::ErrorKind::InvalidInput
        );
        fields.write_content_type(&oid).unwrap();
        assert_eq!(
            kind(fields.write_content_type(&oid)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(kind(fields.finish().map(drop)), io::ErrorKind::InvalidInput);
    }
}
