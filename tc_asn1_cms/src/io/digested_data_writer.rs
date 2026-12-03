use std::borrow::BorrowMut;
use std::io::{self, Write};
use std::marker::PhantomData;
use std::mem;

use tc_asn1::{
    Asn1Integer, Asn1Length, Asn1OctetString, Asn1Writer, Encode, EncodingOptions, EncodingType,
    tag,
};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::EncapsulatedContentInfoWriter;
use super::support::{misuse, write_failed};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    Version,
    Algorithm,
    // encapContentInfo is open in a child writer
    Info,
    Digest,
}

// The writer, or the child writing encapContentInfo that holds it
enum Sink<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> {
    Writer(A),
    Info(EncapsulatedContentInfoWriter<'r, W, A>),
    // a child that failed to open or finish took the writer with it
    Gone,
}

/// Writes a `DigestedData` field by field to the writer.
///
/// `encapContentInfo` is a child writer, so content of any size is written
/// as it comes and digested on the way; the digest follows it. The lengths
/// are indefinite: BER or CER, not DER. For DER, encode a
/// [`DigestedData`](crate::content::DigestedData) instead.
///
/// ```text
/// DigestedData ::= SEQUENCE {                       -- init
///     version CMSVersion,                           -- write_version
///     digestAlgorithm DigestAlgorithmIdentifier,    -- write_digest_algorithm
///     encapContentInfo EncapsulatedContentInfo,     -- encap_content_info
///     digest Digest }                               -- write_digest
///                                                   -- finish
/// Digest ::= OCTET STRING
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Write};
/// use tc_asn1::{Asn1OctetString, Asn1Writer, EncodingOptions};
/// use tc_asn1_cms::content::ContentType;
/// use tc_asn1_cms::io::DigestedDataWriter;
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The output may be a file or a socket; a Vec here
/// let mut writer = Asn1Writer::new(Vec::new());
///
/// let mut digested = DigestedDataWriter::new(&mut writer, &EncodingOptions::CER);
/// digested.init()?;
/// // 0 for Data content, 2 for any other (RFC 5652 §7)
/// digested.write_version(&0.into())?;
/// digested.write_digest_algorithm(&AlgorithmIdentifier::new("2.16.840.1.101.3.4.2.1".parse()?))?;
///
/// // encapContentInfo is a stream of its own; digest the content as it is written
/// let info = digested.encap_content_info()?;
/// info.write_content_type(&ContentType::DATA.oid())?;
/// info.content()?.write_all(b"contents of unknown size")?;
///
/// // write_digest ends encapContentInfo first
/// digested.write_digest(&Asn1OctetString::new(&[0x11; 32]))?;
/// digested.finish()?;
/// let encoded = writer.into_inner();
/// # Ok::<(), io::Error>(())
/// ```
pub struct DigestedDataWriter<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> {
    sink: Sink<'r, W, A>,
    rules: &'r EncodingOptions,
    step: Step,
    _write: PhantomData<W>,
}

impl<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> DigestedDataWriter<'r, W, A> {
    /// Takes the writer and the rules every field is encoded under, those of
    /// the child writer included; nothing is written until
    /// [`init`](Self::init). Constant time: writes nothing.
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

    /// Writes the `version` field, right after [`init`](Self::init): 0 for
    /// Data content and 2 for any other (RFC 5652 §7). Variable time:
    /// branches only on the encoding structure.
    pub fn write_version(&mut self, version: &Asn1Integer) -> io::Result<()> {
        if self.step != Step::Init {
            return Err(misuse("write_version right after init"));
        }
        version.encode_to_writer(self.rules, writer_of(&mut self.sink)?)?;
        self.step = Step::Version;
        Ok(())
    }

    /// Writes the `digestAlgorithm` field, right after
    /// [`write_version`](Self::write_version). Variable time: branches only on
    /// the encoding structure.
    pub fn write_digest_algorithm(&mut self, algorithm: &AlgorithmIdentifier) -> io::Result<()> {
        if self.step != Step::Version {
            return Err(misuse("write_digest_algorithm right after write_version"));
        }
        algorithm.encode_to_writer(self.rules, writer_of(&mut self.sink)?)?;
        self.step = Step::Algorithm;
        Ok(())
    }

    /// The `encapContentInfo` field as a child writer, after
    /// [`write_digest_algorithm`](Self::write_digest_algorithm), already
    /// [`init`](EncapsulatedContentInfoWriter::init)ed; every call gives the
    /// same writer. Its fields are written through it, and
    /// [`write_digest`](Self::write_digest) ends it. Variable time: branches
    /// only on the encoding structure.
    pub fn encap_content_info(
        &mut self,
    ) -> io::Result<&mut EncapsulatedContentInfoWriter<'r, W, A>> {
        match self.step {
            Step::Algorithm => self.open_info()?,
            Step::Info => {}
            _ => {
                return Err(misuse("encap_content_info after write_digest_algorithm"));
            }
        }
        match &mut self.sink {
            Sink::Info(info) => Ok(info),
            _ => Err(write_failed()),
        }
    }

    fn open_info(&mut self) -> io::Result<()> {
        let Sink::Writer(writer) = mem::replace(&mut self.sink, Sink::Gone) else {
            return Err(write_failed());
        };
        let mut info = EncapsulatedContentInfoWriter::new(writer, self.rules);
        info.init()?;
        self.sink = Sink::Info(info);
        self.step = Step::Info;
        Ok(())
    }

    /// Writes the `digest` field, after the child writer from
    /// [`encap_content_info`](Self::encap_content_info) has written its
    /// `eContentType`; the child is ended first. Variable time: branches only
    /// on the encoding structure.
    pub fn write_digest(&mut self, digest: &Asn1OctetString) -> io::Result<()> {
        let Sink::Info(info) = &self.sink else {
            return Err(misuse("write_digest after encap_content_info"));
        };
        if self.step != Step::Info || !info.is_finishable() {
            return Err(misuse(
                "write_digest after encap_content_info has written its content type",
            ));
        }
        let Sink::Info(info) = mem::replace(&mut self.sink, Sink::Gone) else {
            return Err(write_failed());
        };
        self.sink = Sink::Writer(info.finish()?);
        digest.encode_to_writer(self.rules, writer_of(&mut self.sink)?)?;
        self.step = Step::Digest;
        Ok(())
    }

    // Whether finish can be called: a parent checks before taking the writer back
    pub(super) fn is_finishable(&self) -> bool {
        self.step == Step::Digest
    }

    /// Ends the SEQUENCE and gives back the writer, past this value. Called
    /// after [`write_digest`](Self::write_digest). Variable time: branches
    /// only on the encoding structure.
    pub fn finish(self) -> io::Result<A> {
        if self.step != Step::Digest {
            return Err(misuse("finish after write_digest"));
        }
        let Sink::Writer(mut writer) = self.sink else {
            return Err(write_failed());
        };
        writer.borrow_mut().end()?;
        Ok(writer)
    }
}

fn writer_of<'s, W: Write, A: BorrowMut<Asn1Writer<W>>>(
    sink: &'s mut Sink<'_, W, A>,
) -> io::Result<&'s mut Asn1Writer<W>> {
    match sink {
        Sink::Writer(writer) => Ok(writer.borrow_mut()),
        Sink::Info(_) => Err(misuse("the writer is lent to encapContentInfo")),
        Sink::Gone => Err(write_failed()),
    }
}

#[cfg(test)]
mod tests {
    use tc_asn1::{Asn1Any, Decode, DecodingOptions};

    use super::*;
    use crate::content::{ContentInfo, ContentType, DigestedData};
    use crate::fixtures::sha256;

    fn written(rules: &EncodingOptions, content: Option<&[u8]>) -> io::Result<Vec<u8>> {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut digested = DigestedDataWriter::new(&mut writer, rules);
        digested.init()?;
        digested.write_version(&0.into())?;
        digested.write_digest_algorithm(&sha256())?;
        let info = digested.encap_content_info()?;
        info.write_content_type(&ContentType::DATA.oid())?;
        if let Some(content) = content {
            info.content()?.write_all(content)?;
        }
        digested.write_digest(&Asn1OctetString::new(&[0x11; 32]))?;
        digested.finish()?;
        Ok(writer.into_inner())
    }

    fn decoded(encoding: &[u8]) -> DigestedData {
        let (read, value) = DigestedData::decode(encoding, &DecodingOptions::default()).unwrap();
        assert_eq!(read, encoding.len());
        value
    }

    #[test]
    fn the_fields_decode_as_a_digested_data_under_ber_and_cer() {
        for rules in [EncodingOptions::BER, EncodingOptions::CER] {
            for content in [None, Some(&b"hello"[..])] {
                let encoding = written(&rules, content).unwrap();
                assert_eq!(&encoding[..2], [0x30, 0x80]);
                let value = decoded(&encoding);
                assert_eq!(value.version(), 0.into());
                assert_eq!(value.digest_algorithm(), &sha256());
                assert_eq!(
                    value.encap_content_info().content_type(),
                    &ContentType::DATA.oid()
                );
                assert_eq!(
                    value.encap_content_info().content().is_some(),
                    content.is_some()
                );
                assert_eq!(value.digest(), &Asn1OctetString::new(&[0x11; 32]));
            }
        }
    }

    #[test]
    fn detached_content_decodes_to_the_same_value_as_der() {
        let expected = DigestedData::new(
            sha256(),
            ContentInfo::new(ContentType::DATA.oid()),
            Asn1OctetString::new(&[0x11; 32]),
        );
        let encoding = written(&EncodingOptions::CER, None).unwrap();
        let der = decoded(&expected.encode_to_vec(&EncodingOptions::DER).unwrap());
        assert_eq!(decoded(&encoding), der);
    }

    #[test]
    fn write_digest_before_the_child_writes_its_content_type_keeps_the_writer() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut digested = DigestedDataWriter::new(&mut writer, &EncodingOptions::BER);
        let digest = Asn1OctetString::new(&[0x11; 32]);
        digested.init().unwrap();
        digested.write_version(&0.into()).unwrap();
        digested.write_digest_algorithm(&sha256()).unwrap();
        assert_eq!(
            digested.write_digest(&digest).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        digested.encap_content_info().unwrap();
        assert_eq!(
            digested.write_digest(&digest).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let info = digested.encap_content_info().unwrap();
        info.write_content_type(&ContentType::DATA.oid()).unwrap();
        info.content().unwrap().write_all(b"hello").unwrap();
        digested.write_digest(&digest).unwrap();
        digested.finish().unwrap();

        let content = decoded(&writer.into_inner())
            .encap_content_info()
            .content()
            .cloned();
        assert!(content.is_some_and(|content: Asn1Any| content.as_ref().tag() == [0x24]));
    }

    #[test]
    fn der_is_refused_by_init_with_nothing_written() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut digested = DigestedDataWriter::new(&mut writer, &EncodingOptions::DER);
        assert_eq!(
            digested.init().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        drop(digested);
        assert!(writer.into_inner().is_empty());
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut digested = DigestedDataWriter::new(&mut writer, &EncodingOptions::BER);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        assert_eq!(
            kind(digested.write_version(&0.into())),
            io::ErrorKind::InvalidInput
        );
        digested.init().unwrap();
        assert_eq!(kind(digested.init()), io::ErrorKind::InvalidInput);
        assert_eq!(
            kind(digested.write_digest_algorithm(&sha256())),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(digested.encap_content_info().map(drop)),
            io::ErrorKind::InvalidInput
        );
        digested.write_version(&0.into()).unwrap();
        assert_eq!(
            kind(digested.write_version(&0.into())),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(digested.finish().map(drop)),
            io::ErrorKind::InvalidInput
        );
    }
}
