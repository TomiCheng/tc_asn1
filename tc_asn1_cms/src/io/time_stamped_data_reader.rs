use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;

use tc_asn1::io::Asn1OctetReader;
use tc_asn1::{Asn1Error, Asn1Ia5String, Asn1Integer, Asn1Reader, DecodingContext, tag};

use super::support::{Ahead, Slot, check_sequence, guard_read, misuse, read_failed};
use crate::tsd::{Evidence, MetaData};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    Version,
    DataUri,
    MetaData,
    // content is open in a child stream
    Content,
    NoContent,
    Evidence,
}

/// Reads a `TimeStampedData` (RFC 5544) field by field from the reader.
///
/// Every field method is called once, in schema order; an OPTIONAL field
/// gives `None` when absent. `content` is a stream, so content of any size is
/// read as it comes and can be hashed for the time stamps that follow it;
/// DER, CER and BER are all read.
///
/// ```text
/// TimeStampedData ::= SEQUENCE {                    -- init
///     version INTEGER { v1(1) },                    -- read_version
///     dataUri IA5String OPTIONAL,                   -- read_data_uri
///     metaData MetaData OPTIONAL,                   -- read_meta_data
///     content OCTET STRING OPTIONAL,                -- content
///     temporalEvidence Evidence }                   -- read_temporal_evidence
///                                                   -- finish
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Read};
/// use tc_asn1::{Asn1OctetString, Asn1Reader, DecodingContext, DecodingOptions};
/// use tc_asn1::{Encode, EncodingOptions};
/// use tc_asn1_cms::content::{ContentInfo, ContentType};
/// use tc_asn1_cms::io::TimeStampedDataReader;
/// use tc_asn1_cms::tsd::{TimeStampAndCrl, TimeStampTokenEvidence, TimeStampedData};
///
/// // The input may be a file or a socket; DER from memory here. The time-stamp
/// // token is an RFC 3161 SignedData, elided here.
/// let token = ContentInfo::new(ContentType::SIGNED_DATA.oid());
/// let evidence = TimeStampTokenEvidence::new(vec![TimeStampAndCrl::new(token)])?;
/// let encoded = TimeStampedData::new(evidence.into())
///     .with_content(Asn1OctetString::new(b"contract text"))
///     .encode_to_vec(&EncodingOptions::DER)?;
///
/// let mut context = DecodingContext::new(DecodingOptions::default());
/// let mut reader = Asn1Reader::new(&encoded[..], DecodingOptions::default());
/// reader.read()?;
///
/// let mut stamped = TimeStampedDataReader::new(&mut reader, &context);
/// stamped.init()?;
/// let version = stamped.read_version(&mut context)?;
/// let data_uri = stamped.read_data_uri(&mut context)?;
/// let meta_data = stamped.read_meta_data(&mut context)?;
///
/// // content is a stream of its own; hash it as it comes
/// if let Some(content) = stamped.content()? {
///     let mut octets = Vec::new();
///     content.read_to_end(&mut octets)?;
/// }
///
/// // read_temporal_evidence ends the content first; check the time stamps against the hash
/// let evidence = stamped.read_temporal_evidence(&mut context)?;
/// stamped.finish()?;
/// # Ok::<(), io::Error>(())
/// ```
pub struct TimeStampedDataReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    slot: Slot<A, Asn1OctetReader<R, A>>,
    ahead: Ahead,
    // Whether DER applies, from the context new was given
    der: bool,
    step: Step,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> TimeStampedDataReader<R, A> {
    /// Takes the reader, and from `context` whether DER applies; the fields
    /// take the context again. Nothing is read until [`init`](Self::init).
    /// Constant time: reads nothing.
    pub fn new(reader: A, context: &DecodingContext) -> Self {
        Self::with_der(reader, context.is_der())
    }

    pub(super) fn with_der(reader: A, der: bool) -> Self {
        Self {
            slot: Slot::Here(reader),
            ahead: Ahead::Unread,
            der,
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

    /// The `version` field, decoded under `context`, right after
    /// [`init`](Self::init). A SEQUENCE that ends first is `UnexpectedEof`.
    /// Variable time: branches only on the encoding structure.
    pub fn read_version(&mut self, context: &mut DecodingContext) -> io::Result<Asn1Integer> {
        if self.step != Step::Init {
            return Err(misuse("read_version right after init"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let version = self.ahead.field(reader, context);
        let version = guard_read(&mut self.slot, version)?;
        self.step = Step::Version;
        Ok(version)
    }

    /// The `dataUri` field, decoded under `context`, right after
    /// [`read_version`](Self::read_version). `None` when it is absent.
    /// Variable time: branches only on the encoding structure.
    pub fn read_data_uri(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Option<Asn1Ia5String>> {
        if self.step != Step::Version {
            return Err(misuse("read_data_uri right after read_version"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let uri = self.ahead.field_opt(reader, context);
        let uri = guard_read(&mut self.slot, uri)?;
        self.step = Step::DataUri;
        Ok(uri)
    }

    /// The `metaData` field, decoded under `context`, right after
    /// [`read_data_uri`](Self::read_data_uri). `None` when it is absent.
    /// Variable time: branches only on the encoding structure.
    pub fn read_meta_data(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Option<MetaData>> {
        if self.step != Step::DataUri {
            return Err(misuse("read_meta_data right after read_data_uri"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let meta_data = self.ahead.field_opt(reader, context);
        let meta_data = guard_read(&mut self.slot, meta_data)?;
        self.step = Step::MetaData;
        Ok(meta_data)
    }

    /// The `content` field as a stream, right after
    /// [`read_meta_data`](Self::read_meta_data); `None` when it is absent.
    /// Every call gives the same stream, and
    /// [`read_temporal_evidence`](Self::read_temporal_evidence) ends it. Both
    /// the primitive OCTET STRING `04` and the segmented form `24` are read;
    /// under DER the segmented form, or a length not in the DER form, is
    /// `NotDer`. Variable time: branches only on the encoding structure.
    pub fn content(&mut self) -> io::Result<Option<&mut Asn1OctetReader<R, A>>> {
        match self.step {
            Step::MetaData => self.open_content()?,
            Step::Content | Step::NoContent => {}
            _ => return Err(misuse("content right after read_meta_data")),
        }
        if self.step == Step::NoContent {
            return Ok(None);
        }
        self.slot.child(read_failed).map(Some)
    }

    // Opens the content when the next element is one
    fn open_content(&mut self) -> io::Result<()> {
        let opened = self.open_octets();
        guard_read(&mut self.slot, opened)
    }

    fn open_octets(&mut self) -> io::Result<()> {
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let constructed = self.ahead.next_is(reader, tag::CONSTRUCTED_OCTET_STRING)?;
        if !constructed && !self.ahead.next_is(reader, tag::OCTET_STRING)? {
            self.step = Step::NoContent;
            return Ok(());
        }
        if self.der && (constructed || !reader.is_der_length()) {
            return Err(Asn1Error::NotDer.into());
        }
        self.ahead.take(reader)?;
        self.slot.open(read_failed, |reader| {
            let mut octets = Asn1OctetReader::with_reader(reader);
            octets.init()?;
            Ok(octets)
        })?;
        self.step = Step::Content;
        Ok(())
    }

    /// The `temporalEvidence` field, decoded under `context`, after
    /// [`read_meta_data`](Self::read_meta_data); the content is ended first,
    /// what is left of it skipped, whether [`content`](Self::content) was
    /// called or not. A SEQUENCE that ends first is `UnexpectedEof`. Variable
    /// time: branches only on the encoding structure.
    pub fn read_temporal_evidence(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Evidence> {
        match self.step {
            Step::MetaData => self.open_content()?,
            Step::Content | Step::NoContent => {}
            _ => return Err(misuse("read_temporal_evidence after read_meta_data")),
        }
        self.slot.close(read_failed, "read_temporal_evidence")?;
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let evidence = self.ahead.field(reader, context);
        let evidence = guard_read(&mut self.slot, evidence)?;
        self.step = Step::Evidence;
        Ok(evidence)
    }

    pub(super) fn is_finishable(&self) -> bool {
        self.step == Step::Evidence
    }

    /// Reads the end of the SEQUENCE and gives back the reader, past this
    /// value. Called after
    /// [`read_temporal_evidence`](Self::read_temporal_evidence). An element
    /// after the last field is `InvalidData`. Variable time: branches only on
    /// the encoding structure.
    pub fn finish(mut self) -> io::Result<A> {
        if !self.is_finishable() {
            return Err(misuse("finish after read_temporal_evidence"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let result = self.ahead.end(reader);
        guard_read(&mut self.slot, result)?;
        self.slot
            .into_held(read_failed, "finish after read_temporal_evidence")
    }

    fn reader(&mut self) -> io::Result<&mut Asn1Reader<R>> {
        Ok(self.slot.here(read_failed)?.borrow_mut())
    }
}

#[cfg(test)]
mod tests {
    use tc_asn1::{Asn1Boolean, Asn1OctetString, Asn1Writer, Encode, EncodingOptions};

    use super::*;
    use crate::content::{ContentInfo, ContentType};
    use crate::io::TimeStampedDataWriter;
    use crate::io::testing::{ber, der, read_to_vec, started, with_null_after};
    use crate::test_util::{Failure, failure};
    use crate::tsd::{TimeStampAndCrl, TimeStampTokenEvidence, TimeStampedData};

    fn evidence() -> Evidence {
        let token = ContentInfo::new(ContentType::SIGNED_DATA.oid());
        TimeStampTokenEvidence::new(vec![TimeStampAndCrl::new(token)])
            .unwrap()
            .into()
    }

    // With the URI and metadata when `full`, without otherwise
    fn value(full: bool, content: Option<&[u8]>) -> TimeStampedData {
        let mut value = TimeStampedData::new(evidence());
        if full {
            value = value
                .with_data_uri(Asn1Ia5String::new("https://example.com/a").unwrap())
                .with_meta_data(MetaData::new(Asn1Boolean::from(true)));
        }
        match content {
            Some(content) => value.with_content(Asn1OctetString::new(content)),
            None => value,
        }
    }

    fn read_back(encoding: &[u8], context: &mut DecodingContext) -> io::Result<TimeStampedData> {
        let mut reader = started(encoding);
        let mut stamped = TimeStampedDataReader::new(&mut reader, context);
        stamped.init()?;
        let version = stamped.read_version(context)?;
        let uri = stamped.read_data_uri(context)?;
        let meta_data = stamped.read_meta_data(context)?;
        let content = match stamped.content()? {
            Some(content) => Some(read_to_vec(content)?),
            None => None,
        };
        let evidence = stamped.read_temporal_evidence(context)?;
        stamped.finish()?;
        let mut value = TimeStampedData::new(evidence);
        if let Some(uri) = uri {
            value = value.with_data_uri(uri);
        }
        if let Some(meta_data) = meta_data {
            value = value.with_meta_data(meta_data);
        }
        if let Some(content) = content {
            value = value.with_content(Asn1OctetString::new(&content));
        }
        assert_eq!(version, value.version());
        Ok(value)
    }

    fn written(value: &TimeStampedData) -> Vec<u8> {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut stamped = TimeStampedDataWriter::new(&mut writer, &EncodingOptions::CER);
        stamped.init().unwrap();
        stamped.write_version(&value.version()).unwrap();
        if let Some(uri) = value.data_uri() {
            stamped.write_data_uri(uri).unwrap();
        }
        if let Some(meta_data) = value.meta_data() {
            stamped.write_meta_data(meta_data).unwrap();
        }
        if let Some(content) = value.content() {
            std::io::Write::write_all(stamped.content().unwrap(), content.as_bytes()).unwrap();
        }
        stamped
            .write_temporal_evidence(value.temporal_evidence())
            .unwrap();
        stamped.finish().unwrap();
        writer.into_inner()
    }

    #[test]
    fn a_der_encoding_reads_back_field_by_field_with_or_without_the_optional_fields() {
        for full in [false, true] {
            for content in [None, Some(&b"hello"[..])] {
                let encoding = value(full, content)
                    .encode_to_vec(&EncodingOptions::DER)
                    .unwrap();
                let read = read_back(&encoding, &mut der()).unwrap();
                assert_eq!(read, value(full, content));
            }
        }
    }

    #[test]
    fn a_stream_written_under_cer_reads_back_field_by_field() {
        let content: Vec<u8> = (0..2500u32).map(|i| i as u8).collect();
        for full in [false, true] {
            for content in [None, Some(&content[..])] {
                let encoding = written(&value(full, content));
                let read = read_back(&encoding, &mut ber()).unwrap();
                assert_eq!(read, value(full, content));
            }
        }
    }

    #[test]
    fn segmented_content_under_der_is_not_der() {
        let encoding = written(&value(false, Some(b"hello")));
        assert_eq!(
            failure(read_back(&encoding, &mut der())),
            Err(Failure::Asn1(Asn1Error::NotDer))
        );
    }

    #[test]
    fn read_temporal_evidence_skips_the_content_read_or_not() {
        let encoding = value(true, Some(&[0xC3; 300]))
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap();
        for open in [false, true] {
            let mut context = der();
            let mut reader = started(&encoding);
            let mut stamped = TimeStampedDataReader::new(&mut reader, &context);
            stamped.init().unwrap();
            stamped.read_version(&mut context).unwrap();
            stamped.read_data_uri(&mut context).unwrap();
            stamped.read_meta_data(&mut context).unwrap();
            if open {
                let content = stamped.content().unwrap().unwrap();
                content.read_exact(&mut [0u8; 10]).unwrap();
            }
            let read = stamped.read_temporal_evidence(&mut context).unwrap();
            assert_eq!(read, evidence());
            stamped.finish().unwrap();
            assert_eq!(reader.read().unwrap(), None);
        }
    }

    #[test]
    fn an_element_after_the_last_field_is_invalid_data() {
        let encoding = with_null_after(
            &value(false, None)
                .encode_to_vec(&EncodingOptions::DER)
                .unwrap(),
        );
        assert_eq!(
            failure(read_back(&encoding, &mut ber())),
            Err(Failure::Kind(io::ErrorKind::InvalidData))
        );
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let encoding = value(false, None)
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap();
        let mut context = der();
        let mut reader = started(&encoding);
        let mut stamped = TimeStampedDataReader::new(&mut reader, &context);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        stamped.init().unwrap();
        stamped.read_version(&mut context).unwrap();
        assert_eq!(
            kind(stamped.read_meta_data(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(stamped.content().map(drop)),
            io::ErrorKind::InvalidInput
        );
        stamped.read_data_uri(&mut context).unwrap();
        assert_eq!(
            kind(stamped.read_temporal_evidence(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(stamped.finish().map(drop)),
            io::ErrorKind::InvalidInput
        );
    }
}
