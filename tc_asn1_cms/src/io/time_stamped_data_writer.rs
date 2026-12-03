use std::borrow::BorrowMut;
use std::io::{self, Write};
use std::marker::PhantomData;

use tc_asn1::io::Asn1OctetWriter;
use tc_asn1::{
    Asn1Ia5String, Asn1Integer, Asn1Length, Asn1Writer, Encode, EncodingOptions, EncodingType, tag,
};

use super::support::{Slot, misuse, write_failed};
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
    Evidence,
}

/// Writes a `TimeStampedData` (RFC 5544) field by field to the writer.
///
/// The fields are written in schema order; an OPTIONAL one is left out by
/// not calling its method. `content` is a stream, so content of any size is
/// written as it is hashed, and the time stamps over the hash follow it. The
/// lengths are indefinite: BER or CER, not DER. For DER, encode a
/// [`TimeStampedData`](crate::tsd::TimeStampedData) instead.
///
/// ```text
/// TimeStampedData ::= SEQUENCE {                    -- init
///     version INTEGER { v1(1) },                    -- write_version
///     dataUri IA5String OPTIONAL,                   -- write_data_uri, or left out
///     metaData MetaData OPTIONAL,                   -- write_meta_data, or left out
///     content OCTET STRING OPTIONAL,                -- content, or left out
///     temporalEvidence Evidence }                   -- write_temporal_evidence
///                                                   -- finish
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Write};
/// use tc_asn1::{Asn1Writer, EncodingOptions};
/// use tc_asn1_cms::content::{ContentInfo, ContentType};
/// use tc_asn1_cms::io::TimeStampedDataWriter;
/// use tc_asn1_cms::tsd::{TimeStampAndCrl, TimeStampTokenEvidence};
///
/// // The output may be a file or a socket; a Vec here
/// let mut writer = Asn1Writer::new(Vec::new());
///
/// let mut stamped = TimeStampedDataWriter::new(&mut writer, &EncodingOptions::CER);
/// stamped.init()?;
/// // always 1 (RFC 5544)
/// stamped.write_version(&1.into())?;
///
/// // content is a stream of its own; hash it as it is written
/// stamped.content()?.write_all(b"contract text")?;
///
/// // write_temporal_evidence ends the content first. The time-stamp token over
/// // the hash is an RFC 3161 SignedData, elided here.
/// let token = ContentInfo::new(ContentType::SIGNED_DATA.oid());
/// let evidence = TimeStampTokenEvidence::new(vec![TimeStampAndCrl::new(token)])?;
/// stamped.write_temporal_evidence(&evidence.into())?;
/// stamped.finish()?;
/// let encoded = writer.into_inner();
/// # Ok::<(), io::Error>(())
/// ```
pub struct TimeStampedDataWriter<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> {
    slot: Slot<A, Asn1OctetWriter<W, A>>,
    rules: &'r EncodingOptions,
    step: Step,
    _write: PhantomData<W>,
}

impl<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> TimeStampedDataWriter<'r, W, A> {
    /// Takes the writer and the rules every field is encoded under; nothing
    /// is written until [`init`](Self::init). Constant time: writes nothing.
    pub fn new(writer: A, rules: &'r EncodingOptions) -> Self {
        Self {
            slot: Slot::Here(writer),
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
        self.writer()?
            .begin(tag::SEQUENCE, Asn1Length::Indefinite)?;
        self.step = Step::Init;
        Ok(())
    }

    /// Writes the `version` field, right after [`init`](Self::init): always
    /// 1 (RFC 5544). Variable time: branches only on the encoding structure.
    pub fn write_version(&mut self, version: &Asn1Integer) -> io::Result<()> {
        if self.step != Step::Init {
            return Err(misuse("write_version right after init"));
        }
        let rules = self.rules;
        version.encode_to_writer(rules, self.writer()?)?;
        self.step = Step::Version;
        Ok(())
    }

    /// Writes the OPTIONAL `dataUri` field, right after
    /// [`write_version`](Self::write_version). Variable time: branches only
    /// on the encoding structure.
    pub fn write_data_uri(&mut self, uri: &Asn1Ia5String) -> io::Result<()> {
        if self.step != Step::Version {
            return Err(misuse("write_data_uri right after write_version"));
        }
        let rules = self.rules;
        uri.encode_to_writer(rules, self.writer()?)?;
        self.step = Step::DataUri;
        Ok(())
    }

    /// Writes the OPTIONAL `metaData` field, after
    /// [`write_version`](Self::write_version) and the optional
    /// [`write_data_uri`](Self::write_data_uri). Variable time: branches only
    /// on the encoding structure.
    pub fn write_meta_data(&mut self, meta_data: &MetaData) -> io::Result<()> {
        if !matches!(self.step, Step::Version | Step::DataUri) {
            return Err(misuse(
                "write_meta_data after write_version or write_data_uri",
            ));
        }
        let rules = self.rules;
        meta_data.encode_to_writer(rules, self.writer()?)?;
        self.step = Step::MetaData;
        Ok(())
    }

    /// The OPTIONAL `content` field as a stream, after
    /// [`write_version`](Self::write_version) and the optional fields
    /// between, written in segments of 1000 octets, valid for BER and CER.
    /// Every call gives the same stream;
    /// [`write_temporal_evidence`](Self::write_temporal_evidence) ends it.
    /// Leaving it uncalled leaves the field absent. Variable time: branches
    /// only on the encoding structure.
    pub fn content(&mut self) -> io::Result<&mut Asn1OctetWriter<W, A>> {
        match self.step {
            Step::Version | Step::DataUri | Step::MetaData => {
                self.slot.open(write_failed, |writer| {
                    let mut octets = Asn1OctetWriter::with_writer(writer);
                    octets.init()?;
                    Ok(octets)
                })?;
                self.step = Step::Content;
            }
            Step::Content => {}
            _ => return Err(misuse("content after write_version")),
        }
        self.slot.child(write_failed)
    }

    /// Writes the `temporalEvidence` field, after
    /// [`write_version`](Self::write_version) and the optional fields
    /// between; the content, if open, is ended first. Variable time: branches
    /// only on the encoding structure.
    pub fn write_temporal_evidence(&mut self, evidence: &Evidence) -> io::Result<()> {
        if !matches!(
            self.step,
            Step::Version | Step::DataUri | Step::MetaData | Step::Content
        ) {
            return Err(misuse("write_temporal_evidence after write_version"));
        }
        self.slot.close(write_failed, "write_temporal_evidence")?;
        let rules = self.rules;
        evidence.encode_to_writer(rules, self.writer()?)?;
        self.step = Step::Evidence;
        Ok(())
    }

    pub(super) fn is_finishable(&self) -> bool {
        self.step == Step::Evidence
    }

    /// Ends the SEQUENCE and gives back the writer, past this value. Called
    /// after [`write_temporal_evidence`](Self::write_temporal_evidence).
    /// Variable time: branches only on the encoding structure.
    pub fn finish(self) -> io::Result<A> {
        if !self.is_finishable() {
            return Err(misuse("finish after write_temporal_evidence"));
        }
        let mut writer = self
            .slot
            .into_held(write_failed, "finish after write_temporal_evidence")?;
        writer.borrow_mut().end()?;
        Ok(writer)
    }

    fn writer(&mut self) -> io::Result<&mut Asn1Writer<W>> {
        Ok(self.slot.here(write_failed)?.borrow_mut())
    }
}

#[cfg(test)]
mod tests {
    use tc_asn1::{Asn1Boolean, Asn1OctetString};

    use super::*;
    use crate::content::{ContentInfo, ContentType};
    use crate::io::testing::decoded;
    use crate::tsd::{TimeStampAndCrl, TimeStampTokenEvidence, TimeStampedData};

    fn evidence() -> Evidence {
        let token = ContentInfo::new(ContentType::SIGNED_DATA.oid());
        TimeStampTokenEvidence::new(vec![TimeStampAndCrl::new(token)])
            .unwrap()
            .into()
    }

    #[test]
    fn the_fields_decode_as_the_time_stamped_data_under_ber_and_cer() {
        let uri = Asn1Ia5String::new("https://example.com/a").unwrap();
        let meta_data = MetaData::new(Asn1Boolean::from(true));
        let content: Vec<u8> = (0..2500u32).map(|i| i as u8).collect();
        let expected = TimeStampedData::new(evidence())
            .with_data_uri(uri.clone())
            .with_meta_data(meta_data.clone())
            .with_content(Asn1OctetString::new(&content));
        for rules in [EncodingOptions::BER, EncodingOptions::CER] {
            let mut writer = Asn1Writer::new(Vec::new());
            let mut stamped = TimeStampedDataWriter::new(&mut writer, &rules);
            stamped.init().unwrap();
            stamped.write_version(&1.into()).unwrap();
            stamped.write_data_uri(&uri).unwrap();
            stamped.write_meta_data(&meta_data).unwrap();
            stamped.content().unwrap().write_all(&content).unwrap();
            stamped.write_temporal_evidence(&evidence()).unwrap();
            stamped.finish().unwrap();

            let encoding = writer.into_inner();
            assert_eq!(&encoding[..2], [0x30, 0x80]);
            assert_eq!(decoded::<TimeStampedData>(&encoding), expected);
        }
    }

    #[test]
    fn the_optional_fields_left_uncalled_are_absent() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut stamped = TimeStampedDataWriter::new(&mut writer, &EncodingOptions::CER);
        stamped.init().unwrap();
        stamped.write_version(&1.into()).unwrap();
        stamped.write_temporal_evidence(&evidence()).unwrap();
        stamped.finish().unwrap();

        let expected = TimeStampedData::new(evidence());
        assert_eq!(decoded::<TimeStampedData>(&writer.into_inner()), expected);
    }

    #[test]
    fn der_is_refused_by_init_with_nothing_written() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut stamped = TimeStampedDataWriter::new(&mut writer, &EncodingOptions::DER);
        assert_eq!(
            stamped.init().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        drop(stamped);
        assert!(writer.into_inner().is_empty());
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut stamped = TimeStampedDataWriter::new(&mut writer, &EncodingOptions::BER);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();
        let meta_data = MetaData::new(Asn1Boolean::from(false));

        stamped.init().unwrap();
        assert_eq!(
            kind(stamped.content().map(drop)),
            io::ErrorKind::InvalidInput
        );
        stamped.write_version(&1.into()).unwrap();
        stamped.write_meta_data(&meta_data).unwrap();
        assert_eq!(
            kind(stamped.write_data_uri(&Asn1Ia5String::new("a").unwrap())),
            io::ErrorKind::InvalidInput
        );
        stamped.content().unwrap();
        assert_eq!(
            kind(stamped.write_meta_data(&meta_data)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(stamped.finish().map(drop)),
            io::ErrorKind::InvalidInput
        );
    }
}
