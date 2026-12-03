use std::borrow::BorrowMut;
use std::io::{self, Write};
use std::marker::PhantomData;

use tc_asn1::{
    Asn1Integer, Asn1Length, Asn1SetOf, Asn1Writer, Encode, EncodingOptions, EncodingType,
    Implicit, tag,
};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::EncapsulatedContentInfoWriter;
use super::support::{Slot, misuse, write_failed};
use crate::content::{CertificateChoices, RevocationInfoChoice};
use crate::signed::SignerInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    Version,
    DigestAlgorithms,
    // encapContentInfo is open in a child writer
    Info,
    Certificates,
    Crls,
    SignerInfos,
}

const CHILD_NOT_DONE: &str =
    "the field after encap_content_info once it has written its content type";

/// Writes a `SignedData` (RFC 5652 §5.1) field by field to the writer.
///
/// The fields are written in schema order; an OPTIONAL one is left out by
/// not calling its method. `encapContentInfo` is a child writer, so content
/// of any size is written as it is digested, and the signers, signed once
/// the digests are known, follow it. The SET OF fields are written whole, so
/// that CER can sort them. The lengths are indefinite: BER or CER, not DER.
/// For DER, encode a [`SignedData`](crate::content::SignedData) instead.
///
/// ```text
/// SignedData ::= SEQUENCE {                         -- init
///     version CMSVersion,                           -- write_version
///     digestAlgorithms DigestAlgorithmIdentifiers,  -- write_digest_algorithms
///     encapContentInfo EncapsulatedContentInfo,     -- encap_content_info
///     certificates [0] IMPLICIT CertificateSet OPTIONAL,
///                                                   -- write_certificates, or left out
///     crls [1] IMPLICIT RevocationInfoChoices OPTIONAL,
///                                                   -- write_crls, or left out
///     signerInfos SignerInfos }                     -- write_signer_infos
///                                                   -- finish
/// DigestAlgorithmIdentifiers ::= SET OF DigestAlgorithmIdentifier
/// SignerInfos ::= SET OF SignerInfo
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Write};
/// use tc_asn1::{Asn1SetOf, Asn1Writer, EncodingOptions};
/// use tc_asn1_cms::content::ContentType;
/// use tc_asn1_cms::io::SignedDataWriter;
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The output may be a file or a socket; a Vec here
/// let mut writer = Asn1Writer::new(Vec::new());
///
/// let mut signed = SignedDataWriter::new(&mut writer, &EncodingOptions::CER);
/// signed.init()?;
/// // 1 for id-data content and signers by issuer and serial number (RFC 5652 §5.1)
/// signed.write_version(&1.into())?;
/// let sha256 = AlgorithmIdentifier::new("2.16.840.1.101.3.4.2.1".parse()?);
/// signed.write_digest_algorithms(&Asn1SetOf::new(vec![sha256]))?;
///
/// // encapContentInfo is a stream of its own; digest the content as it is written
/// let info = signed.encap_content_info()?;
/// info.write_content_type(&ContentType::DATA.oid())?;
/// info.content()?.write_all(b"hello")?;
///
/// // write_signer_infos ends encapContentInfo first; sign with the digests by then
/// signed.write_signer_infos(&Asn1SetOf::new(vec![]))?;
/// signed.finish()?;
/// let encoded = writer.into_inner();
/// # Ok::<(), io::Error>(())
/// ```
pub struct SignedDataWriter<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> {
    slot: Slot<A, EncapsulatedContentInfoWriter<'r, W, A>>,
    rules: &'r EncodingOptions,
    step: Step,
    _write: PhantomData<W>,
}

impl<'r, W: Write, A: BorrowMut<Asn1Writer<W>>> SignedDataWriter<'r, W, A> {
    /// Takes the writer and the rules every field is encoded under, those of
    /// the child writer included; nothing is written until
    /// [`init`](Self::init). Constant time: writes nothing.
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

    /// Writes the `version` field, right after [`init`](Self::init): 1, 3, 4
    /// or 5, as RFC 5652 §5.1 sets it from the other fields. Variable time:
    /// branches only on the encoding structure.
    pub fn write_version(&mut self, version: &Asn1Integer) -> io::Result<()> {
        if self.step != Step::Init {
            return Err(misuse("write_version right after init"));
        }
        let rules = self.rules;
        version.encode_to_writer(rules, self.writer()?)?;
        self.step = Step::Version;
        Ok(())
    }

    /// Writes the `digestAlgorithms` field, right after
    /// [`write_version`](Self::write_version). Variable time: branches only
    /// on the encoding structure.
    pub fn write_digest_algorithms(
        &mut self,
        algorithms: &Asn1SetOf<AlgorithmIdentifier>,
    ) -> io::Result<()> {
        if self.step != Step::Version {
            return Err(misuse("write_digest_algorithms right after write_version"));
        }
        let rules = self.rules;
        algorithms.encode_to_writer(rules, self.writer()?)?;
        self.step = Step::DigestAlgorithms;
        Ok(())
    }

    /// The `encapContentInfo` field as a child writer, right after
    /// [`write_digest_algorithms`](Self::write_digest_algorithms), already
    /// [`init`](EncapsulatedContentInfoWriter::init)ed; every call gives the
    /// same writer. The next field ends it. Variable time: branches only on
    /// the encoding structure.
    pub fn encap_content_info(
        &mut self,
    ) -> io::Result<&mut EncapsulatedContentInfoWriter<'r, W, A>> {
        match self.step {
            Step::DigestAlgorithms => {
                let rules = self.rules;
                self.slot.open(write_failed, |writer| {
                    let mut info = EncapsulatedContentInfoWriter::new(writer, rules);
                    info.init()?;
                    Ok(info)
                })?;
                self.step = Step::Info;
            }
            Step::Info => {}
            _ => {
                return Err(misuse(
                    "encap_content_info right after write_digest_algorithms",
                ));
            }
        }
        self.slot.child(write_failed)
    }

    /// Writes the OPTIONAL `certificates` field, once the child writer from
    /// [`encap_content_info`](Self::encap_content_info) has written its
    /// `eContentType`; the child is ended first. Variable time: branches only
    /// on the encoding structure.
    pub fn write_certificates(
        &mut self,
        certificates: &Asn1SetOf<CertificateChoices>,
    ) -> io::Result<()> {
        if self.step != Step::Info {
            return Err(misuse("write_certificates after encap_content_info"));
        }
        self.slot.close(write_failed, CHILD_NOT_DONE)?;
        let rules = self.rules;
        Implicit::new(&[0xA0], certificates).encode_to_writer(rules, self.writer()?)?;
        self.step = Step::Certificates;
        Ok(())
    }

    /// Writes the OPTIONAL `crls` field, after
    /// [`encap_content_info`](Self::encap_content_info) and the optional
    /// [`write_certificates`](Self::write_certificates); a child still open
    /// is ended first, once it has written its `eContentType`. Variable time:
    /// branches only on the encoding structure.
    pub fn write_crls(&mut self, crls: &Asn1SetOf<RevocationInfoChoice>) -> io::Result<()> {
        if !matches!(self.step, Step::Info | Step::Certificates) {
            return Err(misuse(
                "write_crls after encap_content_info or write_certificates",
            ));
        }
        self.slot.close(write_failed, CHILD_NOT_DONE)?;
        let rules = self.rules;
        Implicit::new(&[0xA1], crls).encode_to_writer(rules, self.writer()?)?;
        self.step = Step::Crls;
        Ok(())
    }

    /// Writes the `signerInfos` field, after
    /// [`encap_content_info`](Self::encap_content_info) and the optional
    /// fields between; a child still open is ended first, once it has written
    /// its `eContentType`. Variable time: branches only on the encoding
    /// structure.
    pub fn write_signer_infos(&mut self, signers: &Asn1SetOf<SignerInfo>) -> io::Result<()> {
        if !matches!(self.step, Step::Info | Step::Certificates | Step::Crls) {
            return Err(misuse("write_signer_infos after encap_content_info"));
        }
        self.slot.close(write_failed, CHILD_NOT_DONE)?;
        let rules = self.rules;
        signers.encode_to_writer(rules, self.writer()?)?;
        self.step = Step::SignerInfos;
        Ok(())
    }

    pub(super) fn is_finishable(&self) -> bool {
        self.step == Step::SignerInfos
    }

    /// Ends the SEQUENCE and gives back the writer, past this value. Called
    /// after [`write_signer_infos`](Self::write_signer_infos). Variable time:
    /// branches only on the encoding structure.
    pub fn finish(self) -> io::Result<A> {
        if !self.is_finishable() {
            return Err(misuse("finish after write_signer_infos"));
        }
        let mut writer = self.slot.into_held(write_failed, CHILD_NOT_DONE)?;
        writer.borrow_mut().end()?;
        Ok(writer)
    }

    fn writer(&mut self) -> io::Result<&mut Asn1Writer<W>> {
        Ok(self.slot.here(write_failed)?.borrow_mut())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::{ContentType, SignedData};
    use crate::fixtures::{by_issuer, crl, other_certificate, sha256};
    use crate::io::testing::{decoded, encap, write_encap};

    #[test]
    fn detached_content_decodes_to_the_same_value_as_der_under_ber_and_cer() {
        let full = SignedData::new(
            vec![sha256()],
            encap(ContentType::DATA.oid(), None),
            vec![by_issuer()],
        )
        .with_certificates(vec![other_certificate()])
        .with_crls(vec![crl().into()]);
        for rules in [EncodingOptions::BER, EncodingOptions::CER] {
            let mut writer = Asn1Writer::new(Vec::new());
            let mut signed = SignedDataWriter::new(&mut writer, &rules);
            signed.init().unwrap();
            signed.write_version(&full.version()).unwrap();
            signed
                .write_digest_algorithms(&Asn1SetOf::new(vec![sha256()]))
                .unwrap();
            let info = signed.encap_content_info().unwrap();
            write_encap(info, &ContentType::DATA.oid(), None).unwrap();
            signed
                .write_certificates(&Asn1SetOf::new(vec![other_certificate()]))
                .unwrap();
            signed
                .write_crls(&Asn1SetOf::new(vec![crl().into()]))
                .unwrap();
            signed
                .write_signer_infos(&Asn1SetOf::new(vec![by_issuer()]))
                .unwrap();
            signed.finish().unwrap();

            let encoding = writer.into_inner();
            assert_eq!(&encoding[..2], [0x30, 0x80]);
            assert_eq!(decoded::<SignedData>(&encoding), full);
        }
    }

    #[test]
    fn write_signer_infos_ends_the_child_when_no_optional_field_comes_between() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut signed = SignedDataWriter::new(&mut writer, &EncodingOptions::CER);
        let signers = Asn1SetOf::new(vec![by_issuer()]);
        signed.init().unwrap();
        signed.write_version(&1.into()).unwrap();
        signed
            .write_digest_algorithms(&Asn1SetOf::new(vec![sha256()]))
            .unwrap();
        signed.encap_content_info().unwrap();
        assert_eq!(
            signed.write_signer_infos(&signers).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let info = signed.encap_content_info().unwrap();
        write_encap(info, &ContentType::DATA.oid(), Some(b"hello")).unwrap();
        signed.write_signer_infos(&signers).unwrap();
        signed.finish().unwrap();

        let value = decoded::<SignedData>(&writer.into_inner());
        assert_eq!(value.certificates(), None);
        assert_eq!(value.signer_infos(), [by_issuer()]);
        let content = value.encap_content_info().content().unwrap();
        assert_eq!(content.as_ref().tag(), [0x24]);
    }

    #[test]
    fn der_is_refused_by_init_with_nothing_written() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut signed = SignedDataWriter::new(&mut writer, &EncodingOptions::DER);
        assert_eq!(
            signed.init().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        drop(signed);
        assert!(writer.into_inner().is_empty());
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut signed = SignedDataWriter::new(&mut writer, &EncodingOptions::BER);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        signed.init().unwrap();
        assert_eq!(
            kind(signed.write_digest_algorithms(&Asn1SetOf::new(vec![sha256()]))),
            io::ErrorKind::InvalidInput
        );
        signed.write_version(&1.into()).unwrap();
        signed
            .write_digest_algorithms(&Asn1SetOf::new(vec![sha256()]))
            .unwrap();
        let info = signed.encap_content_info().unwrap();
        info.write_content_type(&ContentType::DATA.oid()).unwrap();
        signed
            .write_crls(&Asn1SetOf::new(vec![crl().into()]))
            .unwrap();
        assert_eq!(
            kind(signed.write_certificates(&Asn1SetOf::new(vec![other_certificate()]))),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(kind(signed.finish().map(drop)), io::ErrorKind::InvalidInput);
    }
}
