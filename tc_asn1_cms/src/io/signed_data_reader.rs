use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;

use tc_asn1::{Asn1Integer, Asn1Reader, Asn1SetOf, DecodingContext};
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::EncapsulatedContentInfoReader;
use super::support::{Ahead, Slot, check_sequence, guard_read, misuse, read_failed};
use crate::content::{CertificateChoices, RevocationInfoChoice};
use crate::signed::SignerInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    Version,
    DigestAlgorithms,
    // encapContentInfo is open in a child reader
    Info,
    Certificates,
    Crls,
    SignerInfos,
}

/// Reads a `SignedData` (RFC 5652 §5.1) field by field from the reader.
///
/// Every field method is called once, in schema order; an OPTIONAL field
/// gives `None` when absent. `encapContentInfo` is a child reader, so content
/// of any size is read as a stream and can be digested as it comes, with the
/// algorithms `digestAlgorithms` names ahead of it; DER, CER and BER are all
/// read. The SET OF fields are read whole: under DER their order is checked.
///
/// ```text
/// SignedData ::= SEQUENCE {                         -- init
///     version CMSVersion,                           -- read_version
///     digestAlgorithms DigestAlgorithmIdentifiers,  -- read_digest_algorithms
///     encapContentInfo EncapsulatedContentInfo,     -- encap_content_info
///     certificates [0] IMPLICIT CertificateSet OPTIONAL,
///                                                   -- read_certificates
///     crls [1] IMPLICIT RevocationInfoChoices OPTIONAL,
///                                                   -- read_crls
///     signerInfos SignerInfos }                     -- read_signer_infos
///                                                   -- finish
/// DigestAlgorithmIdentifiers ::= SET OF DigestAlgorithmIdentifier
/// SignerInfos ::= SET OF SignerInfo
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Read};
/// use tc_asn1::{Asn1Any, Asn1Reader, DecodingContext, DecodingOptions};
/// use tc_asn1::{Encode, EncodingOptions, tag};
/// use tc_asn1_cms::content::{ContentInfo, ContentType, SignedData};
/// use tc_asn1_cms::io::SignedDataReader;
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The input may be a file or a socket; DER from memory here, without signers
/// let encoded = SignedData::new(
///     vec![AlgorithmIdentifier::new("2.16.840.1.101.3.4.2.1".parse()?)],
///     ContentInfo::new(ContentType::DATA.oid())
///         .with_content(Asn1Any::primitive(tag::OCTET_STRING, b"hello")),
///     vec![],
/// )
/// .encode_to_vec(&EncodingOptions::DER)?;
///
/// let mut context = DecodingContext::new(DecodingOptions::default());
/// let mut reader = Asn1Reader::new(&encoded[..], DecodingOptions::default());
/// reader.read()?;
///
/// let mut signed = SignedDataReader::new(&mut reader, &context);
/// signed.init()?;
/// let version = signed.read_version(&mut context)?;
/// // The digests to compute over the content as it comes
/// let digest_algorithms = signed.read_digest_algorithms(&mut context)?;
///
/// // encapContentInfo is a stream of its own
/// let info = signed.encap_content_info()?;
/// let content_type = info.read_content_type(&mut context)?;
/// if let Some(content) = info.content()? {
///     let mut octets = Vec::new();
///     content.read_to_end(&mut octets)?;
/// }
///
/// // read_certificates ends encapContentInfo first
/// let certificates = signed.read_certificates(&mut context)?;
/// let crls = signed.read_crls(&mut context)?;
/// // Check each signature against the digests
/// let signers = signed.read_signer_infos(&mut context)?;
/// signed.finish()?;
/// # Ok::<(), io::Error>(())
/// ```
pub struct SignedDataReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    slot: Slot<A, EncapsulatedContentInfoReader<R, A>>,
    ahead: Ahead,
    // Whether DER applies, from the context new was given
    der: bool,
    step: Step,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> SignedDataReader<R, A> {
    /// Takes the reader, and from `context` whether DER applies; the fields
    /// take the context again, and so do those of the child reader. Nothing
    /// is read until [`init`](Self::init). Constant time: reads nothing.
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

    /// The `digestAlgorithms` field, decoded whole under `context`, right
    /// after [`read_version`](Self::read_version). A SEQUENCE that ends first
    /// is `UnexpectedEof`. Variable time: branches only on the encoding
    /// structure.
    pub fn read_digest_algorithms(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Asn1SetOf<AlgorithmIdentifier>> {
        if self.step != Step::Version {
            return Err(misuse("read_digest_algorithms right after read_version"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let algorithms = self.ahead.field(reader, context);
        let algorithms = guard_read(&mut self.slot, algorithms)?;
        self.step = Step::DigestAlgorithms;
        Ok(algorithms)
    }

    /// The `encapContentInfo` field as a child reader, right after
    /// [`read_digest_algorithms`](Self::read_digest_algorithms), already
    /// [`init`](EncapsulatedContentInfoReader::init)ed; every call gives the
    /// same reader. [`read_certificates`](Self::read_certificates) ends it. A
    /// SEQUENCE that ends first is `UnexpectedEof`; the child's `init`
    /// refusals are its own. Variable time: branches only on the encoding
    /// structure.
    pub fn encap_content_info(&mut self) -> io::Result<&mut EncapsulatedContentInfoReader<R, A>> {
        match self.step {
            Step::DigestAlgorithms => {
                let reader = self.slot.here(read_failed)?.borrow_mut();
                let result = self.ahead.take(reader);
                guard_read(&mut self.slot, result)?;
                let der = self.der;
                self.slot.open(read_failed, |reader| {
                    let mut info = EncapsulatedContentInfoReader::with_der(reader, der);
                    info.init()?;
                    Ok(info)
                })?;
                self.step = Step::Info;
            }
            Step::Info => {}
            _ => {
                return Err(misuse(
                    "encap_content_info right after read_digest_algorithms",
                ));
            }
        }
        self.slot.child(read_failed)
    }

    /// The `certificates` field, decoded whole under `context`, once the
    /// child reader from [`encap_content_info`](Self::encap_content_info) has
    /// read its `eContentType`; the child is ended first, what is left of its
    /// content skipped. `None` when it is absent. Variable time: branches
    /// only on the encoding structure.
    pub fn read_certificates(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Option<Asn1SetOf<CertificateChoices>>> {
        if self.step != Step::Info {
            return Err(misuse("read_certificates after encap_content_info"));
        }
        self.slot.close(
            read_failed,
            "read_certificates once encapContentInfo has read its content type",
        )?;
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let certificates = self.ahead.field_implicit_opt(reader, &[0xA0], context);
        let certificates = guard_read(&mut self.slot, certificates)?;
        self.step = Step::Certificates;
        Ok(certificates)
    }

    /// The `crls` field, decoded whole under `context`, right after
    /// [`read_certificates`](Self::read_certificates). `None` when it is
    /// absent. Variable time: branches only on the encoding structure.
    pub fn read_crls(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Option<Asn1SetOf<RevocationInfoChoice>>> {
        if self.step != Step::Certificates {
            return Err(misuse("read_crls right after read_certificates"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let crls = self.ahead.field_implicit_opt(reader, &[0xA1], context);
        let crls = guard_read(&mut self.slot, crls)?;
        self.step = Step::Crls;
        Ok(crls)
    }

    /// The `signerInfos` field, decoded whole under `context`, right after
    /// [`read_crls`](Self::read_crls). A SEQUENCE that ends first is
    /// `UnexpectedEof`. Variable time: branches only on the encoding
    /// structure.
    pub fn read_signer_infos(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Asn1SetOf<SignerInfo>> {
        if self.step != Step::Crls {
            return Err(misuse("read_signer_infos right after read_crls"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let signers = self.ahead.field(reader, context);
        let signers = guard_read(&mut self.slot, signers)?;
        self.step = Step::SignerInfos;
        Ok(signers)
    }

    pub(super) fn is_finishable(&self) -> bool {
        self.step == Step::SignerInfos
    }

    /// Reads the end of the SEQUENCE and gives back the reader, past this
    /// value. Called after [`read_signer_infos`](Self::read_signer_infos).
    /// An element after the last field is `InvalidData`. Variable time:
    /// branches only on the encoding structure.
    pub fn finish(mut self) -> io::Result<A> {
        if !self.is_finishable() {
            return Err(misuse("finish after read_signer_infos"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let result = self.ahead.end(reader);
        guard_read(&mut self.slot, result)?;
        self.slot
            .into_held(read_failed, "finish after read_signer_infos")
    }

    fn reader(&mut self) -> io::Result<&mut Asn1Reader<R>> {
        Ok(self.slot.here(read_failed)?.borrow_mut())
    }
}

#[cfg(test)]
mod tests {
    use tc_asn1::{Asn1Writer, Encode, EncodingOptions};

    use super::*;
    use crate::content::{ContentType, SignedData};
    use crate::fixtures::{by_issuer, crl, other_certificate, sha256};
    use crate::io::SignedDataWriter;
    use crate::io::testing::{ber, der, encap, read_encap, started, with_null_after, write_encap};
    use crate::test_util::{Failure, failure};

    // With certificates and CRLs when `full`, without otherwise
    fn value(full: bool, content: Option<&[u8]>) -> SignedData {
        let info = encap(ContentType::DATA.oid(), content);
        let value = SignedData::new(vec![sha256()], info, vec![by_issuer()]);
        if full {
            value
                .with_certificates(vec![other_certificate()])
                .with_crls(vec![crl().into()])
        } else {
            value
        }
    }

    fn read_back(encoding: &[u8], context: &mut DecodingContext) -> io::Result<SignedData> {
        let mut reader = started(encoding);
        let mut signed = SignedDataReader::new(&mut reader, context);
        signed.init()?;
        let version = signed.read_version(context)?;
        let digest_algorithms = signed.read_digest_algorithms(context)?;
        let info = read_encap(signed.encap_content_info()?, context)?;
        let certificates = signed.read_certificates(context)?;
        let crls = signed.read_crls(context)?;
        let signers = signed.read_signer_infos(context)?;
        signed.finish()?;
        let mut value = SignedData::new(
            digest_algorithms.members().to_vec(),
            info,
            signers.members().to_vec(),
        );
        if let Some(certificates) = certificates {
            value = value.with_certificates(certificates.members().to_vec());
        }
        if let Some(crls) = crls {
            value = value.with_crls(crls.members().to_vec());
        }
        assert_eq!(version, value.version());
        Ok(value)
    }

    fn written(value: &SignedData, content: Option<&[u8]>) -> Vec<u8> {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut signed = SignedDataWriter::new(&mut writer, &EncodingOptions::CER);
        signed.init().unwrap();
        signed.write_version(&value.version()).unwrap();
        signed
            .write_digest_algorithms(&Asn1SetOf::new(value.digest_algorithms().to_vec()))
            .unwrap();
        let info = signed.encap_content_info().unwrap();
        write_encap(info, value.encap_content_info().content_type(), content).unwrap();
        if let Some(certificates) = value.certificates() {
            signed
                .write_certificates(&Asn1SetOf::new(certificates.to_vec()))
                .unwrap();
        }
        if let Some(crls) = value.crls() {
            signed.write_crls(&Asn1SetOf::new(crls.to_vec())).unwrap();
        }
        signed
            .write_signer_infos(&Asn1SetOf::new(value.signer_infos().to_vec()))
            .unwrap();
        signed.finish().unwrap();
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
                let encoding = written(&value(full, content), content);
                let read = read_back(&encoding, &mut ber()).unwrap();
                assert_eq!(read, value(full, content));
            }
        }
    }

    #[test]
    fn read_certificates_before_the_child_reads_its_content_type_keeps_the_reader() {
        let encoding = value(true, Some(&[0xC3; 300]))
            .encode_to_vec(&EncodingOptions::DER)
            .unwrap();
        let mut context = der();
        let mut reader = started(&encoding);
        let mut signed = SignedDataReader::new(&mut reader, &context);
        signed.init().unwrap();
        signed.read_version(&mut context).unwrap();
        signed.read_digest_algorithms(&mut context).unwrap();
        signed.encap_content_info().unwrap();
        assert_eq!(
            signed.read_certificates(&mut context).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let info = signed.encap_content_info().unwrap();
        info.read_content_type(&mut context).unwrap();
        info.content()
            .unwrap()
            .unwrap()
            .read_exact(&mut [0u8; 10])
            .unwrap();
        let certificates = signed.read_certificates(&mut context).unwrap();
        assert_eq!(certificates.unwrap().members(), [other_certificate()]);
        signed.read_crls(&mut context).unwrap();
        let signers = signed.read_signer_infos(&mut context).unwrap();
        assert_eq!(signers.members(), [by_issuer()]);
        signed.finish().unwrap();
        assert_eq!(reader.read().unwrap(), None);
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
        let mut signed = SignedDataReader::new(&mut reader, &context);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        signed.init().unwrap();
        assert_eq!(
            kind(signed.read_digest_algorithms(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        signed.read_version(&mut context).unwrap();
        assert_eq!(
            kind(signed.encap_content_info().map(drop)),
            io::ErrorKind::InvalidInput
        );
        signed.read_digest_algorithms(&mut context).unwrap();
        signed
            .encap_content_info()
            .unwrap()
            .read_content_type(&mut context)
            .unwrap();
        assert_eq!(
            kind(signed.read_crls(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(kind(signed.finish().map(drop)), io::ErrorKind::InvalidInput);
    }
}
