use std::borrow::BorrowMut;
use std::io::{self, Read};
use std::marker::PhantomData;

use tc_asn1::{Asn1Integer, Asn1Reader, Asn1SetOf, DecodingContext};
use tc_asn1_x500::Attribute;

use super::EncryptedContentInfoReader;
use super::support::{Ahead, Slot, check_sequence, guard_read, misuse, read_failed};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    New,
    Init,
    Version,
    // encryptedContentInfo is open in a child reader
    Info,
    Attrs,
}

/// Reads an `EncryptedData` (RFC 5652 §8) field by field from the reader.
///
/// Every field method is called once, in schema order; an OPTIONAL field
/// gives `None` when absent. `encryptedContentInfo` is a child reader, so
/// encrypted content of any size is read as a stream; DER, CER and BER are
/// all read.
///
/// ```text
/// EncryptedData ::= SEQUENCE {                      -- init
///     version CMSVersion,                           -- read_version
///     encryptedContentInfo EncryptedContentInfo,    -- encrypted_content_info
///     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }
///                                                   -- read_unprotected_attrs
///                                                   -- finish
/// UnprotectedAttributes ::= SET SIZE (1..MAX) OF Attribute
/// ```
///
/// # Examples
///
/// ```
/// use std::io::{self, Read};
/// use tc_asn1::{Asn1OctetString, Asn1Reader, DecodingContext, DecodingOptions};
/// use tc_asn1::{Encode, EncodingOptions};
/// use tc_asn1_cms::content::{ContentType, EncryptedContentInfo, EncryptedData};
/// use tc_asn1_cms::io::EncryptedDataReader;
/// use tc_asn1_x509::alg::AlgorithmIdentifier;
///
/// // The input may be a file or a socket; DER from memory here
/// let encoded = EncryptedData::new(
///     EncryptedContentInfo::new(
///         ContentType::DATA.oid(),
///         AlgorithmIdentifier::new("2.16.840.1.101.3.4.1.42".parse()?),
///     )
///     .with_encrypted_content(Asn1OctetString::new(&[0xC3; 2500])),
/// )
/// .encode_to_vec(&EncodingOptions::DER)?;
///
/// let mut context = DecodingContext::new(DecodingOptions::default());
/// let mut reader = Asn1Reader::new(&encoded[..], DecodingOptions::default());
/// reader.read()?;
///
/// let mut data = EncryptedDataReader::new(&mut reader, &context);
/// data.init()?;
/// let version = data.read_version(&mut context)?;
///
/// // encryptedContentInfo is a stream of its own; decrypt the content as it comes
/// let info = data.encrypted_content_info()?;
/// let content_type = info.read_content_type(&mut context)?;
/// let algorithm = info.read_content_encryption_algorithm(&mut context)?;
/// if let Some(content) = info.encrypted_content()? {
///     let mut ciphertext = Vec::new();
///     content.read_to_end(&mut ciphertext)?;
/// }
///
/// // read_unprotected_attrs ends encryptedContentInfo first
/// let attrs = data.read_unprotected_attrs(&mut context)?;
/// data.finish()?;
/// # Ok::<(), io::Error>(())
/// ```
pub struct EncryptedDataReader<R: Read, A: BorrowMut<Asn1Reader<R>>> {
    slot: Slot<A, EncryptedContentInfoReader<R, A>>,
    ahead: Ahead,
    // Whether DER applies, from the context new was given
    der: bool,
    step: Step,
    _read: PhantomData<R>,
}

impl<R: Read, A: BorrowMut<Asn1Reader<R>>> EncryptedDataReader<R, A> {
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

    /// The `encryptedContentInfo` field as a child reader, right after
    /// [`read_version`](Self::read_version), already
    /// [`init`](EncryptedContentInfoReader::init)ed; every call gives the
    /// same reader. [`read_unprotected_attrs`](Self::read_unprotected_attrs)
    /// ends it. A SEQUENCE that ends first is `UnexpectedEof`; the child's
    /// `init` refusals are its own. Variable time: branches only on the
    /// encoding structure.
    pub fn encrypted_content_info(&mut self) -> io::Result<&mut EncryptedContentInfoReader<R, A>> {
        match self.step {
            Step::Version => {
                let reader = self.slot.here(read_failed)?.borrow_mut();
                let result = self.ahead.take(reader);
                guard_read(&mut self.slot, result)?;
                let der = self.der;
                self.slot.open(read_failed, |reader| {
                    let mut info = EncryptedContentInfoReader::with_der(reader, der);
                    info.init()?;
                    Ok(info)
                })?;
                self.step = Step::Info;
            }
            Step::Info => {}
            _ => return Err(misuse("encrypted_content_info right after read_version")),
        }
        self.slot.child(read_failed)
    }

    /// The `unprotectedAttrs` field, decoded under `context`, once the child
    /// reader from [`encrypted_content_info`](Self::encrypted_content_info)
    /// has read its `contentEncryptionAlgorithm`; the child is ended first,
    /// what is left of its content skipped. `None` when it is absent.
    /// Variable time: branches only on the encoding structure.
    pub fn read_unprotected_attrs(
        &mut self,
        context: &mut DecodingContext,
    ) -> io::Result<Option<Asn1SetOf<Attribute>>> {
        if self.step != Step::Info {
            return Err(misuse(
                "read_unprotected_attrs after encrypted_content_info",
            ));
        }
        self.slot.close(
            read_failed,
            "read_unprotected_attrs once encryptedContentInfo has read its algorithm",
        )?;
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let attrs = self.ahead.field_implicit_opt(reader, &[0xA1], context);
        let attrs = guard_read(&mut self.slot, attrs)?;
        self.step = Step::Attrs;
        Ok(attrs)
    }

    pub(super) fn is_finishable(&self) -> bool {
        self.step == Step::Attrs
    }

    /// Reads the end of the SEQUENCE and gives back the reader, past this
    /// value. Called after
    /// [`read_unprotected_attrs`](Self::read_unprotected_attrs). An element
    /// after the last field is `InvalidData`. Variable time: branches only on
    /// the encoding structure.
    pub fn finish(mut self) -> io::Result<A> {
        if !self.is_finishable() {
            return Err(misuse("finish after read_unprotected_attrs"));
        }
        let reader = self.slot.here(read_failed)?.borrow_mut();
        let result = self.ahead.end(reader);
        guard_read(&mut self.slot, result)?;
        self.slot
            .into_held(read_failed, "finish after read_unprotected_attrs")
    }

    fn reader(&mut self) -> io::Result<&mut Asn1Reader<R>> {
        Ok(self.slot.here(read_failed)?.borrow_mut())
    }
}

#[cfg(test)]
mod tests {
    use tc_asn1::{Asn1Writer, Encode, EncodingOptions};

    use super::*;
    use crate::content::EncryptedData;
    use crate::fixtures::{attribute, encrypted_content};
    use crate::io::EncryptedDataWriter;
    use crate::io::testing::{ber, der, read_encrypted, started, with_null_after, write_encrypted};
    use crate::test_util::{Failure, failure};

    fn value(attrs: bool) -> EncryptedData {
        let value = EncryptedData::new(encrypted_content());
        if attrs {
            value.with_unprotected_attrs(vec![attribute()])
        } else {
            value
        }
    }

    fn read_back(encoding: &[u8], context: &mut DecodingContext) -> io::Result<EncryptedData> {
        let mut reader = started(encoding);
        let mut data = EncryptedDataReader::new(&mut reader, context);
        data.init()?;
        let version = data.read_version(context)?;
        let info = read_encrypted(data.encrypted_content_info()?, context)?;
        let attrs = data.read_unprotected_attrs(context)?;
        data.finish()?;
        let value = EncryptedData::new(info);
        let value = match attrs {
            Some(attrs) => value.with_unprotected_attrs(attrs.members().to_vec()),
            None => value,
        };
        assert_eq!(version, value.version());
        Ok(value)
    }

    fn written(value: &EncryptedData) -> Vec<u8> {
        let mut writer = Asn1Writer::new(Vec::new());
        let mut data = EncryptedDataWriter::new(&mut writer, &EncodingOptions::CER);
        data.init().unwrap();
        data.write_version(&value.version()).unwrap();
        write_encrypted(
            data.encrypted_content_info().unwrap(),
            value.encrypted_content_info(),
        )
        .unwrap();
        if let Some(attrs) = value.unprotected_attrs() {
            data.write_unprotected_attrs(&Asn1SetOf::new(attrs.to_vec()))
                .unwrap();
        }
        data.finish().unwrap();
        writer.into_inner()
    }

    #[test]
    fn a_der_encoding_reads_back_field_by_field_with_or_without_unprotected_attrs() {
        for attrs in [false, true] {
            let encoding = value(attrs).encode_to_vec(&EncodingOptions::DER).unwrap();
            assert_eq!(read_back(&encoding, &mut der()).unwrap(), value(attrs));
        }
    }

    #[test]
    fn a_stream_written_under_cer_reads_back_field_by_field() {
        for attrs in [false, true] {
            let read = read_back(&written(&value(attrs)), &mut ber()).unwrap();
            assert_eq!(read, value(attrs));
        }
    }

    #[test]
    fn read_unprotected_attrs_before_the_child_reads_its_algorithm_keeps_the_reader() {
        let encoding = value(true).encode_to_vec(&EncodingOptions::DER).unwrap();
        let mut context = der();
        let mut reader = started(&encoding);
        let mut data = EncryptedDataReader::new(&mut reader, &context);
        data.init().unwrap();
        data.read_version(&mut context).unwrap();
        data.encrypted_content_info()
            .unwrap()
            .read_content_type(&mut context)
            .unwrap();
        assert_eq!(
            data.read_unprotected_attrs(&mut context)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        data.encrypted_content_info()
            .unwrap()
            .read_content_encryption_algorithm(&mut context)
            .unwrap();
        let attrs = data.read_unprotected_attrs(&mut context).unwrap();
        assert_eq!(attrs.unwrap().members(), [attribute()]);
        data.finish().unwrap();
        assert_eq!(reader.read().unwrap(), None);
    }

    #[test]
    fn an_element_after_the_last_field_is_invalid_data() {
        let encoding = with_null_after(&value(true).encode_to_vec(&EncodingOptions::DER).unwrap());
        assert_eq!(
            failure(read_back(&encoding, &mut ber())),
            Err(Failure::Kind(io::ErrorKind::InvalidData))
        );
    }

    #[test]
    fn calls_out_of_order_are_invalid_input() {
        let encoding = value(false).encode_to_vec(&EncodingOptions::DER).unwrap();
        let mut context = der();
        let mut reader = started(&encoding);
        let mut data = EncryptedDataReader::new(&mut reader, &context);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();

        assert_eq!(
            kind(data.read_version(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        data.init().unwrap();
        assert_eq!(
            kind(data.encrypted_content_info().map(drop)),
            io::ErrorKind::InvalidInput
        );
        data.read_version(&mut context).unwrap();
        assert_eq!(
            kind(data.read_unprotected_attrs(&mut context).map(drop)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(kind(data.finish().map(drop)), io::ErrorKind::InvalidInput);
    }
}
