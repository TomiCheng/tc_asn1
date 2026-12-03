use std::error::Error;
use std::fmt::Debug;
use std::io::{self, Read, Write};

use tc_asn1::{
    Asn1Any, Asn1Ia5String, Asn1Object, Asn1OctetString, Asn1Oid, Asn1Reader, Asn1SetOf,
    Asn1Writer, Decode, DecodingContext, DecodingOptions, Encode, EncodingOptions,
};
use tc_asn1_cms::content::{
    AuthEnvelopedData, AuthenticatedData, CompressedData, ContentInfo, ContentType, DigestedData,
    EncryptedContentInfo, EncryptedData, EnvelopedData, OriginatorInfo,
};
use tc_asn1_cms::io::{
    ContentInfoReader, ContentInfoWriter, EncapsulatedContentInfoReader,
    EncapsulatedContentInfoWriter, EncryptedContentInfoReader, EncryptedContentInfoWriter,
};
use tc_asn1_cms::recipient::{KeyTransRecipientInfo, RecipientInfo};
use tc_asn1_cms::signed::IssuerAndSerialNumber;
use tc_asn1_cms::tsd::{
    Evidence, MetaData, TimeStampAndCrl, TimeStampTokenEvidence, TimeStampedData,
};
use tc_asn1_x500::{Attribute, AttributeValue};
use tc_asn1_x509::alg::AlgorithmIdentifier;

type In<'a> = ContentInfoReader<&'a [u8], Asn1Reader<&'a [u8]>>;
type Out<'r> = ContentInfoWriter<'r, Vec<u8>, Asn1Writer<Vec<u8>>>;
type Result<T> = std::result::Result<T, Box<dyn Error>>;

// Test data

fn alg(dotted: &str) -> AlgorithmIdentifier {
    AlgorithmIdentifier::new(dotted.parse().unwrap())
}

fn attrs(tag: u8) -> Vec<Attribute> {
    let value = AttributeValue::from(Asn1Object::OctetString(Asn1OctetString::new(&[tag])));
    vec![Attribute::new("1.2.3.4".parse::<Asn1Oid>().unwrap(), vec![value]).unwrap()]
}

fn recipient(serial: i64) -> RecipientInfo {
    KeyTransRecipientInfo::new(
        IssuerAndSerialNumber::new("CN=Recipient".parse().unwrap(), serial.into()).into(),
        alg("1.2.840.113549.1.1.7"),
        Asn1OctetString::new(&[0x77; 32]),
    )
    .into()
}

fn data(content: &[u8]) -> ContentInfo {
    ContentInfo::new(ContentType::DATA.oid()).with_content(Asn1Any::primitive(&[0x04], content))
}

fn encrypted(content: Option<&[u8]>) -> EncryptedContentInfo {
    let info = EncryptedContentInfo::new(ContentType::DATA.oid(), alg("2.16.840.1.101.3.4.1.42"));
    match content {
        Some(content) => info.with_encrypted_content(Asn1OctetString::new(content)),
        None => info,
    }
}

fn evidence() -> Evidence {
    let token = TimeStampAndCrl::new(ContentInfo::new(ContentType::SIGNED_DATA.oid()));
    TimeStampTokenEvidence::new(vec![token]).unwrap().into()
}

fn present<T>(value: Option<T>) -> io::Result<T> {
    value.ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
}

fn set<T: Clone>(members: &[T]) -> Asn1SetOf<T> {
    Asn1SetOf::new(members.to_vec())
}

fn members<T: Clone>(set: Option<Asn1SetOf<T>>) -> Option<Vec<T>> {
    set.map(|set| set.members().to_vec())
}

// The child structures shared by several types

fn write_encap(
    encap: &mut EncapsulatedContentInfoWriter<'_, Vec<u8>, Asn1Writer<Vec<u8>>>,
    info: &ContentInfo,
) -> io::Result<()> {
    encap.write_content_type(info.content_type())?;
    if let Some(content) = info.content() {
        encap.content()?.write_all(content.as_ref().value())?;
    }
    Ok(())
}

fn read_encap<'a>(
    encap: &mut EncapsulatedContentInfoReader<&'a [u8], Asn1Reader<&'a [u8]>>,
    context: &mut DecodingContext,
) -> io::Result<ContentInfo> {
    let mut info = ContentInfo::new(encap.read_content_type(context)?);
    if let Some(octets) = encap.content()? {
        let mut content = Vec::new();
        octets.read_to_end(&mut content)?;
        info = info.with_content(Asn1Any::primitive(&[0x04], &content));
    }
    Ok(info)
}

fn write_encrypted(
    encrypted: &mut EncryptedContentInfoWriter<'_, Vec<u8>, Asn1Writer<Vec<u8>>>,
    info: &EncryptedContentInfo,
) -> io::Result<()> {
    encrypted.write_content_type(info.content_type())?;
    encrypted.write_content_encryption_algorithm(info.content_encryption_algorithm())?;
    if let Some(content) = info.encrypted_content() {
        encrypted
            .encrypted_content()?
            .write_all(content.as_bytes())?;
    }
    Ok(())
}

fn read_encrypted<'a>(
    encrypted: &mut EncryptedContentInfoReader<&'a [u8], Asn1Reader<&'a [u8]>>,
    context: &mut DecodingContext,
) -> io::Result<EncryptedContentInfo> {
    let content_type = encrypted.read_content_type(context)?;
    let algorithm = encrypted.read_content_encryption_algorithm(context)?;
    let mut info = EncryptedContentInfo::new(content_type, algorithm);
    if let Some(octets) = encrypted.encrypted_content()? {
        let mut content = Vec::new();
        octets.read_to_end(&mut content)?;
        info = info.with_encrypted_content(Asn1OctetString::new(&content));
    }
    Ok(info)
}

// The outer ContentInfo, and the comparison

fn stream_write<V>(
    content_type: &Asn1Oid,
    value: &V,
    write: fn(&mut Out<'_>, &V) -> io::Result<()>,
) -> io::Result<Vec<u8>> {
    let rules = EncodingOptions::BER;
    let mut info = ContentInfoWriter::new(Asn1Writer::new(Vec::new()), &rules);
    info.init()?;
    info.write_content_type(content_type)?;
    write(&mut info, value)?;
    Ok(info.finish()?.into_inner())
}

fn stream_read<V>(
    encoding: &[u8],
    read: fn(&mut In<'_>, &mut DecodingContext) -> io::Result<V>,
) -> io::Result<(Asn1Oid, V)> {
    let mut context = DecodingContext::new(DecodingOptions::default());
    let mut reader = Asn1Reader::new(encoding, DecodingOptions::default());
    reader.read()?;
    let mut info = ContentInfoReader::new(reader, &context);
    info.init()?;
    let content_type = info.read_content_type(&mut context)?;
    let value = read(&mut info, &mut context)?;
    info.finish()?;
    Ok((content_type, value))
}

fn wrap<V: Encode>(content_type: &Asn1Oid, value: &V, rules: &EncodingOptions) -> Result<Vec<u8>> {
    let options = DecodingOptions::default();
    let inner = Asn1Any::decode(&value.encode_to_vec(rules)?, &options)?.1;
    Ok(ContentInfo::new(content_type.clone())
        .with_content(inner)
        .encode_to_vec(rules)?)
}

// Three encodings must read back the same through the stream: the one the stream
// wrote, DER, and the streamed one decoded whole and encoded again as BER. The
// eContent decoded whole is the Asn1Any as it was, segmented or not, so it is
// not compared directly
fn assert_round_trip<V: Decode + Encode + PartialEq + Debug>(
    content_type: Asn1Oid,
    value: &V,
    write: fn(&mut Out<'_>, &V) -> io::Result<()>,
    read: fn(&mut In<'_>, &mut DecodingContext) -> io::Result<V>,
) -> Result<()> {
    let options = DecodingOptions::default();
    let streamed = stream_write(&content_type, value, write)?;
    let (_, info) = ContentInfo::decode(&streamed, &options)?;
    assert_eq!(info.content_type(), &content_type);
    let (_, decoded) = V::decode(info.content().unwrap().raw(), &options)?;
    let redecoded = wrap(&content_type, &decoded, &EncodingOptions::BER)?;

    let der = wrap(&content_type, value, &EncodingOptions::DER)?;
    for encoding in [&streamed, &der, &redecoded] {
        let (read_type, read_value) = stream_read(encoding, read)?;
        assert_eq!(read_type, content_type);
        assert_eq!(&read_value, value);
    }
    Ok(())
}

// EnvelopedData

fn write_enveloped(info: &mut Out<'_>, value: &EnvelopedData) -> io::Result<()> {
    let enveloped = info.content_enveloped_data()?;
    enveloped.write_version(&value.version())?;
    if let Some(originator) = value.originator_info() {
        enveloped.write_originator_info(originator)?;
    }
    enveloped.write_recipient_infos(&set(value.recipient_infos()))?;
    write_encrypted(
        enveloped.encrypted_content_info()?,
        value.encrypted_content_info(),
    )?;
    if let Some(attrs) = value.unprotected_attrs() {
        enveloped.write_unprotected_attrs(&set(attrs))?;
    }
    Ok(())
}

fn read_enveloped(info: &mut In<'_>, context: &mut DecodingContext) -> io::Result<EnvelopedData> {
    let enveloped = present(info.content_enveloped_data()?)?;
    enveloped.read_version(context)?;
    let originator = enveloped.read_originator_info(context)?;
    let recipients = enveloped.read_recipient_infos(context)?;
    let encrypted = read_encrypted(enveloped.encrypted_content_info()?, context)?;
    let attrs = members(enveloped.read_unprotected_attrs(context)?);
    let mut value = EnvelopedData::new(recipients.members().to_vec(), encrypted);
    if let Some(originator) = originator {
        value = value.with_originator_info(originator);
    }
    if let Some(attrs) = attrs {
        value = value.with_unprotected_attrs(attrs);
    }
    Ok(value)
}

#[test]
fn enveloped_data_with_every_field_round_trips_through_the_stream() -> Result<()> {
    let value = EnvelopedData::new(
        vec![recipient(2), recipient(3)],
        encrypted(Some(&[0xc1; 3000])),
    )
    .with_originator_info(OriginatorInfo::new())
    .with_unprotected_attrs(attrs(1));
    assert_round_trip(
        ContentType::ENVELOPED_DATA.oid(),
        &value,
        write_enveloped,
        read_enveloped,
    )
}

#[test]
fn enveloped_data_without_optional_fields_round_trips_through_the_stream() -> Result<()> {
    let value = EnvelopedData::new(vec![recipient(2)], encrypted(None));
    assert_round_trip(
        ContentType::ENVELOPED_DATA.oid(),
        &value,
        write_enveloped,
        read_enveloped,
    )
}

#[test]
fn enveloped_data_refuses_the_encrypted_content_before_the_recipients() -> Result<()> {
    let rules = EncodingOptions::BER;
    let mut info = ContentInfoWriter::new(Asn1Writer::new(Vec::new()), &rules);
    info.init()?;
    info.write_content_type(&ContentType::ENVELOPED_DATA.oid())?;
    let enveloped = info.content_enveloped_data()?;
    enveloped.write_version(&0.into())?;
    let error = enveloped.encrypted_content_info().err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    Ok(())
}

// AuthEnvelopedData

fn write_auth_enveloped(info: &mut Out<'_>, value: &AuthEnvelopedData) -> io::Result<()> {
    let enveloped = info.content_auth_enveloped_data()?;
    enveloped.write_version(&value.version())?;
    if let Some(originator) = value.originator_info() {
        enveloped.write_originator_info(originator)?;
    }
    enveloped.write_recipient_infos(&set(value.recipient_infos()))?;
    write_encrypted(
        enveloped.auth_encrypted_content_info()?,
        value.auth_encrypted_content_info(),
    )?;
    if let Some(attrs) = value.auth_attrs() {
        enveloped.write_auth_attrs(&set(attrs))?;
    }
    enveloped.write_mac(value.mac())?;
    if let Some(attrs) = value.unauth_attrs() {
        enveloped.write_unauth_attrs(&set(attrs))?;
    }
    Ok(())
}

fn read_auth_enveloped(
    info: &mut In<'_>,
    context: &mut DecodingContext,
) -> io::Result<AuthEnvelopedData> {
    let enveloped = present(info.content_auth_enveloped_data()?)?;
    enveloped.read_version(context)?;
    let originator = enveloped.read_originator_info(context)?;
    let recipients = enveloped.read_recipient_infos(context)?;
    let encrypted = read_encrypted(enveloped.auth_encrypted_content_info()?, context)?;
    let auth_attrs = members(enveloped.read_auth_attrs(context)?);
    let mac = enveloped.read_mac(context)?;
    let unauth_attrs = members(enveloped.read_unauth_attrs(context)?);
    let mut value = AuthEnvelopedData::new(recipients.members().to_vec(), encrypted, mac);
    if let Some(originator) = originator {
        value = value.with_originator_info(originator);
    }
    if let Some(attrs) = auth_attrs {
        value = value.with_auth_attrs(attrs);
    }
    if let Some(attrs) = unauth_attrs {
        value = value.with_unauth_attrs(attrs);
    }
    Ok(value)
}

#[test]
fn auth_enveloped_data_with_every_field_round_trips_through_the_stream() -> Result<()> {
    let value = AuthEnvelopedData::new(
        vec![recipient(2)],
        encrypted(Some(&[0xc2; 1500])),
        Asn1OctetString::new(&[0xa5; 16]),
    )
    .with_originator_info(OriginatorInfo::new())
    .with_auth_attrs(attrs(1))
    .with_unauth_attrs(attrs(2));
    assert_round_trip(
        ContentType::AUTH_ENVELOPED_DATA.oid(),
        &value,
        write_auth_enveloped,
        read_auth_enveloped,
    )
}

#[test]
fn auth_enveloped_data_without_optional_fields_round_trips_through_the_stream() -> Result<()> {
    let value = AuthEnvelopedData::new(
        vec![recipient(2)],
        encrypted(Some(b"x")),
        Asn1OctetString::new(&[0xa5; 16]),
    );
    assert_round_trip(
        ContentType::AUTH_ENVELOPED_DATA.oid(),
        &value,
        write_auth_enveloped,
        read_auth_enveloped,
    )
}

// AuthenticatedData

fn write_authenticated(info: &mut Out<'_>, value: &AuthenticatedData) -> io::Result<()> {
    let authenticated = info.content_authenticated_data()?;
    authenticated.write_version(&value.version())?;
    if let Some(originator) = value.originator_info() {
        authenticated.write_originator_info(originator)?;
    }
    authenticated.write_recipient_infos(&set(value.recipient_infos()))?;
    authenticated.write_mac_algorithm(value.mac_algorithm())?;
    if let Some(algorithm) = value.digest_algorithm() {
        authenticated.write_digest_algorithm(algorithm)?;
    }
    write_encap(
        authenticated.encap_content_info()?,
        value.encap_content_info(),
    )?;
    if let Some(attrs) = value.auth_attrs() {
        authenticated.write_auth_attrs(&set(attrs))?;
    }
    authenticated.write_mac(value.mac())?;
    if let Some(attrs) = value.unauth_attrs() {
        authenticated.write_unauth_attrs(&set(attrs))?;
    }
    Ok(())
}

fn read_authenticated(
    info: &mut In<'_>,
    context: &mut DecodingContext,
) -> io::Result<AuthenticatedData> {
    let authenticated = present(info.content_authenticated_data()?)?;
    authenticated.read_version(context)?;
    let originator = authenticated.read_originator_info(context)?;
    let recipients = authenticated.read_recipient_infos(context)?;
    let mac_algorithm = authenticated.read_mac_algorithm(context)?;
    let digest_algorithm = authenticated.read_digest_algorithm(context)?;
    let encap = read_encap(authenticated.encap_content_info()?, context)?;
    let auth_attrs = members(authenticated.read_auth_attrs(context)?);
    let mac = authenticated.read_mac(context)?;
    let unauth_attrs = members(authenticated.read_unauth_attrs(context)?);
    let mut value =
        AuthenticatedData::new(recipients.members().to_vec(), mac_algorithm, encap, mac);
    if let Some(originator) = originator {
        value = value.with_originator_info(originator);
    }
    if let Some(algorithm) = digest_algorithm {
        value = value.with_digest_algorithm(algorithm);
    }
    if let Some(attrs) = auth_attrs {
        value = value.with_auth_attrs(attrs);
    }
    if let Some(attrs) = unauth_attrs {
        value = value.with_unauth_attrs(attrs);
    }
    Ok(value)
}

#[test]
fn authenticated_data_with_every_field_round_trips_through_the_stream() -> Result<()> {
    let value = AuthenticatedData::new(
        vec![recipient(2), recipient(3)],
        alg("1.2.840.113549.2.9"),
        data(&[0x5a; 2500]),
        Asn1OctetString::new(&[0xa5; 32]),
    )
    .with_originator_info(OriginatorInfo::new())
    .with_digest_algorithm(alg("2.16.840.1.101.3.4.2.1"))
    .with_auth_attrs(attrs(1))
    .with_unauth_attrs(attrs(2));
    assert_round_trip(
        ContentType::AUTHENTICATED_DATA.oid(),
        &value,
        write_authenticated,
        read_authenticated,
    )
}

#[test]
fn authenticated_data_without_optional_fields_round_trips_through_the_stream() -> Result<()> {
    let value = AuthenticatedData::new(
        vec![recipient(2)],
        alg("1.2.840.113549.2.9"),
        ContentInfo::new(ContentType::DATA.oid()),
        Asn1OctetString::new(&[0xa5; 32]),
    );
    assert_round_trip(
        ContentType::AUTHENTICATED_DATA.oid(),
        &value,
        write_authenticated,
        read_authenticated,
    )
}

// CompressedData

fn write_compressed(info: &mut Out<'_>, value: &CompressedData) -> io::Result<()> {
    let compressed = info.content_compressed_data()?;
    compressed.write_version(&value.version())?;
    compressed.write_compression_algorithm(value.compression_algorithm())?;
    write_encap(compressed.encap_content_info()?, value.encap_content_info())
}

fn read_compressed(info: &mut In<'_>, context: &mut DecodingContext) -> io::Result<CompressedData> {
    let compressed = present(info.content_compressed_data()?)?;
    compressed.read_version(context)?;
    let algorithm = compressed.read_compression_algorithm(context)?;
    let encap = read_encap(compressed.encap_content_info()?, context)?;
    Ok(CompressedData::new(algorithm, encap))
}

#[test]
fn compressed_data_round_trips_through_the_stream() -> Result<()> {
    let value = CompressedData::new(alg("1.2.840.113549.1.9.16.3.8"), data(&[0x78; 1200]));
    assert_round_trip(
        ContentType::COMPRESSED_DATA.oid(),
        &value,
        write_compressed,
        read_compressed,
    )
}

// DigestedData

fn write_digested(info: &mut Out<'_>, value: &DigestedData) -> io::Result<()> {
    let digested = info.content_digested_data()?;
    digested.write_version(&value.version())?;
    digested.write_digest_algorithm(value.digest_algorithm())?;
    write_encap(digested.encap_content_info()?, value.encap_content_info())?;
    digested.write_digest(value.digest())
}

fn read_digested(info: &mut In<'_>, context: &mut DecodingContext) -> io::Result<DigestedData> {
    let digested = present(info.content_digested_data()?)?;
    digested.read_version(context)?;
    let algorithm = digested.read_digest_algorithm(context)?;
    let encap = read_encap(digested.encap_content_info()?, context)?;
    let digest = digested.read_digest(context)?;
    Ok(DigestedData::new(algorithm, encap, digest))
}

#[test]
fn digested_data_round_trips_through_the_stream() -> Result<()> {
    let value = DigestedData::new(
        alg("2.16.840.1.101.3.4.2.1"),
        data(b"hello"),
        Asn1OctetString::new(&[0xd1; 32]),
    );
    assert_round_trip(
        ContentType::DIGESTED_DATA.oid(),
        &value,
        write_digested,
        read_digested,
    )
}

// EncryptedData

fn write_encrypted_data(info: &mut Out<'_>, value: &EncryptedData) -> io::Result<()> {
    let encrypted = info.content_encrypted_data()?;
    encrypted.write_version(&value.version())?;
    write_encrypted(
        encrypted.encrypted_content_info()?,
        value.encrypted_content_info(),
    )?;
    if let Some(attrs) = value.unprotected_attrs() {
        encrypted.write_unprotected_attrs(&set(attrs))?;
    }
    Ok(())
}

fn read_encrypted_data(
    info: &mut In<'_>,
    context: &mut DecodingContext,
) -> io::Result<EncryptedData> {
    let encrypted = present(info.content_encrypted_data()?)?;
    encrypted.read_version(context)?;
    let content = read_encrypted(encrypted.encrypted_content_info()?, context)?;
    let attrs = members(encrypted.read_unprotected_attrs(context)?);
    let mut value = EncryptedData::new(content);
    if let Some(attrs) = attrs {
        value = value.with_unprotected_attrs(attrs);
    }
    Ok(value)
}

#[test]
fn encrypted_data_with_every_field_round_trips_through_the_stream() -> Result<()> {
    let value = EncryptedData::new(encrypted(Some(&[0xe1; 999]))).with_unprotected_attrs(attrs(3));
    assert_round_trip(
        ContentType::ENCRYPTED_DATA.oid(),
        &value,
        write_encrypted_data,
        read_encrypted_data,
    )
}

#[test]
fn encrypted_data_without_optional_fields_round_trips_through_the_stream() -> Result<()> {
    let value = EncryptedData::new(encrypted(None));
    assert_round_trip(
        ContentType::ENCRYPTED_DATA.oid(),
        &value,
        write_encrypted_data,
        read_encrypted_data,
    )
}

// TimeStampedData

fn write_time_stamped(info: &mut Out<'_>, value: &TimeStampedData) -> io::Result<()> {
    let stamped = info.content_time_stamped_data()?;
    stamped.write_version(&value.version())?;
    if let Some(uri) = value.data_uri() {
        stamped.write_data_uri(uri)?;
    }
    if let Some(meta_data) = value.meta_data() {
        stamped.write_meta_data(meta_data)?;
    }
    if let Some(content) = value.content() {
        stamped.content()?.write_all(content.as_bytes())?;
    }
    stamped.write_temporal_evidence(value.temporal_evidence())
}

fn read_time_stamped(
    info: &mut In<'_>,
    context: &mut DecodingContext,
) -> io::Result<TimeStampedData> {
    let stamped = present(info.content_time_stamped_data()?)?;
    stamped.read_version(context)?;
    let uri = stamped.read_data_uri(context)?;
    let meta_data = stamped.read_meta_data(context)?;
    let content = match stamped.content()? {
        Some(octets) => {
            let mut content = Vec::new();
            octets.read_to_end(&mut content)?;
            Some(content)
        }
        None => None,
    };
    let evidence = stamped.read_temporal_evidence(context)?;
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
    Ok(value)
}

#[test]
fn time_stamped_data_with_every_field_round_trips_through_the_stream() -> Result<()> {
    let value = TimeStampedData::new(evidence())
        .with_data_uri(Asn1Ia5String::new("https://example.com/doc").unwrap())
        .with_meta_data(MetaData::new(true.into()))
        .with_content(Asn1OctetString::new(&[0x7d; 2048]));
    assert_round_trip(
        ContentType::TIMESTAMPED_DATA.oid(),
        &value,
        write_time_stamped,
        read_time_stamped,
    )
}

#[test]
fn time_stamped_data_without_optional_fields_round_trips_through_the_stream() -> Result<()> {
    let value = TimeStampedData::new(evidence());
    assert_round_trip(
        ContentType::TIMESTAMPED_DATA.oid(),
        &value,
        write_time_stamped,
        read_time_stamped,
    )
}

fn assert_misuse<V: Debug>(result: io::Result<V>) {
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn enveloped_data_refuses_a_field_before_the_optional_one_ahead_of_it_is_read() -> Result<()> {
    let value = EnvelopedData::new(vec![recipient(2)], encrypted(Some(b"secret")));
    let streamed = stream_write(&ContentType::ENVELOPED_DATA.oid(), &value, write_enveloped)?;
    let (_, read_back) = stream_read(&streamed, |info, context| {
        let enveloped = present(info.content_enveloped_data()?)?;
        enveloped.read_version(context)?;
        assert_misuse(enveloped.read_recipient_infos(context));
        assert_eq!(enveloped.read_originator_info(context)?, None);
        assert_misuse(enveloped.encrypted_content_info().map(|_| ()));
        let recipients = enveloped.read_recipient_infos(context)?;
        assert_eq!(recipients.members(), [recipient(2)]);
        let encrypted = read_encrypted(enveloped.encrypted_content_info()?, context)?;
        enveloped.read_unprotected_attrs(context)?;
        Ok(encrypted)
    })?;
    assert_eq!(&read_back, value.encrypted_content_info());
    Ok(())
}

#[test]
fn authenticated_data_refuses_the_mac_before_the_fields_ahead_of_it() -> Result<()> {
    let value = AuthenticatedData::new(
        vec![recipient(2)],
        alg("1.2.840.113549.2.9"),
        data(b"hello"),
        Asn1OctetString::new(&[0xa5; 32]),
    );
    let streamed = stream_write(
        &ContentType::AUTHENTICATED_DATA.oid(),
        &value,
        write_authenticated,
    )?;
    let mut context = DecodingContext::new(DecodingOptions::default());
    let mut reader = Asn1Reader::new(&streamed[..], DecodingOptions::default());
    reader.read()?;
    let mut info = ContentInfoReader::new(&mut reader, &context);
    info.init()?;
    info.read_content_type(&mut context)?;
    let authenticated = present(info.content_authenticated_data()?)?;
    authenticated.read_version(&mut context)?;
    assert_misuse(authenticated.read_mac(&mut context));
    assert_eq!(authenticated.read_originator_info(&mut context)?, None);
    assert_misuse(info.finish().map(drop));
    Ok(())
}

#[test]
fn time_stamped_data_skips_the_content_left_unread_before_the_evidence() -> Result<()> {
    let value = TimeStampedData::new(evidence()).with_content(Asn1OctetString::new(b"hello"));
    let streamed = stream_write(
        &ContentType::TIMESTAMPED_DATA.oid(),
        &value,
        write_time_stamped,
    )?;
    let (_, read_back) = stream_read(&streamed, |info, context| {
        let stamped = present(info.content_time_stamped_data()?)?;
        stamped.read_version(context)?;
        stamped.read_data_uri(context)?;
        stamped.read_meta_data(context)?;
        stamped.read_temporal_evidence(context)
    })?;
    assert_eq!(read_back, evidence());
    Ok(())
}

#[test]
fn every_writer_lends_the_same_child_again_so_content_can_be_written_call_by_call() -> Result<()> {
    let chunks: [&[u8]; 3] = [b"hel", b"lo, ", b"world"];
    let algorithm = alg("2.16.840.1.101.3.4.2.1");
    let digest = Asn1OctetString::new(&[0xd1; 32]);

    let rules = EncodingOptions::BER;
    let mut info = ContentInfoWriter::new(Asn1Writer::new(Vec::new()), &rules);
    info.init()?;
    info.write_content_type(&ContentType::DIGESTED_DATA.oid())?;
    let digested = info.content_digested_data()?;
    digested.write_version(&0.into())?;
    digested.write_digest_algorithm(&algorithm)?;
    let encap = digested.encap_content_info()?;
    encap.write_content_type(&ContentType::DATA.oid())?;
    for chunk in chunks {
        info.content_digested_data()?
            .encap_content_info()?
            .content()?
            .write_all(chunk)?;
    }
    info.content_digested_data()?.write_digest(&digest)?;
    let encoding = info.finish()?.into_inner();

    let (_, read) = stream_read(&encoding, read_digested)?;
    assert_eq!(
        read,
        DigestedData::new(algorithm, data(b"hello, world"), digest)
    );
    Ok(())
}
