#![cfg(feature = "std")]

use std::error::Error;
use std::fmt::Debug;
use std::io::{self, Read, Write};

use tc_asn1::io::{Asn1Reader, Asn1Writer};
use tc_asn1::{
    Asn1Any, Asn1Ia5String, Asn1Object, Asn1OctetString, Asn1Oid, Decode, DecodingOptions, Encode,
    EncodingOptions,
};
use tc_asn1_cms::content::{
    AuthEnvelopedData, AuthenticatedData, CompressedData, ContentInfo, ContentType, DigestedData,
    EncryptedContentInfo, EncryptedData, EnvelopedData, OriginatorInfo,
};
use tc_asn1_cms::io::{
    Asn1PeekReader, ContentInfoReader, ContentInfoWriter, EncapsulatedContentInfoReader,
    EncapsulatedContentInfoWriter, EncryptedContentInfoReader, EncryptedContentInfoWriter,
};
use tc_asn1_cms::recipient::{KeyTransRecipientInfo, RecipientInfo};
use tc_asn1_cms::signed::IssuerAndSerialNumber;
use tc_asn1_cms::tsd::{
    Evidence, MetaData, TimeStampAndCrl, TimeStampTokenEvidence, TimeStampedData,
};
use tc_asn1_x500::{Attribute, AttributeValue};
use tc_asn1_x509::alg::AlgorithmIdentifier;

type Cursor<'a> = Asn1PeekReader<Asn1Reader<&'a [u8]>>;
type Out = Asn1Writer<Vec<u8>>;
type Result<T> = std::result::Result<T, Box<dyn Error>>;

// 測試資料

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

// 共用的子結構讀寫

fn write_encap(
    encap: &mut EncapsulatedContentInfoWriter<'_, Out>,
    info: &ContentInfo,
) -> io::Result<()> {
    encap.begin()?;
    encap.write_content_type(info.content_type())?;
    if let Some(content) = info.content() {
        let octets = encap.content_octet()?;
        octets.write_all(content.as_ref().value())?;
        octets.end()?;
    }
    encap.end()
}

fn read_encap(
    encap: &mut EncapsulatedContentInfoReader<'_, Cursor<'_>>,
) -> io::Result<ContentInfo> {
    encap.begin()?;
    let mut info = ContentInfo::new(encap.content_type()?);
    if encap.has_content()? {
        let mut content = Vec::new();
        encap.content_octet()?.read_to_end(&mut content)?;
        encap.content_octet()?.end()?;
        info = info.with_content(Asn1Any::primitive(&[0x04], &content));
    }
    encap.end()?;
    Ok(info)
}

fn write_encrypted(
    encrypted: &mut EncryptedContentInfoWriter<'_, Out>,
    info: &EncryptedContentInfo,
) -> io::Result<()> {
    encrypted.begin()?;
    encrypted.write_content_type(info.content_type())?;
    encrypted.write_content_encryption_algorithm(info.content_encryption_algorithm())?;
    if let Some(content) = info.encrypted_content() {
        let octets = encrypted.content_octet()?;
        octets.write_all(content.as_bytes())?;
        octets.end()?;
    }
    encrypted.end()
}

fn read_encrypted(
    encrypted: &mut EncryptedContentInfoReader<'_, Cursor<'_>>,
) -> io::Result<EncryptedContentInfo> {
    encrypted.begin()?;
    let content_type = encrypted.read_content_type()?;
    let mut info =
        EncryptedContentInfo::new(content_type, encrypted.read_content_encryption_algorithm()?);
    if encrypted.has_content()? {
        let mut content = Vec::new();
        encrypted.content_octet()?.read_to_end(&mut content)?;
        encrypted.content_octet()?.end()?;
        info = info.with_encrypted_content(Asn1OctetString::new(&content));
    }
    encrypted.end()?;
    Ok(info)
}

// 外層 ContentInfo 與比對

fn stream_write<V>(
    content_type: &Asn1Oid,
    value: &V,
    write: fn(&mut ContentInfoWriter<'_, Out>, &V) -> io::Result<()>,
) -> io::Result<Vec<u8>> {
    let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
    let mut info = ContentInfoWriter::new(&mut cursor);
    info.begin()?;
    info.write_content_type(content_type)?;
    write(&mut info, value)?;
    info.end()?;
    cursor.finish()
}

fn stream_read<V>(
    encoding: &[u8],
    read: fn(&mut ContentInfoReader<'_, Cursor<'_>>) -> io::Result<V>,
) -> io::Result<(Asn1Oid, V)> {
    let mut cursor = Asn1PeekReader::new(Asn1Reader::new(encoding, DecodingOptions::default()));
    let mut info = ContentInfoReader::new(&mut cursor);
    info.begin()?;
    let content_type = info.content_type()?;
    assert!(info.has_content()?);
    let value = read(&mut info)?;
    info.end()?;
    Ok((content_type, value))
}

fn wrap<V: Encode>(content_type: &Asn1Oid, value: &V, rules: &EncodingOptions) -> Result<Vec<u8>> {
    let options = DecodingOptions::default();
    let inner = Asn1Any::decode(&value.encode_to_vec(rules)?, &options)?.1;
    Ok(ContentInfo::new(content_type.clone())
        .with_content(inner)
        .encode_to_vec(rules)?)
}

// 三種編碼串流讀回都要相同：串流寫出的、DER、串流寫出後整份解碼再編回 BER 的。
// 整份解碼的 eContent 是原樣的 Asn1Any（分段或不分段），所以不直接比
fn assert_round_trip<V: Decode + Encode + PartialEq + Debug>(
    content_type: Asn1Oid,
    value: &V,
    write: fn(&mut ContentInfoWriter<'_, Out>, &V) -> io::Result<()>,
    read: fn(&mut ContentInfoReader<'_, Cursor<'_>>) -> io::Result<V>,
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

fn write_enveloped(info: &mut ContentInfoWriter<'_, Out>, value: &EnvelopedData) -> io::Result<()> {
    let enveloped = info.content_enveloped_data()?;
    enveloped.begin()?;
    enveloped.write_version(&value.version())?;
    if let Some(originator) = value.originator_info() {
        enveloped.write_originator_info(originator)?;
    }
    for recipient in value.recipient_infos() {
        enveloped.write_recipient_info(recipient)?;
    }
    write_encrypted(
        enveloped.encrypted_content_info()?,
        value.encrypted_content_info(),
    )?;
    if let Some(attrs) = value.unprotected_attrs() {
        enveloped.write_unprotected_attrs(attrs)?;
    }
    enveloped.end()
}

fn read_enveloped(info: &mut ContentInfoReader<'_, Cursor<'_>>) -> io::Result<EnvelopedData> {
    let enveloped = info.content_enveloped_data()?;
    enveloped.begin()?;
    enveloped.read_version()?;
    let originator = enveloped.read_originator_info()?;
    let mut recipients = Vec::new();
    while let Some(recipient) = enveloped.next_recipient_info()? {
        recipients.push(recipient);
    }
    let encrypted = read_encrypted(enveloped.encrypted_content_info()?)?;
    let attrs = enveloped.read_unprotected_attrs()?;
    enveloped.end()?;
    let mut value = EnvelopedData::new(recipients, encrypted);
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
fn enveloped_data_without_recipients_is_refused_by_the_writer() -> Result<()> {
    let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
    let mut info = ContentInfoWriter::new(&mut cursor);
    info.begin()?;
    info.write_content_type(&ContentType::ENVELOPED_DATA.oid())?;
    let enveloped = info.content_enveloped_data()?;
    enveloped.begin()?;
    enveloped.write_version(&0.into())?;
    let error = enveloped.encrypted_content_info().err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    Ok(())
}

// AuthEnvelopedData

fn write_auth_enveloped(
    info: &mut ContentInfoWriter<'_, Out>,
    value: &AuthEnvelopedData,
) -> io::Result<()> {
    let enveloped = info.content_auth_enveloped_data()?;
    enveloped.begin()?;
    enveloped.write_version(&value.version())?;
    if let Some(originator) = value.originator_info() {
        enveloped.write_originator_info(originator)?;
    }
    for recipient in value.recipient_infos() {
        enveloped.write_recipient_info(recipient)?;
    }
    write_encrypted(
        enveloped.auth_encrypted_content_info()?,
        value.auth_encrypted_content_info(),
    )?;
    if let Some(attrs) = value.auth_attrs() {
        enveloped.write_auth_attrs(attrs)?;
    }
    enveloped.write_mac(value.mac())?;
    if let Some(attrs) = value.unauth_attrs() {
        enveloped.write_unauth_attrs(attrs)?;
    }
    enveloped.end()
}

fn read_auth_enveloped(
    info: &mut ContentInfoReader<'_, Cursor<'_>>,
) -> io::Result<AuthEnvelopedData> {
    let enveloped = info.content_auth_enveloped_data()?;
    enveloped.begin()?;
    enveloped.read_version()?;
    let originator = enveloped.read_originator_info()?;
    let mut recipients = Vec::new();
    while let Some(recipient) = enveloped.next_recipient_info()? {
        recipients.push(recipient);
    }
    let encrypted = read_encrypted(enveloped.auth_encrypted_content_info()?)?;
    let auth_attrs = enveloped.read_auth_attrs()?;
    let mac = enveloped.read_mac()?;
    let unauth_attrs = enveloped.read_unauth_attrs()?;
    enveloped.end()?;
    let mut value = AuthEnvelopedData::new(recipients, encrypted, mac);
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

fn write_authenticated(
    info: &mut ContentInfoWriter<'_, Out>,
    value: &AuthenticatedData,
) -> io::Result<()> {
    let authenticated = info.content_authenticated_data()?;
    authenticated.begin()?;
    authenticated.write_version(&value.version())?;
    if let Some(originator) = value.originator_info() {
        authenticated.write_originator_info(originator)?;
    }
    for recipient in value.recipient_infos() {
        authenticated.write_recipient_info(recipient)?;
    }
    authenticated.write_mac_algorithm(value.mac_algorithm())?;
    if let Some(algorithm) = value.digest_algorithm() {
        authenticated.write_digest_algorithm(algorithm)?;
    }
    write_encap(
        authenticated.encap_content_info()?,
        value.encap_content_info(),
    )?;
    if let Some(attrs) = value.auth_attrs() {
        authenticated.write_auth_attrs(attrs)?;
    }
    authenticated.write_mac(value.mac())?;
    if let Some(attrs) = value.unauth_attrs() {
        authenticated.write_unauth_attrs(attrs)?;
    }
    authenticated.end()
}

fn read_authenticated(
    info: &mut ContentInfoReader<'_, Cursor<'_>>,
) -> io::Result<AuthenticatedData> {
    let authenticated = info.content_authenticated_data()?;
    authenticated.begin()?;
    authenticated.read_version()?;
    let originator = authenticated.read_originator_info()?;
    let mut recipients = Vec::new();
    while let Some(recipient) = authenticated.next_recipient_info()? {
        recipients.push(recipient);
    }
    let mac_algorithm = authenticated.read_mac_algorithm()?;
    let digest_algorithm = authenticated.read_digest_algorithm()?;
    let encap = read_encap(authenticated.encap_content_info()?)?;
    let auth_attrs = authenticated.read_auth_attrs()?;
    let mac = authenticated.read_mac()?;
    let unauth_attrs = authenticated.read_unauth_attrs()?;
    authenticated.end()?;
    let mut value = AuthenticatedData::new(recipients, mac_algorithm, encap, mac);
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

fn write_compressed(
    info: &mut ContentInfoWriter<'_, Out>,
    value: &CompressedData,
) -> io::Result<()> {
    let compressed = info.content_compressed_data()?;
    compressed.begin()?;
    compressed.write_version(&value.version())?;
    compressed.write_compression_algorithm(value.compression_algorithm())?;
    write_encap(compressed.encap_content_info()?, value.encap_content_info())?;
    compressed.end()
}

fn read_compressed(info: &mut ContentInfoReader<'_, Cursor<'_>>) -> io::Result<CompressedData> {
    let compressed = info.content_compressed_data()?;
    compressed.begin()?;
    compressed.read_version()?;
    let algorithm = compressed.read_compression_algorithm()?;
    let encap = read_encap(compressed.encap_content_info()?)?;
    compressed.end()?;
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

fn write_digested(info: &mut ContentInfoWriter<'_, Out>, value: &DigestedData) -> io::Result<()> {
    let digested = info.content_digested_data()?;
    digested.begin()?;
    digested.write_version(&value.version())?;
    digested.write_digest_algorithm(value.digest_algorithm())?;
    write_encap(digested.encap_content_info()?, value.encap_content_info())?;
    digested.write_digest(value.digest())?;
    digested.end()
}

fn read_digested(info: &mut ContentInfoReader<'_, Cursor<'_>>) -> io::Result<DigestedData> {
    let digested = info.content_digested_data()?;
    digested.begin()?;
    digested.read_version()?;
    let algorithm = digested.read_digest_algorithm()?;
    let encap = read_encap(digested.encap_content_info()?)?;
    let digest = digested.read_digest()?;
    digested.end()?;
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

fn write_encrypted_data(
    info: &mut ContentInfoWriter<'_, Out>,
    value: &EncryptedData,
) -> io::Result<()> {
    let encrypted = info.content_encrypted_data()?;
    encrypted.begin()?;
    encrypted.write_version(&value.version())?;
    write_encrypted(
        encrypted.encrypted_content_info()?,
        value.encrypted_content_info(),
    )?;
    if let Some(attrs) = value.unprotected_attrs() {
        encrypted.write_unprotected_attrs(attrs)?;
    }
    encrypted.end()
}

fn read_encrypted_data(info: &mut ContentInfoReader<'_, Cursor<'_>>) -> io::Result<EncryptedData> {
    let encrypted = info.content_encrypted_data()?;
    encrypted.begin()?;
    encrypted.read_version()?;
    let content = read_encrypted(encrypted.encrypted_content_info()?)?;
    let attrs = encrypted.read_unprotected_attrs()?;
    encrypted.end()?;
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

fn write_time_stamped(
    info: &mut ContentInfoWriter<'_, Out>,
    value: &TimeStampedData,
) -> io::Result<()> {
    let stamped = info.content_timestamped_data()?;
    stamped.begin()?;
    stamped.write_version(&value.version())?;
    if let Some(uri) = value.data_uri() {
        stamped.write_data_uri(uri)?;
    }
    if let Some(meta_data) = value.meta_data() {
        stamped.write_meta_data(meta_data)?;
    }
    if let Some(content) = value.content() {
        let octets = stamped.content_octet()?;
        octets.write_all(content.as_bytes())?;
        octets.end()?;
    }
    stamped.write_temporal_evidence(value.temporal_evidence())?;
    stamped.end()
}

fn read_time_stamped(info: &mut ContentInfoReader<'_, Cursor<'_>>) -> io::Result<TimeStampedData> {
    let stamped = info.content_timestamped_data()?;
    stamped.begin()?;
    stamped.read_version()?;
    let uri = stamped.read_data_uri()?;
    let meta_data = stamped.read_meta_data()?;
    let content = if stamped.has_content()? {
        let mut content = Vec::new();
        stamped.content_octet()?.read_to_end(&mut content)?;
        stamped.content_octet()?.end()?;
        Some(content)
    } else {
        None
    };
    let evidence = stamped.read_temporal_evidence()?;
    stamped.end()?;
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
    let (_, read_back) = stream_read(&streamed, |info| {
        let enveloped = info.content_enveloped_data()?;
        enveloped.begin()?;
        enveloped.read_version()?;
        assert_misuse(enveloped.next_recipient_info());
        assert_eq!(enveloped.read_originator_info()?, None);
        assert_eq!(enveloped.next_recipient_info()?, Some(recipient(2)));
        assert_misuse(enveloped.encrypted_content_info().map(|_| ()));
        assert_eq!(enveloped.next_recipient_info()?, None);
        let encrypted = read_encrypted(enveloped.encrypted_content_info()?)?;
        enveloped.read_unprotected_attrs()?;
        enveloped.end()?;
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
    let mut cursor =
        Asn1PeekReader::new(Asn1Reader::new(&streamed[..], DecodingOptions::default()));
    let mut info = ContentInfoReader::new(&mut cursor);
    info.begin()?;
    info.content_type()?;
    assert!(info.has_content()?);
    let authenticated = info.content_authenticated_data()?;
    authenticated.begin()?;
    authenticated.read_version()?;
    assert_misuse(authenticated.read_mac());
    assert_misuse(authenticated.end());
    assert_eq!(authenticated.read_originator_info()?, None);
    Ok(())
}

#[test]
fn time_stamped_data_refuses_the_evidence_while_the_content_is_unread() -> Result<()> {
    let value = TimeStampedData::new(evidence()).with_content(Asn1OctetString::new(b"hello"));
    let streamed = stream_write(
        &ContentType::TIMESTAMPED_DATA.oid(),
        &value,
        write_time_stamped,
    )?;
    let (_, read_back) = stream_read(&streamed, |info| {
        let stamped = info.content_timestamped_data()?;
        stamped.begin()?;
        stamped.read_version()?;
        stamped.read_data_uri()?;
        stamped.read_meta_data()?;
        assert!(stamped.has_content()?);
        assert_misuse(stamped.read_temporal_evidence());
        let mut content = Vec::new();
        stamped.content_octet()?.read_to_end(&mut content)?;
        stamped.content_octet()?.end()?;
        let evidence = stamped.read_temporal_evidence()?;
        stamped.end()?;
        Ok(evidence)
    })?;
    assert_eq!(read_back, evidence());
    Ok(())
}

#[test]
fn every_writer_lends_the_same_child_again_so_content_can_be_written_call_by_call() -> Result<()> {
    let chunks: [&[u8]; 3] = [b"hel", b"lo, ", b"world"];
    let algorithm = alg("2.16.840.1.101.3.4.2.1");
    let digest = Asn1OctetString::new(&[0xd1; 32]);

    let mut cursor = Asn1Writer::new(Vec::new(), EncodingOptions::BER);
    let mut info = ContentInfoWriter::new(&mut cursor);
    info.begin()?;
    info.write_content_type(&ContentType::DIGESTED_DATA.oid())?;
    let digested = info.content_digested_data()?;
    digested.begin()?;
    digested.write_version(&0.into())?;
    digested.write_digest_algorithm(&algorithm)?;
    let encap = digested.encap_content_info()?;
    encap.begin()?;
    encap.write_content_type(&ContentType::DATA.oid())?;
    for chunk in chunks {
        info.content_digested_data()?
            .encap_content_info()?
            .content_octet()?
            .write_all(chunk)?;
    }
    let encap = info.content_digested_data()?.encap_content_info()?;
    encap.content_octet()?.end()?;
    encap.end()?;
    let digested = info.content_digested_data()?;
    digested.write_digest(&digest)?;
    digested.end()?;
    info.end()?;
    let encoding = cursor.finish()?;

    let (_, read) = stream_read(&encoding, read_digested)?;
    assert_eq!(
        read,
        DigestedData::new(algorithm, data(b"hello, world"), digest)
    );
    Ok(())
}
