//! The mTLS binding profile: the client certificate's DER walk against the vector certificate
//! and hand-built malformed DER, then certificate-bound device, sudo and SSH tokens with the
//! right certificate, another one, and none.
//!
//! Under Miri, signing and verifying take minutes per operation, so only the certificate tests
//! run there; everything runs natively and on WASM.

use keris_core::claims::Confirmation;
use keris_core::{
  CompositePublicKey, KeyRole, Subject, base64url, client_cert_field, parse_client_cert_field, x5t_s256,
};
use keris_verifier::{CertificateError, ClientCertificate, Context, MAX_CERTIFICATE_BYTES};
use serde_json::Value;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const VECTORS: &str = include_str!("../../../vectors/elide-cloud-token-vectors.json");
const IAT: u64 = 1_797_019_740;
const CACHE: &str = "https://cache.elide.cloud";

/// `AlgorithmIdentifier` contents for keys and signatures, as DER.
const EC_P256: &[u8] = &[
  0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
];
const EC_P384: &[u8] = &[
  0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,
];
const RSA: &[u8] = &[
  0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];
const ECDSA_SHA256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// Fixtures that may fail loudly, as tests may (`clippy.toml` allows it only in test code).
#[cfg(test)]
mod support {
  use super::*;

  /// The vector file, parsed once per test process: each parse costs seconds under Miri.
  pub(super) fn vectors() -> &'static Value {
    static PARSED: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| serde_json::from_str(VECTORS).unwrap());
    &PARSED
  }

  pub(super) fn text(pointer: &str) -> String {
    vectors().pointer(pointer).and_then(Value::as_str).unwrap().to_owned()
  }

  pub(super) fn vector_der() -> Vec<u8> {
    parse_client_cert_field(&format!(":{}:", text("/mtls/certificate_der_base64"))).unwrap()
  }

  pub(super) fn sub() -> Subject {
    Subject::github(171_284).unwrap()
  }

  pub(super) fn public(role: KeyRole) -> CompositePublicKey {
    let name = match role {
      KeyRole::Device => "dk",
      KeyRole::Sudo => "sk",
    };
    let json = vectors()["enrollment_statement"]["payload"]["keys"][name].to_string();
    CompositePublicKey::from_json(json.as_bytes()).unwrap()
  }

  /// One DER element.
  pub(super) fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let length = contents.len();
    let mut out = vec![tag];
    if length < 0x80 {
      out.push(u8::try_from(length).unwrap());
    } else if length < 0x100 {
      out.extend([0x81, u8::try_from(length).unwrap()]);
    } else {
      out.push(0x82);
      out.extend(u16::try_from(length).unwrap().to_be_bytes());
    }
    out.extend(contents);
    out
  }

  pub(super) fn spki(algorithm: &[u8], key: &[u8]) -> Vec<u8> {
    tlv(0x30, &[tlv(0x30, algorithm), tlv(0x03, key)].concat())
  }

  /// The `subjectPublicKey` bits of a P-256 key: no unused bits, then the uncompressed point.
  pub(super) fn p256_bits(x: &[u8], y: &[u8]) -> Vec<u8> {
    [&[0x00, 0x04][..], x, y].concat()
  }

  /// `tbsCertificate` contents up to the subject, with or without the version.
  pub(super) fn tbs_head(version: bool) -> Vec<u8> {
    let name = tlv(
      0x30,
      &tlv(
        0x31,
        &tlv(0x30, &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, b"test")].concat()),
      ),
    );
    let validity = tlv(
      0x30,
      &[tlv(0x17, b"261211000000Z"), tlv(0x17, b"270311000000Z")].concat(),
    );
    let mut head = Vec::new();
    if version {
      head.extend(tlv(0xa0, &tlv(0x02, &[0x02])));
    }
    head.extend(tlv(0x02, &[0x01]));
    head.extend(tlv(0x30, ECDSA_SHA256));
    head.extend(&name);
    head.extend(validity);
    head.extend(&name);
    head
  }

  /// A certificate around `spki`, with `tail` after it in `tbsCertificate`. The signature is
  /// junk: it is never checked.
  pub(super) fn certificate_with(version: bool, spki: &[u8], tail: &[u8]) -> Vec<u8> {
    let tbs = tlv(0x30, &[tbs_head(version), spki.to_vec(), tail.to_vec()].concat());
    tlv(
      0x30,
      &[tbs, tlv(0x30, ECDSA_SHA256), tlv(0x03, &[0x00, 0x30, 0x00])].concat(),
    )
  }

  pub(super) fn certificate(x: &[u8], y: &[u8]) -> Vec<u8> {
    certificate_with(true, &spki(EC_P256, &p256_bits(x, y)), &[])
  }
}
use support::*;

#[test]
fn the_vector_certificate_holds_the_device_key() {
  let der = vector_der();
  let certificate = ClientCertificate::from_der(&der).unwrap();
  assert_eq!(base64url::encode(certificate.thumbprint()), text("/mtls/x5t#S256"));
  assert_eq!(x5t_s256(&der), text("/mtls/x5t#S256"));
  assert_eq!(certificate.public_key(), public(KeyRole::Device).ec());
  // As a TLS terminator forwards it.
  let header = text("/mtls/client_cert_header");
  assert_eq!(client_cert_field(&der), header);
  assert_eq!(
    ClientCertificate::from_client_cert_header(&header).unwrap(),
    certificate
  );
  for bad in [
    header.strip_prefix(":").unwrap(),
    &format!("{header};x=1"),
    &header.replace(':', ""),
  ] {
    assert_eq!(
      ClientCertificate::from_client_cert_header(bad),
      Err(CertificateError::Malformed)
    );
  }
}

#[test]
fn a_built_certificate_reads_like_the_vector() {
  let device = public(KeyRole::Device);
  let (x, y) = (device.ec().x(), device.ec().y());
  for der in [
    certificate(x, y),
    // No version, as in a v1 certificate.
    certificate_with(false, &spki(EC_P256, &p256_bits(x, y)), &[]),
    // Extensions after the key are walked, not read.
    certificate_with(true, &spki(EC_P256, &p256_bits(x, y)), &tlv(0xa3, &tlv(0x30, &[]))),
  ] {
    assert_eq!(ClientCertificate::from_der(&der).unwrap().public_key(), device.ec());
  }
}

#[test]
fn malformed_der_is_refused() {
  let vector = vector_der();
  let device = public(KeyRole::Device);
  let (x, y) = (device.ec().x(), device.ec().y());
  let good_spki = spki(EC_P256, &p256_bits(x, y));

  let mut cases: Vec<(&str, Vec<u8>)> = vec![
    ("empty", Vec::new()),
    ("trailing byte", [vector.clone(), vec![0x00]].concat()),
    ("trailing element", [vector.clone(), tlv(0x05, &[])].concat()),
    // The outer SEQUENCE in the indefinite form, with an end-of-contents marker.
    (
      "indefinite length",
      [&[0x30, 0x80][..], &vector[4..], &[0x00, 0x00]].concat(),
    ),
    // The outer length one more than the input holds.
    ("length over the input", {
      let mut der = vector.clone();
      assert_eq!(der[..4], [0x30, 0x82, 0x01, 0x5e]);
      der[3] = 0x5f;
      der
    }),
    (
      "length far over the input",
      [&[0x30, 0x84, 0x7f, 0xff, 0xff, 0xff][..], &vector[4..]].concat(),
    ),
    // The outer length in three bytes where two are enough.
    ("non-minimal length", [&[0x30, 0x83, 0x00][..], &vector[2..]].concat()),
    ("not a SEQUENCE", [&[0x31][..], &vector[1..]].concat()),
    ("no serial number", {
      let tbs = tlv(
        0x30,
        &[tlv(0xa0, &tlv(0x02, &[0x02])), tlv(0x30, ECDSA_SHA256)].concat(),
      );
      tlv(0x30, &[tbs, tlv(0x30, ECDSA_SHA256), tlv(0x03, &[0x00])].concat())
    }),
    ("no key", certificate_with(true, &[], &[])),
    ("no signature", {
      let tbs = tlv(0x30, &[tbs_head(true), good_spki.clone()].concat());
      tlv(0x30, &[tbs, tlv(0x30, ECDSA_SHA256)].concat())
    }),
    ("element after the signature", {
      let tbs = tlv(0x30, &[tbs_head(true), good_spki.clone()].concat());
      tlv(
        0x30,
        &[tbs, tlv(0x30, ECDSA_SHA256), tlv(0x03, &[0x00]), tlv(0x05, &[])].concat(),
      )
    }),
    // The key's SEQUENCE claims one byte more than the certificate gives it.
    ("nested truncation", {
      let mut truncated = good_spki.clone();
      truncated.pop();
      let tbs = tlv(0x30, &[tbs_head(true), truncated].concat());
      tlv(0x30, &[tbs, tlv(0x30, ECDSA_SHA256), tlv(0x03, &[0x00])].concat())
    }),
    ("junk after the key in its SEQUENCE", {
      let mut contents = [tlv(0x30, EC_P256), tlv(0x03, &p256_bits(x, y))].concat();
      contents.push(0x00);
      certificate_with(true, &tlv(0x30, &contents), &[])
    }),
    (
      "malformed element after the key",
      certificate_with(true, &good_spki, &[0xa3, 0x05, 0x00]),
    ),
    ("too large", {
      let padding = tlv(0x04, &vec![0u8; MAX_CERTIFICATE_BYTES]);
      certificate_with(true, &good_spki, &padding)
    }),
  ];
  // Every strict prefix of the vector certificate.
  for end in 0..vector.len() {
    cases.push(("prefix", vector[..end].to_vec()));
  }
  for (name, der) in cases {
    assert_eq!(
      ClientCertificate::from_der(&der),
      Err(CertificateError::Malformed),
      "{name} ({} bytes)",
      der.len()
    );
  }
}

#[test]
fn p384_requires_extended_support_and_an_uncompressed_point() {
  let signing = p384::ecdsa::SigningKey::from_slice(&[1; 48]).unwrap();
  let point = signing.verifying_key().to_sec1_point(false);
  let bits = [&[0u8][..], point.as_bytes()].concat();
  let der = certificate_with(true, &spki(EC_P384, &bits), &[]);
  let parsed = ClientCertificate::from_der(&der);
  #[cfg(feature = "es384")]
  {
    let cert = parsed.unwrap();
    assert_eq!(cert.public_key().crv(), keris_core::Curve::P384);
    assert_eq!(cert.public_key().x(), point.x().unwrap().as_slice());
    assert_eq!(
      ClientCertificate::from_client_cert_header(&client_cert_field(&der)).unwrap(),
      cert
    );
  }
  #[cfg(not(feature = "es384"))]
  assert_eq!(parsed, Err(CertificateError::UnsupportedKey));
}

#[test]
fn malformed_or_unsupported_keys_are_rejected() {
  let device = public(KeyRole::Device);
  let (x, y) = (device.ec().x(), device.ec().y());
  let mut off_curve = y.to_vec();
  off_curve[31] ^= 1;
  let compressed = [&[0x00, 0x02 | (y[31] & 1)][..], x].concat();
  for (name, key) in [
    ("P-384 compressed", spki(EC_P384, &[0, 2])),
    ("P-384 truncated", spki(EC_P384, &[0, 4])),
    (
      "P-384 off curve",
      spki(EC_P384, &[&[0x00, 0x04][..], &[1u8; 96]].concat()),
    ),
    (
      "RSA",
      spki(
        RSA,
        &tlv(
          0x30,
          &[tlv(0x02, &[0x00, 0xc1]), tlv(0x02, &[0x01, 0x00, 0x01])].concat(),
        ),
      ),
    ),
    ("compressed point", spki(EC_P256, &compressed)),
    ("point off the curve", spki(EC_P256, &p256_bits(x, &off_curve))),
    ("unused bits", spki(EC_P256, &[&[0x01, 0x04][..], x, y].concat())),
    ("short point", spki(EC_P256, &p256_bits(x, &y[1..]))),
    ("long point", spki(EC_P256, &[p256_bits(x, y), vec![0x00]].concat())),
    ("point at infinity", spki(EC_P256, &[0x00, 0x00])),
  ] {
    assert_eq!(
      ClientCertificate::from_der(&certificate_with(true, &key, &[])),
      Err(CertificateError::UnsupportedKey),
      "{name}"
    );
  }
}

#[test]
fn context_carries_the_certificate() {
  let certificate = ClientCertificate::from_der(&vector_der()).unwrap();
  let context = Context::new(IAT, CACHE);
  assert_eq!(context.client_certificate(), None);
  let context = context.with_client_certificate(&certificate);
  assert_eq!(context.client_certificate(), Some(&certificate));
  assert_eq!(
    Confirmation::X5tS256(*certificate.thumbprint()).encoded(),
    text("/mtls/x5t#S256")
  );
}

/// Bound tokens, signed and verified: too slow for Miri.
#[cfg(test)]
mod bound {
  // A glob import of the parent would make `test` ambiguous in a JS host; name it here too.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  use keris_core::claims::{DeviceClaims, SudoClaims};
  use keris_minter::software::{SoftwareCompositeKey, SoftwareP256Key, vector_seed};
  use keris_minter::{CompositeSigner as _, DeviceTokenBuilder, Jti, SudoTokenBuilder};
  use keris_verifier::{DeviceToken, HttpRequest, PinnedKey, SudoToken, Unconsumed, VerifyError};

  use super::*;

  fn pin(key: &CompositePublicKey) -> PinnedKey<'_> {
    PinnedKey {
      key,
      sub: sub(),
      expires_at: IAT + 86_400,
      revoked: false,
    }
  }

  fn device(
    token: &str,
    key: &CompositePublicKey,
    context: &Context<'_>,
  ) -> Result<Unconsumed<DeviceClaims>, VerifyError> {
    DeviceToken::parse(token)?.verify(&pin(key), context)
  }

  fn certificate_for(key: &keris_core::EcPublicJwk) -> Vec<u8> {
    certificate(key.x(), key.y())
  }

  fn other_key() -> SoftwareP256Key {
    SoftwareP256Key::from_seed(&vector_seed("another delegated key")).unwrap()
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "signing and verifying under Miri take minutes per operation; see the module docs"
  )]
  fn the_vector_device_token_needs_its_certificate() {
    let token = text("/mtls/bound_device_token/token");
    let device_key = public(KeyRole::Device);
    let certificate = ClientCertificate::from_der(&vector_der()).unwrap();

    let verified = device(
      &token,
      &device_key,
      &Context::new(IAT, CACHE).with_client_certificate(&certificate),
    )
    .unwrap()
    .into_reusable()
    .unwrap();
    assert_eq!(
      verified.claims().cnf,
      Some(Confirmation::X5tS256(*certificate.thumbprint()))
    );

    // Without a certificate, and with another certificate for the same key.
    assert_eq!(
      device(&token, &device_key, &Context::new(IAT, CACHE)).err(),
      Some(VerifyError::Binding)
    );
    let mut der = vector_der();
    *der.last_mut().unwrap() ^= 1; // a byte of the (unchecked) signature: same key, another hash
    let other = ClientCertificate::from_der(&der).unwrap();
    assert_eq!(other.public_key(), certificate.public_key());
    assert_eq!(
      device(
        &token,
        &device_key,
        &Context::new(IAT, CACHE).with_client_certificate(&other)
      )
      .err(),
      Some(VerifyError::Binding)
    );
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "signing and verifying under Miri take minutes per operation; see the module docs"
  )]
  fn an_unbound_device_token_stays_single_use_on_a_certificate_connection() {
    let token = text("/tier3_device_token/token");
    let certificate = ClientCertificate::from_der(&vector_der()).unwrap();
    let unconsumed = device(
      &token,
      &public(KeyRole::Device),
      &Context::new(IAT, CACHE).with_client_certificate(&certificate),
    )
    .unwrap();
    let unconsumed = unconsumed.into_reusable().err().unwrap();
    assert!(unconsumed.consumed(true).is_ok());
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "signing and verifying under Miri take minutes per operation; see the module docs"
  )]
  fn the_certificate_key_must_be_the_pinned_key() {
    let device_key = SoftwareCompositeKey::vector_key(KeyRole::Device).unwrap();
    // A certificate for another P-256 key, named by a token the device key signed.
    let der = certificate_for(other_key().public_jwk());
    let certificate = ClientCertificate::from_der(&der).unwrap();
    let token = DeviceTokenBuilder::new(sub(), CACHE, IAT, Jti::from_random_bytes(&[3; 16]).unwrap())
      .mtls_bound(&der)
      .build(device_key.alg(), device_key.kid())
      .unwrap()
      .sign_with(&device_key)
      .unwrap();
    assert_eq!(
      device(
        &token,
        device_key.public_key(),
        &Context::new(IAT, CACHE).with_client_certificate(&certificate)
      )
      .err(),
      Some(VerifyError::Binding)
    );
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "signing and verifying under Miri take minutes per operation; see the module docs"
  )]
  fn a_bound_sudo_token_stays_single_use() {
    let sudo_key = SoftwareCompositeKey::vector_key(KeyRole::Sudo).unwrap();
    let der = certificate_for(sudo_key.public_key().ec());
    let certificate = ClientCertificate::from_der(&der).unwrap();
    let purge = "https://admin.elide.cloud/v1/cache/purge";
    let token = SudoTokenBuilder::direct(
      sub(),
      "https://admin.elide.cloud",
      IAT,
      Jti::from_random_bytes(&[4; 16]).unwrap(),
      "DELETE",
      purge,
    )
    .mtls_bound(&der)
    .build(sudo_key.alg(), sudo_key.kid())
    .unwrap()
    .sign_with(&sudo_key)
    .unwrap();
    let request = HttpRequest {
      method: "DELETE",
      target_uri: purge,
      content_digest: None,
      body: None,
    };
    let verify = |context: &Context<'_>| -> Result<Unconsumed<SudoClaims>, VerifyError> {
      SudoToken::parse(&token)?.verify(&pin(sudo_key.public_key()), context, &request)
    };
    let context = Context::new(IAT, "https://admin.elide.cloud");
    let unconsumed = verify(&context.with_client_certificate(&certificate)).unwrap();
    assert!(unconsumed.into_reusable().is_err());
    assert_eq!(verify(&context).err(), Some(VerifyError::Binding));
    // The device key's certificate is not the sudo key's.
    let device_certificate = ClientCertificate::from_der(&vector_der()).unwrap();
    assert_eq!(
      verify(&context.with_client_certificate(&device_certificate)).err(),
      Some(VerifyError::Binding)
    );
  }

  #[cfg(feature = "ssh")]
  #[test]
  #[cfg_attr(
    miri,
    ignore = "signing and verifying under Miri take minutes per operation; see the module docs"
  )]
  fn a_bound_ssh_token_needs_its_certificate() {
    use keris_minter::SshTokenBuilder;
    use keris_minter::software::SoftwareSshKey;
    use keris_verifier::{SshAccount, SshToken};
    let ssh_key = SoftwareSshKey::from_seed(&vector_seed("ssh key")).unwrap();
    let der = certificate_for(other_key().public_jwk());
    let certificate = ClientCertificate::from_der(&der).unwrap();
    let api = "https://api.elide.cloud";
    let token = SshTokenBuilder::new(sub(), "sgammon", api, IAT, Jti::from_random_bytes(&[5; 16]).unwrap())
      .mtls_bound(&der)
      .build(ssh_key.public_key())
      .unwrap()
      .sign_with(&ssh_key)
      .unwrap();
    let keys = [ssh_key.public_key().clone()];
    let account = SshAccount {
      sub: sub(),
      login: "sgammon",
      keys: &keys,
    };
    let verify = |context: &Context<'_>| SshToken::parse(&token)?.verify(&account, context);
    let context = Context::new(IAT, api);
    // Only the hash matters for an SSH token: there is no pinned key.
    assert!(verify(&context.with_client_certificate(&certificate)).is_ok());
    assert_eq!(verify(&context).err(), Some(VerifyError::Binding));
    let device_certificate = ClientCertificate::from_der(&vector_der()).unwrap();
    assert_eq!(
      verify(&context.with_client_certificate(&device_certificate)).err(),
      Some(VerifyError::Binding)
    );
  }
}
