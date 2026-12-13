//! The client-side rules each builder enforces, and the structural checks of `finish`, with
//! fabricated keys and signature bytes. Needs no signing code.

use keris_core::claims::{
  DeviceClaims, DeviceInfo, DpopProofClaims, EnrollmentClaims, EnrollmentKeys, Platform, SshClaims, SudoClaims,
  SudoRequest,
};
use keris_core::{
  Algorithm, ClaimsError, Compact, CompositeKeyId, CompositePublicKey, Confirmation, ContentDigest, Curve, EcPublicJwk,
  HeaderError, KeyRole, Kid, LifetimeError, MlDsa87PublicJwk, Namespace, ProtectedHeader, SshPublicKey, SshSig,
  SshSignature, Subject, TokenType, ath, base64url, decode_unverified, signed_data,
};
use keris_minter::{
  CompositeSigner, DeviceTokenBuilder, DpopJti, DpopProofBuilder, EnrollmentBuilder, Es256Signer, Jti,
  MAX_ENROLLMENT_BYTES, MAX_TOKEN_BYTES, MintError, SignerError, SshSigner, SshTokenBuilder, SudoTokenBuilder,
  exchange_request_body,
};
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const IAT: u64 = 1_797_019_740;

/// Fixtures that may fail loudly, as tests may (`clippy.toml` allows it only in test code).
#[cfg(test)]
mod support {
  use super::*;

  pub(super) fn ssh_string(value: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(value.len()).unwrap().to_be_bytes().to_vec();
    out.extend(value);
    out
  }

  pub(super) fn ssh_key(byte: u8) -> SshPublicKey {
    SshPublicKey::from_blob(&[ssh_string(b"ssh-ed25519"), ssh_string(&[byte; 32])].concat()).unwrap()
  }

  pub(super) fn ssh_signature() -> SshSignature {
    SshSignature::from_blob(&[ssh_string(b"ssh-ed25519"), ssh_string(&[9; 64])].concat()).unwrap()
  }

  pub(super) fn sub() -> Subject {
    Subject::github(171_284).unwrap()
  }

  pub(super) fn jti() -> Jti {
    Jti::from_random_bytes(&[7; 16]).unwrap()
  }

  pub(super) fn dk() -> CompositeKeyId {
    CompositeKeyId::new(KeyRole::Device, [1; 32])
  }

  pub(super) fn sk() -> CompositeKeyId {
    CompositeKeyId::new(KeyRole::Sudo, [2; 32])
  }

  pub(super) fn p256(byte: u8) -> EcPublicJwk {
    EcPublicJwk::new(Curve::P256, &[byte; 32], &[byte; 32]).unwrap()
  }

  pub(super) fn composite(byte: u8) -> CompositePublicKey {
    CompositePublicKey::new(
      Algorithm::Es256MlDsa87,
      p256(byte),
      MlDsa87PublicJwk::new(&[byte; 2592]).unwrap(),
    )
    .unwrap()
  }

  pub(super) fn payload(token: &str) -> String {
    let compact = Compact::split(token).unwrap();
    String::from_utf8(base64url::decode(compact.payload()).unwrap()).unwrap()
  }

  pub(super) fn ssh_builder() -> SshTokenBuilder {
    SshTokenBuilder::new(sub(), "sgammon", "https://api.elide.cloud", IAT, jti())
  }

  pub(super) fn enrollment() -> EnrollmentBuilder {
    let device = DeviceInfo::new("sam-mbp", Platform::MacOs).unwrap();
    let keys = EnrollmentKeys {
      dk: composite(1),
      sk: composite(2),
    };
    EnrollmentBuilder::new(
      sub(),
      "sgammon",
      "https://auth.elide.cloud/enroll",
      IAT,
      jti(),
      device,
      keys,
    )
  }

  pub(super) fn device() -> DeviceTokenBuilder {
    DeviceTokenBuilder::new(sub(), "https://cache.elide.cloud", IAT, jti())
  }

  pub(super) const ADMIN: &str = "https://admin.elide.cloud";

  pub(super) fn exchange(scope: &str, resource: &str) -> SudoTokenBuilder {
    SudoTokenBuilder::exchange(sub(), "https://auth.elide.cloud/token", IAT, jti(), scope, resource)
  }

  pub(super) fn sudo() -> SudoTokenBuilder {
    SudoTokenBuilder::direct(
      sub(),
      "https://admin.elide.cloud",
      IAT,
      jti(),
      "POST",
      "https://admin.elide.cloud/v1/cache/purge",
    )
  }

  pub(super) fn dpop(htu: &str) -> DpopProofBuilder {
    let jti = DpopJti::from_random_bytes(&[3; 8]).unwrap();
    DpopProofBuilder::new(p256(5), jti, "GET", htu, IAT, "a.b.c")
  }
}

use support::*;

#[test]
fn ssh_token_lifetimes_are_enforced_not_clamped() {
  let key = ssh_key(1);
  assert!(ssh_builder().build(&key).is_ok());
  assert!(matches!(
    ssh_builder().lifetime(601).build(&key),
    Err(MintError::Lifetime(LifetimeError::TooLong))
  ));
  assert!(matches!(
    ssh_builder().lifetime(0).build(&key),
    Err(MintError::Lifetime(LifetimeError::NotAfterIssue))
  ));
  assert!(matches!(
    SshTokenBuilder::new(sub(), "sgammon", "https://api.elide.cloud", u64::MAX, jti()).build(&key),
    Err(MintError::Lifetime(_))
  ));
  let dpop = ssh_builder().dpop_bound(&p256(5)).unwrap();
  assert!(dpop.clone().lifetime(86_400).build(&key).is_ok());
  assert!(matches!(dpop.lifetime(86_401).build(&key), Err(MintError::Lifetime(_))));
  let mtls = ssh_builder().mtls_bound(b"certificate");
  assert!(mtls.clone().lifetime(600).build(&key).is_ok());
  assert!(matches!(mtls.lifetime(601).build(&key), Err(MintError::Lifetime(_))));
}

#[test]
fn ssh_token_claims_and_bindings() {
  let key = ssh_key(1);
  let unsigned = ssh_builder().build(&key).unwrap();
  assert_eq!(unsigned.typ(), TokenType::Ssh);
  assert_eq!(unsigned.alg(), Algorithm::SshsigEd25519);
  assert_eq!(unsigned.kid(), &key.fingerprint());
  assert_eq!(unsigned.namespace(), Namespace::Jwt);
  assert_eq!(
    unsigned.signed_data(),
    signed_data(Namespace::Jwt, unsigned.signing_input())
  );
  let token = unsigned.finish(&key, ssh_signature()).unwrap();
  let json = payload(&token);
  assert!(!json.contains("nbf"));
  assert!(json.contains(r#""aud":"https://api.elide.cloud""#));
  let decoded = decode_unverified::<SshClaims>(&Compact::split(&token).unwrap()).unwrap();
  assert_eq!(decoded.claims().exp, IAT + 600);
  assert_eq!(decoded.sshsig().unwrap().namespace(), Namespace::Jwt);

  let bound = ssh_builder()
    .dpop_bound(&p256(5))
    .unwrap()
    .build(&key)
    .unwrap()
    .finish(&key, ssh_signature())
    .unwrap();
  let claims = decode_unverified::<SshClaims>(&Compact::split(&bound).unwrap())
    .unwrap()
    .into_parts()
    .1;
  assert_eq!(claims.cnf, Some(Confirmation::Jkt(p256(5).thumbprint())));
  // The last binding wins: a token is bound one way only.
  let rebound = ssh_builder()
    .dpop_bound(&p256(5))
    .unwrap()
    .mtls_bound(b"cert")
    .build(&key)
    .unwrap();
  assert!(payload(&rebound.finish(&key, ssh_signature()).unwrap()).contains("x5t#S256"));

  let p384 = EcPublicJwk::new(Curve::P384, &[1; 48], &[1; 48]).unwrap();
  assert!(matches!(ssh_builder().dpop_bound(&p384), Err(MintError::KeyRole)));
  let empty_aud = SshTokenBuilder::new(sub(), "sgammon", "", IAT, jti()).build(&key);
  assert!(matches!(empty_aud, Err(MintError::Claims(ClaimsError::Invalid))));
}

#[test]
fn ssh_finish_checks_key_namespace_and_signature_algorithm() {
  let key = ssh_key(1);
  let other = ssh_key(2);
  let unsigned = ssh_builder().build(&key).unwrap();
  // A signature by a key other than `kid`.
  assert!(matches!(
    unsigned.clone().finish(&other, ssh_signature()),
    Err(MintError::Signature)
  ));
  // A signature algorithm that does not belong to the key.
  let rsa_sig = SshSignature::from_blob(&[ssh_string(b"rsa-sha2-512"), ssh_string(&[1; 64])].concat()).unwrap();
  assert!(matches!(
    unsigned.clone().finish(&key, rsa_sig),
    Err(MintError::Signature)
  ));
  // A complete SSHSIG with the enrollment namespace cannot finish an SSH token.
  let enroll = SshSig::new(key.clone(), Namespace::Enroll, ssh_signature())
    .unwrap()
    .to_bytes();
  assert!(matches!(
    unsigned.clone().finish_sshsig(&enroll),
    Err(MintError::Signature)
  ));
  let jwt = SshSig::new(key.clone(), Namespace::Jwt, ssh_signature())
    .unwrap()
    .to_bytes();
  let token = unsigned.clone().finish_sshsig(&jwt).unwrap();
  assert_eq!(token, unsigned.finish(&key, ssh_signature()).unwrap());
  assert!(matches!(
    ssh_builder().build(&key).unwrap().finish_sshsig(b"SSHSIG"),
    Err(MintError::Signature)
  ));
}

#[test]
fn enrollment_statements() {
  let key = ssh_key(1);
  // Under Miri, encoding a statement's two ML-DSA-87 keys and decoding it again each cost about 30 s
  // on CI. There the renewal below is built and finished but not decoded, the SSH-signed statement
  // is not built (it encodes the same claims), and `claims::enrollment::tests::round_trips` covers
  // the decoding.
  if !cfg!(miri) {
    let unsigned = enrollment().build_ssh(&key).unwrap();
    assert_eq!(unsigned.namespace(), Namespace::Enroll);
    let token = unsigned.finish(&key, ssh_signature()).unwrap();
    let decoded = decode_unverified::<EnrollmentClaims>(&Compact::split(&token).unwrap()).unwrap();
    assert_eq!(decoded.claims().exp, IAT + 300);
    assert_eq!(decoded.sshsig().unwrap().namespace(), Namespace::Enroll);
  }
  assert!(matches!(
    enrollment().lifetime(301).build_ssh(&key),
    Err(MintError::Lifetime(_))
  ));

  let renewal = enrollment().build_renewal(Algorithm::Es256MlDsa87, dk()).unwrap();
  assert_eq!(renewal.typ(), TokenType::Enrollment);
  assert_eq!(renewal.ml_dsa_context(), b"vnd.elide.cloud#enroll+jwt");
  // Two ML-DSA-87 public keys and a composite signature: over 12 KB, within the 24 KB
  // enrollment limit.
  let token = renewal.finish(&[0; 64], &[0; 4627]).unwrap();
  assert!(token.len() > MAX_TOKEN_BYTES && token.len() <= MAX_ENROLLMENT_BYTES);
  assert!(Compact::split(&token).is_err());
  let compact = Compact::split_enrollment(&token).unwrap();
  if !cfg!(miri) {
    let decoded = decode_unverified::<EnrollmentClaims>(&compact).unwrap();
    assert_eq!(decoded.header().kid(), &Kid::Composite(dk()));
  }
  assert!(matches!(
    enrollment().build_renewal(Algorithm::Es256MlDsa87, sk()),
    Err(MintError::KeyRole)
  ));
  assert!(matches!(
    enrollment().build_renewal(Algorithm::SshsigEd25519, dk()),
    Err(MintError::Header(HeaderError::Algorithm))
  ));
  let keys = EnrollmentKeys {
    dk: composite(1),
    sk: composite(1),
  };
  let device = DeviceInfo::new("n", Platform::Linux).unwrap();
  let same_keys = EnrollmentBuilder::new(
    sub(),
    "sgammon",
    "https://auth.elide.cloud/enroll",
    IAT,
    jti(),
    device,
    keys,
  );
  assert!(matches!(
    same_keys.build_ssh(&key),
    Err(MintError::Claims(ClaimsError::Invalid))
  ));
}

#[test]
fn device_tokens() {
  let unsigned = device().build(Algorithm::Es256MlDsa87, dk()).unwrap();
  assert_eq!(unsigned.ml_dsa_context(), b"vnd.elide.cloud+jwt");
  assert_eq!(unsigned.kid(), &dk());
  let token = unsigned.clone().finish(&[1; 64], &[2; 4627]).unwrap();
  let decoded = decode_unverified::<DeviceClaims>(&Compact::split(&token).unwrap()).unwrap();
  assert_eq!(decoded.claims().exp, IAT + 60, "single-use default lifetime");
  assert_eq!(decoded.composite_signature().unwrap().ecdsa(), &[1; 64]);
  assert_eq!(
    token,
    unsigned
      .clone()
      .finish_concatenated(&[[1; 64].as_slice(), &[2; 4627]].concat())
      .unwrap()
  );
  // Wrong part lengths for ES256+ML-DSA-87.
  assert!(matches!(
    unsigned.clone().finish(&[1; 63], &[2; 4627]),
    Err(MintError::Signature)
  ));
  assert!(matches!(
    unsigned.clone().finish(&[1; 96], &[2; 4627]),
    Err(MintError::Signature)
  ));
  assert!(matches!(
    unsigned.clone().finish(&[1; 64], &[2; 4626]),
    Err(MintError::Signature)
  ));
  assert!(matches!(
    unsigned.finish_concatenated(&[0; 4690]),
    Err(MintError::Signature)
  ));
  // ES384 composites take 96-byte ECDSA parts. Natively only, as is the fully loaded token below:
  // each finished token encodes a 4,627-byte signature, about 15 s under Miri on CI, and
  // `claims::device` unit tests cover the optional claims there.
  if !cfg!(miri) {
    let es384 = device().build(Algorithm::Es384MlDsa87, dk()).unwrap();
    assert!(es384.finish(&[1; 96], &[2; 4627]).is_ok());
  }

  assert!(device().lifetime(600).build(Algorithm::Es256MlDsa87, dk()).is_ok());
  assert!(matches!(
    device().lifetime(601).build(Algorithm::Es256MlDsa87, dk()),
    Err(MintError::Lifetime(_))
  ));
  assert!(matches!(
    device().build(Algorithm::Es256MlDsa87, sk()),
    Err(MintError::KeyRole)
  ));
  assert!(matches!(
    device().build(Algorithm::Es256, dk()),
    Err(MintError::Header(HeaderError::Algorithm))
  ));
  assert!(matches!(device().epy("a.b.c"), Err(MintError::Epy)));
  if cfg!(miri) {
    return;
  }

  let full = device()
    .preferred_username("sgammon")
    .mtls_bound(b"certificate")
    .epy("eyJ9.AA..AAAA.")
    .unwrap()
    .build(Algorithm::Es256MlDsa87, dk())
    .unwrap()
    .finish(&[1; 64], &[2; 4627])
    .unwrap();
  let claims = decode_unverified::<DeviceClaims>(&Compact::split(&full).unwrap())
    .unwrap()
    .into_parts()
    .1;
  assert_eq!(claims.preferred_username.as_deref(), Some("sgammon"));
  assert_eq!(claims.epy.as_deref(), Some("eyJ9.AA..AAAA."));
  assert!(matches!(claims.cnf, Some(Confirmation::X5tS256(_))));
}

#[test]
fn an_oversized_token_is_refused() {
  // With the 6,255-character composite signature, an `epy` of 4,300 characters puts the token about
  // 50 bytes over 12 KB, and one of 4,200 keeps it about 85 bytes under.
  for (len, over) in [(4300, true), (4200, false)] {
    let epy = format!("eyJ9.AA..{}.", "A".repeat(len));
    let unsigned = device().epy(epy).unwrap().build(Algorithm::Es256MlDsa87, dk()).unwrap();
    let finished = unsigned.finish(&[1; 64], &[2; 4627]);
    assert_eq!(matches!(finished, Err(MintError::TooLarge)), over, "{len}");
    // Under Miri, only the refusal: the token that fits costs about 40 s there on CI.
    if cfg!(miri) {
      return;
    }
  }
  // An enrollment statement past even the enrollment limit.
  let device = DeviceInfo::new("sam-mbp", Platform::MacOs).unwrap();
  let keys = EnrollmentKeys {
    dk: composite(1),
    sk: composite(2),
  };
  let huge = EnrollmentBuilder::new(
    sub(),
    "sgammon",
    format!("https://auth.elide.cloud/enroll/{}", "u".repeat(8000)),
    IAT,
    jti(),
    device,
    keys,
  )
  .build_renewal(Algorithm::Es256MlDsa87, dk())
  .unwrap();
  assert!(matches!(huge.finish(&[1; 64], &[2; 4627]), Err(MintError::TooLarge)));
}

#[test]
fn sudo_tokens() {
  let body = br#"{"project":"elide-dev/elide","prefix":"ci/"}"#;
  let token = sudo()
    .body(body)
    .build(Algorithm::Es256MlDsa87, sk())
    .unwrap()
    .finish(&[1; 64], &[2; 4627])
    .unwrap();
  let claims = decode_unverified::<SudoClaims>(&Compact::split(&token).unwrap())
    .unwrap()
    .into_parts()
    .1;
  assert_eq!(claims.exp, IAT + 60);
  let SudoRequest::Direct { content_digest, .. } = claims.request else {
    panic!("direct form")
  };
  assert_eq!(content_digest, Some(ContentDigest::of(body)));

  let exchange_form = exchange("admin:cache.purge", ADMIN);
  let unsigned = exchange_form.clone().build(Algorithm::Es256MlDsa87, sk()).unwrap();
  assert_eq!(unsigned.ml_dsa_context(), b"vnd.elide.cloud#sudo+jwt");
  assert!(
    payload(&unsigned.finish(&[1; 64], &[2; 4627]).unwrap())
      .ends_with(r#""scope":"admin:cache.purge","resource":"https://admin.elide.cloud"}"#)
  );
  assert!(matches!(
    exchange_form.body(b"x").build(Algorithm::Es256MlDsa87, sk()),
    Err(MintError::Claims(ClaimsError::Invalid))
  ));
  // A scope listed twice is refused, so no sudo token asks for one.
  let twice = exchange("admin:cache.purge admin:cache.purge", ADMIN);
  assert!(matches!(
    twice.build(Algorithm::Es256MlDsa87, sk()),
    Err(MintError::Claims(ClaimsError::Invalid))
  ));
  // `resource` must be a serialized HTTPS origin: the issuer compares it byte for byte.
  for resource in [
    "",
    "https://admin.elide.cloud/",
    "https://Admin.elide.cloud",
    "https://admin.elide.cloud:443",
    "http://admin.elide.cloud",
  ] {
    assert!(
      matches!(
        exchange("admin:cache.purge", resource).build(Algorithm::Es256MlDsa87, sk()),
        Err(MintError::Claims(ClaimsError::Invalid))
      ),
      "{resource}"
    );
  }

  assert!(matches!(
    sudo().build(Algorithm::Es256MlDsa87, dk()),
    Err(MintError::KeyRole)
  ));
  assert!(matches!(
    sudo().lifetime(61).build(Algorithm::Es256MlDsa87, sk()),
    Err(MintError::Lifetime(_))
  ));
  for htu in [
    "https://admin.elide.cloud/v1/cache/purge?force=1",
    "https://admin.elide.cloud/#x",
    "",
  ] {
    let builder = SudoTokenBuilder::direct(sub(), "https://admin.elide.cloud", IAT, jti(), "POST", htu);
    assert!(
      matches!(builder.build(Algorithm::Es256MlDsa87, sk()), Err(MintError::Claims(_))),
      "{htu}"
    );
  }
  let bad_scope = exchange("a  b", ADMIN);
  assert!(matches!(
    bad_scope.build(Algorithm::Es256MlDsa87, sk()),
    Err(MintError::Claims(_))
  ));
}

#[test]
fn exchange_request_bodies() {
  // `scope` and `resource` come from the token, so the request cannot ask for anything else.
  let finish = |builder: SudoTokenBuilder| {
    builder
      .build(Algorithm::Es256MlDsa87, sk())
      .unwrap()
      .finish(&[1; 64], &[2; 4627])
      .unwrap()
  };
  let token = finish(exchange("admin:cache.purge", ADMIN));
  assert_eq!(
    exchange_request_body(&token).unwrap(),
    format!(
      "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token={token}\
       &subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt&scope=admin%3Acache.purge\
       &resource=https%3A%2F%2Fadmin.elide.cloud"
    )
  );
  // Under Miri, each finished token costs about 15 s on CI: one is enough there.
  if cfg!(miri) {
    return;
  }
  let two = exchange_request_body(&finish(exchange("a b", "https://localhost:8443"))).unwrap();
  assert!(two.contains("&scope=a%20b&"));
  assert!(two.ends_with("&resource=https%3A%2F%2Flocalhost%3A8443"));
  // Only a sudo token in the exchange form.
  let direct = finish(sudo());
  for token in [direct.as_str(), "a.b.c", ""] {
    assert!(
      matches!(exchange_request_body(token), Err(MintError::ExchangeToken)),
      "{token}"
    );
  }
}

#[test]
fn dpop_proofs() {
  let unsigned = dpop("https://api.elide.cloud/v1/x").nonce("n-1").build().unwrap();
  assert_eq!(unsigned.alg(), Algorithm::Es256);
  assert_eq!(unsigned.jwk(), &p256(5));
  let token = unsigned.clone().finish(&[4; 64]).unwrap();
  let decoded = decode_unverified::<DpopProofClaims>(&Compact::split(&token).unwrap()).unwrap();
  assert_eq!(decoded.claims().ath, ath("a.b.c"));
  assert_eq!(decoded.claims().nonce.as_deref(), Some("n-1"));
  assert_eq!(
    decoded.header().to_json(),
    keris_core::DpopHeader::new(p256(5)).unwrap().to_json()
  );
  for len in [0, 63, 65, 96] {
    assert!(
      matches!(unsigned.clone().finish(&vec![0; len]), Err(MintError::Signature)),
      "{len}"
    );
  }
  assert!(matches!(
    dpop("https://api.elide.cloud/v1/x#f").build(),
    Err(MintError::Claims(_))
  ));
  let p384 = EcPublicJwk::new(Curve::P384, &[1; 48], &[1; 48]).unwrap();
  let jti = DpopJti::from_random_bytes(&[3; 8]).unwrap();
  let wrong_curve = DpopProofBuilder::new(p384, jti, "GET", "https://a/b", IAT, "a.b.c").build();
  assert!(matches!(wrong_curve, Err(MintError::Header(HeaderError::Key))));
}

/// Signers that fail, or hold a key other than the one in the header.
struct Refusing;

#[derive(Debug, thiserror::Error)]
#[error("user declined")]
struct Declined;

impl CompositeSigner for Refusing {
  fn alg(&self) -> Algorithm {
    Algorithm::Es256MlDsa87
  }
  fn kid(&self) -> CompositeKeyId {
    dk()
  }
  fn sign(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>, SignerError> {
    Err(SignerError::new(Declined))
  }
}

impl SshSigner for Refusing {
  fn public_key(&self) -> SshPublicKey {
    ssh_key(2)
  }
  fn sign(&self, _: &[u8]) -> Result<SshSignature, SignerError> {
    Ok(ssh_signature())
  }
}

impl Es256Signer for Refusing {
  fn public_jwk(&self) -> EcPublicJwk {
    p256(6)
  }
  fn sign(&self, _: &[u8]) -> Result<[u8; 64], SignerError> {
    Ok([0; 64])
  }
}

#[test]
fn signer_errors_and_mismatches_surface() {
  let error = device()
    .build(Algorithm::Es256MlDsa87, dk())
    .unwrap()
    .sign_with(&Refusing)
    .unwrap_err();
  let MintError::Signer(signer) = &error else {
    panic!("{error:?}")
  };
  let source = std::error::Error::source(signer).unwrap();
  assert_eq!(source.to_string(), "user declined");
  // The signer's kid is the device key, not the sudo key the header names.
  let sudo = sudo().build(Algorithm::Es256MlDsa87, sk()).unwrap();
  assert!(matches!(sudo.sign_with(&Refusing), Err(MintError::Signature)));
  let es384 = device().build(Algorithm::Es384MlDsa87, dk()).unwrap();
  assert!(matches!(es384.sign_with(&Refusing), Err(MintError::Signature)));
  // SSH and DPoP signers whose keys are not the header's.
  assert!(matches!(
    ssh_builder().build(&ssh_key(1)).unwrap().sign_with(&Refusing),
    Err(MintError::Signature)
  ));
  assert!(matches!(
    dpop("https://a/b").build().unwrap().sign_with(&Refusing),
    Err(MintError::Signature)
  ));
}
