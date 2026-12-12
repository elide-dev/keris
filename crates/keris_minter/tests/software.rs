//! Minting with the software test keys against the committed vectors: keys rebuilt from the
//! vector seeds, Ed25519-signed tokens reproduced byte for byte, and randomized tokens minted
//! with the vector claims and checked by verifying their signatures.
#![cfg(feature = "software-keys")]

use base64ct::{Base64, Encoding};
use keris_core::claims::{
  DeviceClaims, DeviceInfo, DpopProofClaims, EnrollmentClaims, EnrollmentKeys, Platform, SshClaims, SudoClaims,
};
use keris_core::{Claims, Compact, CompositePublicKey, KeyRole, Subject, TokenType, base64url, decode_unverified};
use keris_minter::software::{SoftwareCompositeKey, SoftwareP256Key, SoftwareSshKey, vector_seed};
use keris_minter::{
  CompositeSigner, DeviceTokenBuilder, DpopJti, DpopProofBuilder, EnrollmentBuilder, Jti, SshTokenBuilder,
  SudoTokenBuilder,
};
use ml_dsa::{EncodedVerifyingKey, MlDsa87, VerifyingKey};
use p256::ecdsa::signature::Verifier;
use serde_json::Value;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const VECTORS: &str = include_str!("../../../vectors/elide-cloud-token-vectors.json");
const IAT: u64 = 1_797_019_740;

/// Fixtures that may fail loudly, as tests may (`clippy.toml` allows it only in test code).
#[cfg(test)]
mod support {
  use super::*;

  pub(super) fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
  }

  pub(super) fn text<'a>(v: &'a Value, pointer: &str) -> &'a str {
    v.pointer(pointer).and_then(Value::as_str).unwrap()
  }

  pub(super) fn signing_input(token: &str) -> String {
    Compact::split(token).unwrap().signing_input().to_owned()
  }

  pub(super) fn signature(token: &str) -> Vec<u8> {
    base64url::decode(Compact::split(token).unwrap().signature()).unwrap()
  }

  pub(super) fn jti(v: &Value, pointer: &str) -> Jti {
    Jti::from_random_bytes(&unhex(text(v, pointer))).unwrap()
  }

  pub(super) fn unhex(text: &str) -> Vec<u8> {
    let pair = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    text.as_bytes().chunks(2).map(pair).collect()
  }

  pub(super) fn sub() -> Subject {
    Subject::github(171_284).unwrap()
  }

  pub(super) fn ssh_key() -> SoftwareSshKey {
    SoftwareSshKey::from_seed(&vector_seed("ssh key")).unwrap()
  }

  pub(super) fn composite(role: KeyRole) -> SoftwareCompositeKey {
    SoftwareCompositeKey::vector_key(role).unwrap()
  }

  pub(super) fn delegated() -> SoftwareP256Key {
    SoftwareP256Key::from_seed(&vector_seed("delegated key")).unwrap()
  }

  /// Verifies a composite signature with both halves of `key`, the ML-DSA half with `context`.
  pub(super) fn verify_composite(key: &CompositePublicKey, message: &[u8], signature: &[u8], context: &[u8]) -> bool {
    let (ecdsa, ml_dsa) = signature.split_at(64);
    let sec1 = [&[4u8][..], key.ec().x(), key.ec().y()].concat();
    let ec_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap();
    let ec_ok = ec_key
      .verify(message, &p256::ecdsa::Signature::from_slice(ecdsa).unwrap())
      .is_ok();
    let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(key.pq().public_key()).unwrap();
    let pq_key = VerifyingKey::<MlDsa87>::decode(&encoded);
    let pq_sig = ml_dsa::Signature::<MlDsa87>::try_from(ml_dsa).unwrap();
    ec_ok && pq_key.verify_with_context(message, context, &pq_sig)
  }

  /// Checks a freshly minted composite token against the vector at `pointer`: identical
  /// signing input, a signature that verifies with the vector key, and the vector's own
  /// signature verifying with the same key under the right context and failing under another.
  pub(super) fn check_composite(v: &Value, pointer: &str, minted: &str, key: &SoftwareCompositeKey, typ: TokenType) {
    let vector = text(v, &format!("{pointer}/token"));
    assert_eq!(
      signing_input(minted),
      signing_input(vector),
      "{pointer}: header and payload"
    );
    let public = key.public_key();
    let message = signing_input(minted);
    let context = typ.ml_dsa_context();
    assert!(
      verify_composite(public, message.as_bytes(), &signature(minted), context),
      "{pointer}: minted"
    );
    assert!(
      verify_composite(public, message.as_bytes(), &signature(vector), context),
      "{pointer}: vector"
    );
    let wrong = if typ == TokenType::Sudo {
      TokenType::Device
    } else {
      TokenType::Sudo
    };
    assert!(
      !verify_composite(public, message.as_bytes(), &signature(vector), wrong.ml_dsa_context()),
      "{pointer}: context"
    );
    assert!(
      !verify_composite(public, message.as_bytes(), &signature(minted), wrong.ml_dsa_context()),
      "{pointer}: context"
    );
  }

  pub(super) fn decodes<C: Claims>(token: &str) -> C {
    decode_unverified::<C>(&Compact::split(token).unwrap())
      .unwrap()
      .into_parts()
      .1
  }
}

use support::*;

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA and Ed25519 under Miri take minutes per operation; cryptographic backends are tested natively and on WASM"
)]
fn rebuilt_keys_match_the_vectors() {
  let v = vectors();
  assert_eq!(
    ssh_key().public_key().fingerprint().to_string(),
    text(&v, "/ssh_fingerprint")
  );
  assert_eq!(
    ssh_key().public_key(),
    &keris_core::SshPublicKey::from_openssh(text(&v, "/ssh_public_key")).unwrap()
  );
  assert_eq!(
    composite(KeyRole::Device).kid().to_string(),
    text(&v, "/device_key/kid")
  );
  assert_eq!(composite(KeyRole::Sudo).kid().to_string(), text(&v, "/sudo_key/kid"));
  assert_eq!(
    delegated().public_jwk().jkt(),
    text(&v, "/tier2_dpop/bound_ssh_token/payload/cnf/jkt")
  );
  let proof_jwk = v.pointer("/tier2_dpop/proof/header/jwk").unwrap().to_string();
  assert_eq!(
    delegated().public_jwk(),
    &keris_core::EcPublicJwk::from_json(proof_jwk.as_bytes()).unwrap()
  );
}

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA and Ed25519 under Miri take minutes per operation; cryptographic backends are tested natively and on WASM"
)]
fn ed25519_signed_vectors_are_reproduced_byte_for_byte() {
  let v = vectors();
  let key = ssh_key();

  let tier1 = SshTokenBuilder::new(
    sub(),
    "sgammon",
    "https://api.elide.cloud",
    IAT,
    jti(&v, "/tier1_ssh_token/payload/jti"),
  )
  .build(key.public_key())
  .unwrap()
  .sign_with(&key)
  .unwrap();
  assert_eq!(tier1, text(&v, "/tier1_ssh_token/token"));

  let bound = SshTokenBuilder::new(
    sub(),
    "sgammon",
    "https://api.elide.cloud",
    IAT,
    jti(&v, "/tier2_dpop/bound_ssh_token/payload/jti"),
  )
  .lifetime(86_400)
  .dpop_bound(delegated().public_jwk())
  .unwrap()
  .build(key.public_key())
  .unwrap()
  .sign_with(&key)
  .unwrap();
  assert_eq!(bound, text(&v, "/tier2_dpop/bound_ssh_token/token"));

  let device = DeviceInfo::new("sam-mbp", Platform::MacOs).unwrap();
  let keys = EnrollmentKeys {
    dk: composite(KeyRole::Device).public_key().clone(),
    sk: composite(KeyRole::Sudo).public_key().clone(),
  };
  let enrollment = EnrollmentBuilder::new(
    sub(),
    "sgammon",
    "https://auth.elide.cloud/enroll",
    IAT,
    jti(&v, "/enrollment_statement/payload/jti"),
    device,
    keys,
  )
  .build_ssh(key.public_key())
  .unwrap()
  .sign_with(&key)
  .unwrap();
  assert_eq!(enrollment, text(&v, "/enrollment_statement/token"));

  // Each decodes as its type, with the right SSHSIG namespace.
  assert!(decodes::<SshClaims>(&tier1).cnf.is_none());
  assert!(decodes::<SshClaims>(&bound).cnf.is_some());
  let compact = Compact::split(&enrollment).unwrap();
  let decoded = decode_unverified::<EnrollmentClaims>(&compact).unwrap();
  assert_eq!(decoded.sshsig().unwrap().namespace(), keris_core::Namespace::Enroll);
}

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA and Ed25519 under Miri take minutes per operation; cryptographic backends are tested natively and on WASM"
)]
fn device_tokens_match_and_verify() {
  let v = vectors();
  let dk = composite(KeyRole::Device);
  for (pointer, aud) in [
    ("/tier3_device_token", "https://cache.elide.cloud"),
    ("/enrollment_pop_device_token", "https://auth.elide.cloud/enroll"),
  ] {
    let minted = DeviceTokenBuilder::new(sub(), aud, IAT, jti(&v, &format!("{pointer}/payload/jti")))
      .build(dk.alg(), dk.kid())
      .unwrap()
      .sign_with(&dk)
      .unwrap();
    check_composite(&v, pointer, &minted, &dk, TokenType::Device);
    decodes::<DeviceClaims>(&minted);
  }

  let der = Base64::decode_vec(text(&v, "/mtls/certificate_der_base64")).unwrap();
  let minted = DeviceTokenBuilder::new(
    sub(),
    "https://cache.elide.cloud",
    IAT,
    jti(&v, "/mtls/bound_device_token/payload/jti"),
  )
  .lifetime(600)
  .mtls_bound(&der)
  .build(dk.alg(), dk.kid())
  .unwrap()
  .sign_with(&dk)
  .unwrap();
  check_composite(&v, "/mtls/bound_device_token", &minted, &dk, TokenType::Device);
  assert!(decodes::<DeviceClaims>(&minted).cnf.is_some());
}

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA and Ed25519 under Miri take minutes per operation; cryptographic backends are tested natively and on WASM"
)]
fn sudo_token_matches_and_verifies() {
  let v = vectors();
  let sk = composite(KeyRole::Sudo);
  let minted = SudoTokenBuilder::direct(
    sub(),
    "https://admin.elide.cloud",
    IAT,
    jti(&v, "/tier4_sudo_token/payload/jti"),
    "POST",
    "https://admin.elide.cloud/v1/cache/purge",
  )
  .body(text(&v, "/tier4_request/body").as_bytes())
  .build(sk.alg(), sk.kid())
  .unwrap()
  .sign_with(&sk)
  .unwrap();
  check_composite(&v, "/tier4_sudo_token", &minted, &sk, TokenType::Sudo);
  decodes::<SudoClaims>(&minted);
  // The exchange form, for the scope and resource server the user approves, is the vector's.
  let exchange = SudoTokenBuilder::exchange(
    sub(),
    "https://auth.elide.cloud/token",
    IAT,
    jti(&v, "/token_exchange/exchange_sudo_token/payload/jti"),
    "admin:cache.purge",
    "https://admin.elide.cloud",
  )
  .build(sk.alg(), sk.kid())
  .unwrap();
  let minted = exchange.clone().sign_with(&sk).unwrap();
  check_composite(&v, "/token_exchange/exchange_sudo_token", &minted, &sk, TokenType::Sudo);
  // The device key cannot sign a sudo token.
  let dk = composite(KeyRole::Device);
  assert!(exchange.sign_with(&dk).is_err());
}

#[test]
#[cfg_attr(
  miri,
  ignore = "P-256 under Miri takes minutes per operation; cryptographic backends are tested natively and on WASM"
)]
fn dpop_proof_matches_and_verifies() {
  let v = vectors();
  let key = delegated();
  let bound = text(&v, "/tier2_dpop/bound_ssh_token/token");
  let minted = DpopProofBuilder::new(
    key.public_jwk().clone(),
    DpopJti::from_random_bytes(&unhex(text(&v, "/tier2_dpop/proof/payload/jti"))).unwrap(),
    "GET",
    "https://api.elide.cloud/v1/projects/elide-dev/elide",
    IAT + 10,
    bound,
  )
  .build()
  .unwrap()
  .sign_with(&key)
  .unwrap();
  let vector = text(&v, "/tier2_dpop/proof/token");
  assert_eq!(signing_input(&minted), signing_input(vector));
  let jwk = key.public_jwk();
  let sec1 = [&[4u8][..], jwk.x(), jwk.y()].concat();
  let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap();
  for token in [minted.as_str(), vector] {
    let sig = p256::ecdsa::Signature::from_slice(&signature(token)).unwrap();
    assert!(verifying.verify(signing_input(token).as_bytes(), &sig).is_ok());
  }
  assert_eq!(decodes::<DpopProofClaims>(&minted).ath, keris_core::ath(bound));
}

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA and Ed25519 under Miri take minutes per operation; cryptographic backends are tested natively and on WASM"
)]
fn a_device_key_renewal_fits_the_enrollment_limit() {
  let v = vectors();
  let dk = composite(KeyRole::Device);
  let device = DeviceInfo::new("sam-mbp", Platform::MacOs).unwrap();
  let keys = EnrollmentKeys {
    dk: dk.public_key().clone(),
    sk: composite(KeyRole::Sudo).public_key().clone(),
  };
  let renewal = EnrollmentBuilder::new(
    sub(),
    "sgammon",
    "https://auth.elide.cloud/enroll",
    IAT,
    jti(&v, "/enrollment_statement/payload/jti"),
    device,
    keys,
  )
  .build_renewal(dk.alg(), dk.kid())
  .unwrap()
  .sign_with(&dk)
  .unwrap();
  assert!(renewal.len() > keris_minter::MAX_TOKEN_BYTES);
  assert!(renewal.len() <= keris_minter::MAX_ENROLLMENT_BYTES);
  let compact = Compact::split_enrollment(&renewal).unwrap();
  let decoded = decode_unverified::<EnrollmentClaims>(&compact).unwrap();
  assert_eq!(decoded.claims().keys.dk, *dk.public_key());
  let message = compact.signing_input().as_bytes();
  let context = TokenType::Enrollment.ml_dsa_context();
  assert!(verify_composite(dk.public_key(), message, decoded.signature(), context));
}
