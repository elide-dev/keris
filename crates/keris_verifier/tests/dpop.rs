//! The DPoP binding profile: the vector's bound SSH token with its proof, and each item of RFC
//! 9449 section 4.3 failing in turn with fresh proofs.
//!
//! Under Miri, each Ed25519 or P-256 verification takes minutes, so only the parse checks run
//! there; everything runs natively and on WASM.
#![cfg(feature = "ssh")]

use keris_core::{SshPublicKey, Subject, TokenType, base64url};
use keris_verifier::{
  Context, DpopProof, DpopVerified, HttpRequest, Scheme, SshAccount, SshToken, VerifyError, classify,
};
use serde_json::Value;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const VECTORS: &str = include_str!("../../../vectors/elide-cloud-token-vectors.json");
const IAT: u64 = 1_797_019_740;
/// The proof's `iat`.
const PROOF_IAT: u64 = IAT + 10;
const API: &str = "https://api.elide.cloud";
const URI: &str = "https://api.elide.cloud/v1/projects/elide-dev/elide";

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

  pub(super) fn bound() -> String {
    text("/tier2_dpop/bound_ssh_token/token")
  }

  pub(super) fn vector_proof() -> String {
    text("/tier2_dpop/proof/token")
  }

  pub(super) fn keys() -> Vec<SshPublicKey> {
    vec![text("/ssh_public_key").parse().unwrap()]
  }

  pub(super) fn get(uri: &str) -> HttpRequest<'_> {
    HttpRequest {
      method: "GET",
      target_uri: uri,
      content_digest: None,
      body: None,
    }
  }

  /// Verifies `token` under `DPoP` with `proof`.
  pub(super) fn verify(
    token: &str,
    proof: &str,
    now: u64,
    request: &HttpRequest<'_>,
    nonces: &[&str],
  ) -> Result<DpopVerified, VerifyError> {
    let keys = keys();
    let account = SshAccount {
      sub: Subject::github(171_284).unwrap(),
      login: "sgammon",
      keys: &keys,
    };
    let proof = DpopProof::parse(&[proof])?;
    SshToken::parse(token)?.verify_dpop(&account, &Context::new(now, API), &proof, request, nonces)
  }

  /// The token with one segment's decoded JSON text edited, signature unchanged.
  pub(super) fn with_segment(token: &str, index: usize, from: &str, to: &str) -> String {
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    let json = String::from_utf8(base64url::decode(&parts[index]).unwrap()).unwrap();
    let edited = json.replacen(from, to, 1);
    assert_ne!(edited, json, "{from}");
    parts[index] = base64url::encode(edited.as_bytes());
    parts.join(".")
  }
}
use support::*;

#[test]
fn the_scheme_decides_the_path() {
  assert_eq!(classify("DPoP", &bound()), Ok(TokenType::Ssh));
  assert_eq!(classify("DPoP", &vector_proof()), Err(VerifyError::TypeMismatch));
  assert_eq!(
    VerifyError::DpopNonce.challenge(Scheme::Dpop).www_authenticate(),
    r#"DPoP error="use_dpop_nonce", algs="ES256""#
  );
}

#[test]
fn a_proof_must_be_one_well_formed_dpop_jwt() {
  let proof = vector_proof();
  let header_with_d = with_segment(&proof, 0, r#""kty":"EC""#, r#""kty":"EC","d":"AAAA""#);
  let tier1 = text("/tier1_ssh_token/token");
  for (name, values) in [
    ("no field", vec![]),
    ("two fields", vec![proof.as_str(), proof.as_str()]),
    ("a token, not a proof", vec![tier1.as_str()]),
    ("private key in jwk", vec![header_with_d.as_str()]),
  ] {
    assert_eq!(DpopProof::parse(&values).err(), Some(VerifyError::DpopProof), "{name}");
  }
  for (from, to) in [
    (r#""typ":"dpop+jwt""#, r#""typ":"jwt""#),
    (r#""alg":"ES256""#, r#""alg":"ES384""#),
    (r#""crv":"P-256""#, r#""crv":"P-384""#),
  ] {
    let edited = with_segment(&proof, 0, from, to);
    assert_eq!(DpopProof::parse(&[&edited]).err(), Some(VerifyError::DpopProof), "{to}");
  }
  for (from, to) in [(r#""ath":"#, r#""xath":"#), (r#""htm":"GET""#, r#""htm":"""#)] {
    let edited = with_segment(&proof, 1, from, to);
    assert_eq!(DpopProof::parse(&[&edited]).err(), Some(VerifyError::DpopProof), "{to}");
  }
  assert!(format!("{:?}", DpopProof::parse(&[&proof]).unwrap()).starts_with("DpopProof"));
}

/// Proofs signed and verified: too slow for Miri.
#[cfg(test)]
mod signed {
  // A glob import of the parent would make `test` ambiguous in a JS host; name it here too.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  use keris_core::claims::Confirmation;
  use keris_minter::software::{SoftwareP256Key, SoftwareSshKey, vector_seed};
  use keris_minter::{DpopJti, DpopProofBuilder, Jti, SshTokenBuilder};

  use super::*;

  fn delegated() -> SoftwareP256Key {
    SoftwareP256Key::from_seed(&vector_seed("delegated key")).unwrap()
  }

  /// A fresh proof for `token` by `key`, for `GET` on `htu`.
  fn proof(key: &SoftwareP256Key, token: &str, htm: &str, htu: &str, iat: u64, nonce: Option<&str>) -> String {
    let builder = DpopProofBuilder::new(
      key.public_jwk().clone(),
      DpopJti::from_random_bytes(&[0x42; 8]).unwrap(),
      htm,
      htu,
      iat,
      token,
    );
    let builder = match nonce {
      Some(nonce) => builder.nonce(nonce),
      None => builder,
    };
    builder.build().unwrap().sign_with(key).unwrap()
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "Ed25519 and P-256 under Miri take minutes per operation; see the module docs"
  )]
  fn the_vector_token_verifies_with_its_proof() {
    let verified = verify(&bound(), &vector_proof(), PROOF_IAT, &get(URI), &[]).unwrap();
    let key = verified.proof_replay_key();
    assert_eq!(key.typ, TokenType::DpopProof);
    assert_eq!(key.jti, text("/tier2_dpop/proof/payload/jti"));
    assert_eq!(key.record_until, PROOF_IAT + 60);
    assert!(format!("{verified:?}").contains("proof_replay_key"));
    let token = verified.proof_consumed(true).unwrap();
    assert!(matches!(token.claims().cnf, Some(Confirmation::Jkt(_))));

    let again = verify(&bound(), &vector_proof(), PROOF_IAT, &get(URI), &[]).unwrap();
    assert_eq!(again.proof_consumed(false).err(), Some(VerifyError::DpopProof));
    let unrecorded = verify(&bound(), &vector_proof(), PROOF_IAT, &get(URI), &[]).unwrap();
    assert_eq!(unrecorded.into_token().claims().preferred_username, "sgammon");
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "Ed25519 and P-256 under Miri take minutes per operation; see the module docs"
  )]
  fn the_token_must_be_dpop_bound_and_the_proof_by_its_key() {
    // An unbound token under DPoP, with a proof made for it.
    let unbound = text("/tier1_ssh_token/token");
    let for_unbound = proof(&delegated(), &unbound, "GET", URI, PROOF_IAT, None);
    assert_eq!(
      verify(&unbound, &for_unbound, PROOF_IAT, &get(URI), &[]).err(),
      Some(VerifyError::Binding)
    );
    // A valid proof by a key the token does not name.
    let other = SoftwareP256Key::from_seed(&vector_seed("another delegated key")).unwrap();
    let by_other = proof(&other, &bound(), "GET", URI, PROOF_IAT, None);
    assert_eq!(
      verify(&bound(), &by_other, PROOF_IAT, &get(URI), &[]).err(),
      Some(VerifyError::Binding)
    );
    // The same proof with the token's key swapped into its header no longer verifies.
    let spliced = with_segment(
      &by_other,
      0,
      &base64url::encode(other.public_jwk().x()),
      &base64url::encode(delegated().public_jwk().x()),
    );
    assert_eq!(
      verify(&bound(), &spliced, PROOF_IAT, &get(URI), &[]).err(),
      Some(VerifyError::DpopProof)
    );
    // The bound token is refused under Bearer.
    let keys = keys();
    let account = SshAccount {
      sub: Subject::github(171_284).unwrap(),
      login: "sgammon",
      keys: &keys,
    };
    assert_eq!(
      SshToken::parse(&bound())
        .unwrap()
        .verify(&account, &Context::new(PROOF_IAT, API))
        .err(),
      Some(VerifyError::Binding)
    );
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "Ed25519 and P-256 under Miri take minutes per operation; see the module docs"
  )]
  fn the_signature_must_verify() {
    let proof = vector_proof();
    let (input, signature) = proof.rsplit_once('.').unwrap();
    let mut bytes = base64url::decode(signature).unwrap();
    bytes[40] ^= 1;
    let tampered = format!("{input}.{}", base64url::encode(&bytes));
    let edited = with_segment(&proof, 1, r#""htm":"GET""#, r#""htm":"PUT""#);
    for bad in [tampered, edited] {
      assert_eq!(
        verify(&bound(), &bad, PROOF_IAT, &get(URI), &[]).err(),
        Some(VerifyError::DpopProof)
      );
    }
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "Ed25519 and P-256 under Miri take minutes per operation; see the module docs"
  )]
  fn htm_and_htu_must_match_the_request() {
    let proof = vector_proof();
    // The query and fragment are left out of htu.
    for uri in [URI, &format!("{URI}?page=2"), &format!("{URI}#x")] {
      assert!(verify(&bound(), &proof, PROOF_IAT, &get(uri), &[]).is_ok(), "{uri}");
    }
    // No normalization: htu must equal the request's URI byte for byte.
    for uri in [
      "https://api.elide.cloud/v1/projects/elide-dev/elide/",
      "https://API.elide.cloud/v1/projects/elide-dev/elide",
      "https://api.elide.cloud:443/v1/projects/elide-dev/elide",
      "https://api.elide.cloud/v1/projects/elide-dev/%65lide",
      "https://api.elide.cloud/v1/projects/elide-dev",
    ] {
      assert_eq!(
        verify(&bound(), &proof, PROOF_IAT, &get(uri), &[]).err(),
        Some(VerifyError::DpopProof),
        "{uri}"
      );
    }
    for method in ["POST", "get", "HEAD"] {
      let request = HttpRequest { method, ..get(URI) };
      assert_eq!(
        verify(&bound(), &proof, PROOF_IAT, &request, &[]).err(),
        Some(VerifyError::DpopProof),
        "{method}"
      );
    }
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "Ed25519 and P-256 under Miri take minutes per operation; see the module docs"
  )]
  fn iat_must_be_within_60_seconds() {
    let proof = vector_proof();
    for (now, ok) in [
      (PROOF_IAT, true),
      (PROOF_IAT + 60, true),
      (PROOF_IAT + 61, false),
      (PROOF_IAT - 60, true),
      (PROOF_IAT - 61, false),
    ] {
      let result = verify(&bound(), &proof, now, &get(URI), &[]);
      assert_eq!(result.err(), (!ok).then_some(VerifyError::DpopProof), "{now}");
    }
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "Ed25519 and P-256 under Miri take minutes per operation; see the module docs"
  )]
  fn the_nonce_must_be_one_the_server_accepts() {
    let key = delegated();
    let with_nonce = proof(&key, &bound(), "GET", URI, PROOF_IAT, Some("n-2"));
    for (proof, nonces, expected) in [
      (vector_proof(), &[][..], None),
      (vector_proof(), &["n-2"][..], Some(VerifyError::DpopNonce)),
      (with_nonce.clone(), &["n-1", "n-2"][..], None),
      (with_nonce.clone(), &["n-3"][..], Some(VerifyError::DpopNonce)),
      // A nonce the server did not ask for is ignored.
      (with_nonce, &[][..], None),
    ] {
      assert_eq!(
        verify(&bound(), &proof, PROOF_IAT, &get(URI), nonces).err(),
        expected,
        "{nonces:?}"
      );
    }
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "Ed25519 and P-256 under Miri take minutes per operation; see the module docs"
  )]
  fn ath_must_be_the_hash_of_this_token() {
    let key = delegated();
    let ssh_key = SoftwareSshKey::from_seed(&vector_seed("ssh key")).unwrap();
    // Another bound token for the same delegated key: the vector proof is not for it.
    let other = SshTokenBuilder::new(
      Subject::github(171_284).unwrap(),
      "sgammon",
      API,
      IAT,
      Jti::from_random_bytes(&[6; 16]).unwrap(),
    )
    .lifetime(86_400)
    .dpop_bound(key.public_jwk())
    .unwrap()
    .build(ssh_key.public_key())
    .unwrap()
    .sign_with(&ssh_key)
    .unwrap();
    assert_eq!(
      verify(&other, &vector_proof(), PROOF_IAT, &get(URI), &[]).err(),
      Some(VerifyError::DpopProof)
    );
    let fresh = proof(&key, &other, "GET", URI, PROOF_IAT, None);
    assert!(verify(&other, &fresh, PROOF_IAT, &get(URI), &[]).is_ok());
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "Ed25519 and P-256 under Miri take minutes per operation; see the module docs"
  )]
  fn the_token_checks_still_apply() {
    let proof = vector_proof();
    // A day and a minute after the token's iat, the token itself has expired.
    let late = IAT + 86_400 + 61;
    let late_proof = proof_at(late);
    assert_eq!(
      verify(&bound(), &late_proof, late, &get(URI), &[]).err(),
      Some(VerifyError::Time)
    );
    let keys: Vec<SshPublicKey> = Vec::new();
    let account = SshAccount {
      sub: Subject::github(171_284).unwrap(),
      login: "sgammon",
      keys: &keys,
    };
    let parsed = DpopProof::parse(&[&proof]).unwrap();
    assert_eq!(
      SshToken::parse(&bound())
        .unwrap()
        .verify_dpop(&account, &Context::new(PROOF_IAT, API), &parsed, &get(URI), &[])
        .err(),
      Some(VerifyError::UnknownKey)
    );
  }

  fn proof_at(iat: u64) -> String {
    proof(&delegated(), &bound(), "GET", URI, iat, None)
  }
}
