//! SSH tokens against the committed vectors, one per SSH key type: each verifies, and each
//! mutation fails with the error the specification's check order gives. The key-type vectors
//! are built by `vectors/gen_vectors.py` from the OpenSSH wire formats, independently of this
//! crate.
//!
//! Under Miri each signature verification takes minutes, so only the parse-only checks run
//! there; everything runs natively and on WASM.
#![cfg(feature = "ssh")]

use keris_core::{Namespace, SshPublicKey, SshSig, SshSignature, Subject, base64url};
use keris_verifier::{Context, SshAccount, SshToken, Verified, VerifyError};
use serde_json::Value;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const VECTORS: &str = include_str!("../../../vectors/elide-cloud-token-vectors.json");
const IAT: u64 = 1_797_019_740;
const API: &str = "https://api.elide.cloud";
const LOGIN: &str = "sgammon";
const ALGS: [&str; 6] = [
  "SSHSIG-ECDSA-P256",
  "SSHSIG-ECDSA-P384",
  "SSHSIG-ECDSA-P521",
  "SSHSIG-SK-ED25519",
  "SSHSIG-SK-ECDSA-P256",
  "SSHSIG-RSA-SHA512",
];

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

  pub(super) fn sub() -> Subject {
    Subject::github(171_284).unwrap()
  }

  /// Every SSH key of the vectors: the Ed25519 key and one per other key type.
  pub(super) fn all_keys() -> Vec<SshPublicKey> {
    let mut keys = vec![text("/ssh_public_key").parse().unwrap()];
    keys.extend(
      ALGS
        .iter()
        .map(|alg| text(&format!("/ssh_key_types/{alg}/public_key")).parse().unwrap()),
    );
    keys
  }

  /// `(alg, token)` for the Ed25519 vector and every key-type vector.
  pub(super) fn tokens() -> Vec<(String, String)> {
    let mut tokens = vec![("SSHSIG-ED25519".to_owned(), text("/tier1_ssh_token/token"))];
    tokens.extend(
      ALGS
        .iter()
        .map(|alg| ((*alg).to_owned(), text(&format!("/ssh_key_types/{alg}/token")))),
    );
    tokens
  }

  pub(super) fn verify(
    token: &str,
    keys: &[SshPublicKey],
    context: &Context<'_>,
  ) -> Result<Verified<keris_core::claims::SshClaims>, VerifyError> {
    let account = SshAccount {
      sub: sub(),
      login: LOGIN,
      keys,
    };
    SshToken::parse(token)?.verify(&account, context)
  }

  /// The token's SSHSIG.
  pub(super) fn sshsig(token: &str) -> SshSig {
    SshSig::parse(&base64url::decode(token.rsplit_once('.').unwrap().1).unwrap()).unwrap()
  }

  /// The token with its signature segment replaced.
  pub(super) fn with_signature_bytes(token: &str, signature: &[u8]) -> String {
    format!("{}.{}", token.rsplit_once('.').unwrap().0, base64url::encode(signature))
  }

  /// The token with its SSHSIG's raw signature blob edited, re-assembled without any check.
  pub(super) fn with_raw_sshsig(token: &str, edit: impl FnOnce(&mut Vec<u8>)) -> String {
    let mut bytes = base64url::decode(token.rsplit_once('.').unwrap().1).unwrap();
    edit(&mut bytes);
    with_signature_bytes(token, &bytes)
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

  /// Splits an SSH string off the front of `bytes`.
  pub(super) fn ssh_string(bytes: &[u8]) -> (&[u8], &[u8]) {
    let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
    (&bytes[4..4 + len], &bytes[4 + len..])
  }

  pub(super) fn put_string(out: &mut Vec<u8>, value: &[u8]) {
    out.extend(u32::try_from(value.len()).unwrap().to_be_bytes());
    out.extend(value);
  }
}

use support::*;

#[test]
#[cfg_attr(
  miri,
  ignore = "SSH signature verification under Miri takes minutes per key type; cryptographic backends are tested natively and on WASM"
)]
fn every_ssh_key_type_verifies() {
  let keys = all_keys();
  let context = Context::new(IAT, API);
  for (alg, token) in tokens() {
    let verified = verify(&token, &keys, &context).unwrap_or_else(|e| panic!("{alg}: {e:?}"));
    assert_eq!(verified.header().alg().as_str(), alg);
    assert_eq!(verified.claims().preferred_username, LOGIN);
    // Each key alone is enough; any other key alone is not.
    let parsed = SshToken::parse(&token).unwrap();
    let own: Vec<_> = keys
      .iter()
      .filter(|k| k.fingerprint() == *parsed.kid())
      .cloned()
      .collect();
    let others: Vec<_> = keys
      .iter()
      .filter(|k| k.fingerprint() != *parsed.kid())
      .cloned()
      .collect();
    assert_eq!(own.len(), 1);
    assert!(verify(&token, &own, &context).is_ok(), "{alg}");
    assert_eq!(
      verify(&token, &others, &context).err(),
      Some(VerifyError::UnknownKey),
      "{alg}"
    );
    assert_eq!(
      verify(&token, &[], &context).err(),
      Some(VerifyError::UnknownKey),
      "{alg}"
    );
  }
}

/// "With a FIDO-backed SSH key, every token needs a touch." These signatures are valid
/// (`ssh-keygen -Y verify` accepts them) but carry user verification without user presence.
#[test]
#[cfg_attr(
  miri,
  ignore = "SSH signature verification under Miri takes minutes per key type; cryptographic backends are tested natively and on WASM"
)]
fn fido_signatures_without_user_presence_are_refused() {
  let keys = all_keys();
  for alg in ["SSHSIG-SK-ED25519", "SSHSIG-SK-ECDSA-P256"] {
    let token = text(&format!("/ssh_key_types/no_user_presence/{alg}/token"));
    let result = verify(&token, &keys, &Context::new(IAT, API));
    assert_eq!(result.err(), Some(VerifyError::Signature), "{alg}");
  }
}

#[test]
#[cfg_attr(
  miri,
  ignore = "SSH signature verification under Miri takes minutes per key type; cryptographic backends are tested natively and on WASM"
)]
fn any_change_to_the_signature_or_signed_bytes_is_refused() {
  let keys = all_keys();
  let context = Context::new(IAT, API);
  for (alg, token) in tokens() {
    let fido = alg.contains("-SK-");
    // The last signature byte, or for FIDO keys the counter, then the flags (keeping presence).
    let mut positions = vec![1];
    if fido {
      positions = vec![6, 1, 5];
    }
    for from_end in positions {
      let bad = with_raw_sshsig(&token, |s| {
        let i = s.len() - from_end;
        s[i] ^= if fido && from_end == 5 { 0x04 } else { 0x01 };
      });
      assert_eq!(
        verify(&bad, &keys, &context).err(),
        Some(VerifyError::Signature),
        "{alg} {from_end}"
      );
    }
    let bad = with_segment(&token, 1, "\"aud\":\"https://api", "\"aud\":\"https://apx");
    assert_eq!(
      verify(&bad, &keys, &context).err(),
      Some(VerifyError::Signature),
      "{alg}"
    );
  }
}

#[test]
#[cfg_attr(
  miri,
  ignore = "SSH signature verification under Miri takes minutes per key type; cryptographic backends are tested natively and on WASM"
)]
fn the_account_must_be_the_one_the_token_names() {
  let keys = all_keys();
  let token = text("/tier1_ssh_token/token");
  let context = Context::new(IAT, API);
  // GitHub logins are case-insensitive.
  let account = SshAccount {
    sub: sub(),
    login: "SGammon",
    keys: &keys,
  };
  assert!(SshToken::parse(&token).unwrap().verify(&account, &context).is_ok());
  for account in [
    SshAccount {
      sub: sub(),
      login: "sgammon2",
      keys: &keys,
    },
    SshAccount {
      sub: Subject::github(1).unwrap(),
      login: LOGIN,
      keys: &keys,
    },
  ] {
    let result = SshToken::parse(&token).unwrap().verify(&account, &context);
    assert_eq!(result.err(), Some(VerifyError::Subject));
  }
  assert_eq!(SshToken::parse(&token).unwrap().claimed_subject(), sub());
}

#[test]
#[cfg_attr(
  miri,
  ignore = "SSH signature verification under Miri takes minutes per key type; cryptographic backends are tested natively and on WASM"
)]
fn the_header_must_name_the_signing_key() {
  let keys = all_keys();
  let context = Context::new(IAT, API);
  let token = text("/tier1_ssh_token/token");
  // `kid` of another account key, which did not sign: the SSHSIG's key is not the one named.
  let other = keys[1].fingerprint().to_string();
  let ed25519 = keys[0].fingerprint().to_string();
  let bad = with_segment(&token, 0, &ed25519, &other);
  assert_eq!(verify(&bad, &keys, &context).err(), Some(VerifyError::UnknownKey));
  // `alg` of another key type than the SSHSIG's key.
  let bad = with_segment(&token, 0, "SSHSIG-ED25519", "SSHSIG-ECDSA-P256");
  assert_eq!(SshToken::parse(&bad).err(), Some(VerifyError::Algorithm));
  // A composite `alg` is not on the SSH allowlist.
  let bad = with_segment(&token, 0, "SSHSIG-ED25519", "ES256+ML-DSA-87");
  assert_eq!(SshToken::parse(&bad).err(), Some(VerifyError::Algorithm));
}

#[test]
fn the_namespace_must_be_the_ssh_token_one() {
  let token = text("/tier1_ssh_token/token");
  let sig = sshsig(&token);
  let other = SshSig::new(sig.public_key().clone(), Namespace::Enroll, sig.signature().clone()).unwrap();
  let bad = with_signature_bytes(&token, &other.to_bytes());
  assert_eq!(SshToken::parse(&bad).err(), Some(VerifyError::Signature));
}

#[test]
#[cfg_attr(
  miri,
  ignore = "SSH signature verification under Miri takes minutes per key type; cryptographic backends are tested natively and on WASM"
)]
fn ecdsa_integers_must_be_minimal() {
  let keys = all_keys();
  let token = text("/ssh_key_types/SSHSIG-ECDSA-P256/token");
  let sig = sshsig(&token);
  let (alg, rest) = ssh_string(sig.signature().blob());
  let (inner, _) = ssh_string(rest);
  let (r, rest) = ssh_string(inner);
  let (s, _) = ssh_string(rest);
  // The same R and S, R with a redundant leading zero byte.
  let mut padded = Vec::new();
  put_string(&mut padded, &[&[0u8][..], r].concat());
  put_string(&mut padded, s);
  let mut blob = Vec::new();
  put_string(&mut blob, alg);
  put_string(&mut blob, &padded);
  let signature = SshSignature::from_blob(&blob).unwrap();
  let bad = SshSig::new(sig.public_key().clone(), Namespace::Jwt, signature).unwrap();
  let bad = with_signature_bytes(&token, &bad.to_bytes());
  assert_eq!(
    verify(&bad, &keys, &Context::new(IAT, API)).err(),
    Some(VerifyError::Signature)
  );
}

#[test]
fn rsa_signatures_must_use_sha_512() {
  let token = text("/ssh_key_types/SSHSIG-RSA-SHA512/token");
  for alg in [&b"rsa-sha2-256"[..], b"ssh-rsa"] {
    let bad = with_raw_sshsig(&token, |s| {
      let at = s.windows(12).position(|w| w == b"rsa-sha2-512").unwrap();
      s.splice(
        at - 4..at + 12,
        [&u32::try_from(alg.len()).unwrap().to_be_bytes()[..], alg].concat(),
      );
      // The SSHSIG's signature string grows or shrinks with the name: fix its length.
      let sig_len_at = at - 8;
      let len = u32::from_be_bytes(s[sig_len_at..sig_len_at + 4].try_into().unwrap());
      let new = len - 12 + u32::try_from(alg.len()).unwrap();
      s[sig_len_at..sig_len_at + 4].copy_from_slice(&new.to_be_bytes());
    });
    assert_eq!(SshToken::parse(&bad).err(), Some(VerifyError::Algorithm));
  }
}

#[test]
#[cfg_attr(
  miri,
  ignore = "SSH signature verification under Miri takes minutes per key type; cryptographic backends are tested natively and on WASM"
)]
fn time_audience_and_binding() {
  let keys = all_keys();
  let token = text("/tier1_ssh_token/token");
  let exp = IAT + 600;
  for (now, ok) in [(exp + 60, true), (exp + 61, false), (IAT - 60, true), (IAT - 61, false)] {
    let result = verify(&token, &keys, &Context::new(now, API));
    assert_eq!(result.err(), (!ok).then_some(VerifyError::Time), "{now}");
  }
  for audience in [
    "https://api.elide.cloud/",
    "https://API.elide.cloud",
    "https://cache.elide.cloud",
  ] {
    assert_eq!(
      verify(&token, &keys, &Context::new(IAT, audience)).err(),
      Some(VerifyError::Audience)
    );
  }
  // A DPoP-bound token is refused under Bearer: it needs its proof (tests/dpop.rs).
  let bound = text("/tier2_dpop/bound_ssh_token/token");
  assert_eq!(
    verify(&bound, &keys, &Context::new(IAT, API)).err(),
    Some(VerifyError::Binding)
  );
}

#[test]
fn other_token_types_are_not_ssh_tokens() {
  for pointer in [
    "/enrollment_statement/token",
    "/tier3_device_token/token",
    "/tier2_dpop/proof/token",
  ] {
    assert_eq!(
      SshToken::parse(&text(pointer)).err(),
      Some(VerifyError::TypeMismatch),
      "{pointer}"
    );
  }
  let debug = format!("{:?}", SshToken::parse(&text("/tier1_ssh_token/token")).unwrap());
  assert!(!debug.contains("sgammon"), "{debug}");
}
