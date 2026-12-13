//! Device and sudo tokens against the committed vectors and the software test keys, through
//! every ML-DSA backend in this build: each vector verifies, and each mutation fails with the
//! error the specification's check order gives.
//!
//! Under Miri one ML-DSA-87 operation (key derivation or verification) takes minutes, so only
//! the checks that reject before any signature run there, with the public keys parsed rather
//! than derived. Every test runs natively and on WASM.

use keris_core::claims::{DeviceClaims, SudoClaims};
use keris_core::{CompositePublicKey, KeyRole, Subject, TokenType, base64url};
use keris_minter::software::SoftwareCompositeKey;
use keris_minter::{CompositeSigner, DeviceTokenBuilder, Jti, SudoTokenBuilder};
use keris_verifier::{
  Context, DeviceToken, HttpRequest, MlDsaBackend, PinnedKey, SudoToken, Verified, VerifyError, classify,
};
use proptest::prelude::*;
use serde_json::Value;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const VECTORS: &str = include_str!("../../../vectors/elide-cloud-token-vectors.json");
const IAT: u64 = 1_797_019_740;
const CACHE: &str = "https://cache.elide.cloud";
const ADMIN: &str = "https://admin.elide.cloud";
const PURGE: &str = "https://admin.elide.cloud/v1/cache/purge";
const BODY: &[u8] = br#"{"project":"elide-dev/elide","prefix":"ci/"}"#;

/// Fixtures that may fail loudly, as tests may (`clippy.toml` allows it only in test code).
#[cfg(test)]
mod support {
  use super::*;

  /// The vector file, parsed once per test process: each parse costs seconds under Miri.
  /// One top-level member of the vector file, parsed from its own text on first use: under Miri,
  /// parsing the whole 157 KB file costs about 15 s on CI.
  pub(super) fn vector(name: &str) -> &'static Value {
    static PARSED: std::sync::Mutex<Vec<(String, &'static Value)>> = std::sync::Mutex::new(Vec::new());
    let mut parsed = PARSED.lock().unwrap();
    if let Some((_, value)) = parsed.iter().find(|(parsed, _)| parsed == name) {
      return value;
    }
    let (_, rest) = VECTORS.split_once(&format!("\n  \"{name}\": ")).unwrap();
    let text = rest
      .split_once("\n  \"")
      .map_or_else(|| rest.rsplit_once("\n}").unwrap().0, |(member, _)| member);
    let value: &'static Value = Box::leak(Box::new(
      serde_json::from_str(text.trim_end().trim_end_matches(',')).unwrap(),
    ));
    parsed.push((name.to_owned(), value));
    value
  }

  pub(super) fn token(pointer: &str) -> String {
    let (name, rest) = pointer.trim_start_matches('/').split_once('/').unwrap();
    vector(name)
      .pointer(&format!("/{rest}"))
      .and_then(Value::as_str)
      .unwrap()
      .to_owned()
  }

  pub(super) fn key(role: KeyRole) -> SoftwareCompositeKey {
    SoftwareCompositeKey::vector_key(role).unwrap()
  }

  pub(super) fn sub() -> Subject {
    Subject::github(171_284).unwrap()
  }

  /// The vector's public key for `role`, parsed from the enrollment statement: cheaper than
  /// deriving the software key, which matters under Miri.
  pub(super) fn public(role: KeyRole) -> CompositePublicKey {
    let name = match role {
      KeyRole::Device => "dk",
      KeyRole::Sudo => "sk",
    };
    let json = vector("enrollment_statement")["payload"]["keys"][name].to_string();
    CompositePublicKey::from_json(json.as_bytes()).unwrap()
  }

  pub(super) fn pin(key: &CompositePublicKey) -> PinnedKey<'_> {
    PinnedKey {
      key,
      sub: sub(),
      expires_at: IAT + 86_400,
      revoked: false,
    }
  }

  pub(super) fn jti(byte: u8) -> Jti {
    Jti::from_random_bytes(&[byte; 16]).unwrap()
  }

  pub(super) fn request<'a>(method: &'a str, uri: &'a str, body: Option<&'a [u8]>) -> HttpRequest<'a> {
    HttpRequest {
      method,
      target_uri: uri,
      content_digest: body
        .map(|_| "sha-512=:fcSxdCGgB90A9t9CxcF5+qzjV1+/NppAd+xVFgRE921Pu9IBZhBreN6FLjoG5UrCbbzW3V//b+c9zJyVkqHrsA==:"),
      body,
    }
  }

  /// Verifies a device token and consumes it as fresh.
  pub(super) fn device(
    token: &str,
    pin: &PinnedKey<'_>,
    context: &Context<'_>,
  ) -> Result<Verified<DeviceClaims>, VerifyError> {
    DeviceToken::parse(token)?.verify(pin, context)?.consumed(true)
  }

  pub(super) fn sudo(
    token: &str,
    pin: &PinnedKey<'_>,
    context: &Context<'_>,
    request: &HttpRequest<'_>,
  ) -> Result<Verified<SudoClaims>, VerifyError> {
    SudoToken::parse(token)?.verify(pin, context, request)?.consumed(true)
  }

  /// The token with its signature bytes replaced by `edit(signature)`.
  pub(super) fn with_signature(token: &str, edit: impl FnOnce(&mut Vec<u8>)) -> String {
    let (input, signature) = token.rsplit_once('.').unwrap();
    let mut bytes = base64url::decode(signature).unwrap();
    edit(&mut bytes);
    format!("{input}.{}", base64url::encode(&bytes))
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

  /// Re-signs a device token's (edited) signing input with `key`.
  pub(super) fn resign(token: &str, key: &SoftwareCompositeKey) -> String {
    resign_with_context(token, key, TokenType::Device.ml_dsa_context())
  }

  /// Re-signs a token's signing input with `key`, with `context` as the ML-DSA context.
  pub(super) fn resign_with_context(token: &str, key: &SoftwareCompositeKey, context: &[u8]) -> String {
    let (input, _) = token.rsplit_once('.').unwrap();
    let signature = key.sign(input.as_bytes(), context).unwrap();
    format!("{input}.{}", base64url::encode(&signature))
  }

  /// A device token minted now with the vector device key.
  pub(super) fn mint_device(aud: &str, iat: u64) -> String {
    let device = key(KeyRole::Device);
    DeviceTokenBuilder::new(sub(), aud, iat, jti(7))
      .build(device.alg(), device.kid())
      .unwrap()
      .sign_with(&device)
      .unwrap()
  }
}

use support::*;

fn contexts(now: u64, audience: &str) -> Vec<Context<'_>> {
  MlDsaBackend::ALL
    .iter()
    .map(|backend| Context::new(now, audience).with_ml_dsa(*backend))
    .collect()
}

#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn every_device_vector_verifies_with_every_backend() {
  let device_key = key(KeyRole::Device);
  for (pointer, aud) in [
    ("/tier3_device_token/token", CACHE),
    ("/enrollment_pop_device_token/token", "https://auth.elide.cloud/enroll"),
    ("/epy/device_token/token", CACHE),
  ] {
    let token = token(pointer);
    for context in contexts(IAT, aud) {
      let verified = device(&token, &pin(device_key.public_key()), &context).unwrap();
      assert_eq!(verified.claims().aud, aud);
      assert_eq!(verified.header().kid().to_string(), device_key.kid().to_string());
    }
  }
}

#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn the_sudo_vector_verifies_with_its_request() {
  let sudo_key = key(KeyRole::Sudo);
  let token = token("/tier4_sudo_token/token");
  for context in contexts(IAT, ADMIN) {
    let verified = sudo(
      &token,
      &pin(sudo_key.public_key()),
      &context,
      &request("POST", PURGE, Some(BODY)),
    )
    .unwrap();
    assert_eq!(verified.claims().jti, "e78b7901d00e1d34529b4b6e74ce4f17");
  }
}

#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn the_jti_must_be_recorded_before_the_claims_are_readable() {
  let device_key = public(KeyRole::Device);
  let token = token("/tier3_device_token/token");
  let context = Context::new(IAT, CACHE);
  let unconsumed = DeviceToken::parse(&token)
    .unwrap()
    .verify(&pin(&device_key), &context)
    .unwrap();
  let replay = unconsumed.replay_key();
  assert_eq!(replay.typ, TokenType::Device);
  assert_eq!(replay.jti, "a8a8a9cc2cfc627e4e8f7ec94670e971");
  // `exp` plus the clock skew the verifier itself allows.
  assert_eq!(replay.record_until, 1_797_019_800 + 60);
  let debug = format!("{unconsumed:?}");
  assert!(!debug.contains("cache.elide.cloud"), "{debug}");
  assert_eq!(unconsumed.consumed(false).err(), Some(VerifyError::Replay));
  let parsed = format!("{:?}", DeviceToken::parse(&token).unwrap());
  assert!(!parsed.contains("cache.elide.cloud"), "{parsed}");
}

#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn the_clock_allows_sixty_seconds_of_skew_and_no_more() {
  let device_key = key(KeyRole::Device);
  let token = token("/tier3_device_token/token");
  let exp = 1_797_019_800;
  for (now, ok) in [(exp + 60, true), (exp + 61, false), (IAT - 60, true), (IAT - 61, false)] {
    let result = device(&token, &pin(device_key.public_key()), &Context::new(now, CACHE));
    assert_eq!(result.err(), (!ok).then_some(VerifyError::Time), "{now}");
  }
  // A lifetime over 600 seconds, signed properly, is refused at any time.
  // The minter refuses to mint it, so the claim is edited and the token re-signed.
  let long = resign(
    &with_segment(&token, 1, "\"exp\":1797019800", "\"exp\":1797020341"),
    &device_key,
  );
  assert_eq!(
    device(&long, &pin(device_key.public_key()), &Context::new(IAT, CACHE)).err(),
    Some(VerifyError::Time)
  );
}

#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn the_audience_is_compared_byte_for_byte() {
  let device_key = key(KeyRole::Device);
  let token = token("/tier3_device_token/token");
  for audience in [
    "https://cache.elide.cloud/",
    "https://CACHE.elide.cloud",
    "https://cache.elide.cloud:443",
    "",
  ] {
    let result = device(&token, &pin(device_key.public_key()), &Context::new(IAT, audience));
    assert_eq!(result.err(), Some(VerifyError::Audience), "{audience}");
  }
}

#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn the_pin_must_be_the_live_key_for_the_subject() {
  let device_key = key(KeyRole::Device);
  let sudo_key = key(KeyRole::Sudo);
  let token = token("/tier3_device_token/token");
  let context = Context::new(IAT, CACHE);
  let expired = PinnedKey {
    expires_at: IAT,
    ..pin(device_key.public_key())
  };
  let revoked = PinnedKey {
    revoked: true,
    ..pin(device_key.public_key())
  };
  let other_key = pin(sudo_key.public_key());
  for pin in [expired, revoked, other_key] {
    assert_eq!(device(&token, &pin, &context).err(), Some(VerifyError::UnknownKey));
  }
  let other_account = PinnedKey {
    sub: Subject::github(1).unwrap(),
    ..pin(device_key.public_key())
  };
  assert_eq!(
    device(&token, &other_account, &context).err(),
    Some(VerifyError::Subject)
  );
}

#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn both_signature_halves_must_verify() {
  let device_key = key(KeyRole::Device);
  let token = token("/tier3_device_token/token");
  type Mutation = fn(&mut Vec<u8>);
  let mutations: [(&str, Mutation); 7] = [
    ("ECDSA bit", |s| s[10] ^= 1),
    ("ML-DSA bit", |s| s[64 + 100] ^= 1),
    ("ML-DSA last byte", |s| *s.last_mut().unwrap() ^= 0x80),
    ("swapped halves", |s| s.rotate_left(64)),
    ("truncated", |s| s.truncate(s.len() - 1)),
    ("ECDSA R = 0", |s| s[..32].fill(0)),
    ("ECDSA S = n", |s| {
      s[32..64].copy_from_slice(&[
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6,
        0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
      ]);
    }),
  ];
  for (name, mutate) in mutations {
    let bad = with_signature(&token, mutate);
    for context in contexts(IAT, CACHE) {
      assert_eq!(
        device(&bad, &pin(device_key.public_key()), &context).err(),
        Some(VerifyError::Signature),
        "{name}"
      );
    }
  }
  // Only the ML-DSA half, or only the ECDSA half, of a valid signature.
  for keep in [0..64, 64..64 + 4627] {
    let bad = with_signature(&token, |s| *s = s[keep.clone()].to_vec());
    assert_eq!(
      device(&bad, &pin(device_key.public_key()), &Context::new(IAT, CACHE)).err(),
      Some(VerifyError::Signature)
    );
  }
}

#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn a_high_s_ecdsa_signature_is_accepted() {
  use p256::ecdsa::Signature;
  let device_key = key(KeyRole::Device);
  let token = token("/tier3_device_token/token");
  let flipped = with_signature(&token, |s| {
    let signature = Signature::from_slice(&s[..64]).unwrap();
    let (r, low_s) = signature.split_scalars();
    // Whichever of S and n - S the vector has, use the other one.
    let other = Signature::from_scalars(r, -*low_s).unwrap();
    s[..64].copy_from_slice(&other.to_bytes());
  });
  assert_ne!(flipped, token);
  for context in contexts(IAT, CACHE) {
    assert!(device(&flipped, &pin(device_key.public_key()), &context).is_ok());
  }
}

#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn header_and_payload_edits_are_refused() {
  let device_key = key(KeyRole::Device);
  let token = token("/tier3_device_token/token");
  let context = Context::new(IAT, CACHE);
  for (index, from, to, error) in [
    (
      0,
      "vnd.elide.cloud+jwt",
      "vnd.elide.cloud#sudo+jwt",
      VerifyError::TypeMismatch,
    ),
    (0, "ES256+ML-DSA-87", "ES256", VerifyError::Algorithm),
    (0, "ES256+ML-DSA-87", "ES384+ML-DSA-87", VerifyError::Algorithm),
    (0, "\"kid\":\"dk:", "\"kid\":\"sk:", VerifyError::UnknownKey),
    (0, "\"kid\":", "\"jwk\":{},\"kid\":", VerifyError::Malformed),
    (0, "\"kid\":", "\"crit\":[\"x\"],\"kid\":", VerifyError::Malformed),
    (1, "github:171284", "github:171285", VerifyError::Signature),
    (1, "a8a8a9cc", "a8a8a9cd", VerifyError::Signature),
  ] {
    let bad = with_segment(&token, index, from, to);
    assert_eq!(
      device(&bad, &pin(device_key.public_key()), &context).err(),
      Some(error),
      "{to}"
    );
  }
  assert_eq!(
    device("a.b", &pin(device_key.public_key()), &context).err(),
    Some(VerifyError::Malformed)
  );
  let huge = format!("{}.{}.{}", "e".repeat(5000), "e".repeat(5000), "e".repeat(5000));
  assert_eq!(
    device(&huge, &pin(device_key.public_key()), &context).err(),
    Some(VerifyError::TooLarge)
  );
}

#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn the_ml_dsa_context_separates_token_types() {
  let device_key = key(KeyRole::Device);
  let honest = mint_device(CACHE, IAT);
  assert!(device(&honest, &pin(device_key.public_key()), &Context::new(IAT, CACHE)).is_ok());
  for context_string in [
    TokenType::Sudo.ml_dsa_context(),
    b"",
    keris_core::HTTPSIG_CONTEXT.as_bytes(),
  ] {
    let bad = resign_with_context(&honest, &device_key, context_string);
    for context in contexts(IAT, CACHE) {
      assert_eq!(
        device(&bad, &pin(device_key.public_key()), &context).err(),
        Some(VerifyError::Signature)
      );
    }
  }
}

#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn a_bound_token_without_its_certificate_is_refused() {
  let device_key = key(KeyRole::Device);
  let token = token("/mtls/bound_device_token/token");
  let aud = vector("mtls")["bound_device_token"]["payload"]["aud"]
    .as_str()
    .unwrap()
    .to_owned();
  let result = device(&token, &pin(device_key.public_key()), &Context::new(IAT, &aud));
  assert_eq!(result.err(), Some(VerifyError::Binding));
}

#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn a_sudo_token_must_match_its_request() {
  let sudo_key = key(KeyRole::Sudo);
  let token = token("/tier4_sudo_token/token");
  let context = Context::new(IAT, ADMIN);
  let other_digest =
    "sha-512=:z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==:";
  for (name, request) in [
    ("method", request("PUT", PURGE, Some(BODY))),
    (
      "uri",
      request("POST", "https://admin.elide.cloud/v1/cache/purge/", Some(BODY)),
    ),
    (
      "query",
      request("POST", "https://admin.elide.cloud/v1/cache/purge?all=1", Some(BODY)),
    ),
    ("no body", request("POST", PURGE, None)),
    ("other body", request("POST", PURGE, Some(b"{}"))),
    (
      "no digest header",
      HttpRequest {
        content_digest: None,
        ..request("POST", PURGE, Some(BODY))
      },
    ),
    (
      "other digest header",
      HttpRequest {
        content_digest: Some(other_digest),
        ..request("POST", PURGE, Some(BODY))
      },
    ),
    (
      "malformed digest header",
      HttpRequest {
        content_digest: Some("sha-256=:AA==:"),
        ..request("POST", PURGE, Some(BODY))
      },
    ),
  ] {
    assert_eq!(
      sudo(&token, &pin(sudo_key.public_key()), &context, &request).err(),
      Some(VerifyError::Request),
      "{name}"
    );
  }
  // A query string is refused even when `htu` claims it.
  let with_query = SudoTokenBuilder::direct(sub(), ADMIN, IAT, jti(2), "GET", "https://admin.elide.cloud/v1/x?y=1")
    .build(sudo_key.alg(), sudo_key.kid());
  if let Ok(unsigned) = with_query {
    let token = unsigned.sign_with(&sudo_key).unwrap();
    let request = request("GET", "https://admin.elide.cloud/v1/x?y=1", None);
    assert_eq!(
      sudo(&token, &pin(sudo_key.public_key()), &context, &request).err(),
      Some(VerifyError::Request)
    );
  }
  // A bodiless request with no digest anywhere verifies.
  let bodiless = SudoTokenBuilder::direct(sub(), ADMIN, IAT, jti(3), "DELETE", PURGE)
    .build(sudo_key.alg(), sudo_key.kid())
    .unwrap()
    .sign_with(&sudo_key)
    .unwrap();
  assert!(
    sudo(
      &bodiless,
      &pin(sudo_key.public_key()),
      &context,
      &request("DELETE", PURGE, None)
    )
    .is_ok()
  );
  // The exchange form is not a direct request.
  let exchange = SudoTokenBuilder::exchange(
    sub(),
    "https://auth.elide.cloud/token",
    IAT,
    jti(4),
    "admin:cache.purge",
    ADMIN,
  )
  .build(sudo_key.alg(), sudo_key.kid())
  .unwrap()
  .sign_with(&sudo_key)
  .unwrap();
  let exchange_context = Context::new(IAT, "https://auth.elide.cloud/token");
  let result = sudo(
    &exchange,
    &pin(sudo_key.public_key()),
    &exchange_context,
    &request("POST", PURGE, None),
  );
  assert_eq!(result.err(), Some(VerifyError::Request));
}

#[test]
fn device_and_sudo_tokens_do_not_stand_in_for_each_other() {
  let device_token = token("/tier3_device_token/token");
  let sudo_token = token("/tier4_sudo_token/token");
  assert_eq!(SudoToken::parse(&device_token).err(), Some(VerifyError::TypeMismatch));
  assert_eq!(DeviceToken::parse(&sudo_token).err(), Some(VerifyError::TypeMismatch));
  // A sudo `typ` with a device kid.
  let relabelled = with_segment(&sudo_token, 0, "\"kid\":\"sk:", "\"kid\":\"dk:");
  assert_eq!(SudoToken::parse(&relabelled).err(), Some(VerifyError::UnknownKey));
  // Natively only: under Miri, parsing a pinned ML-DSA-87 key and computing its key ID cost about
  // 45 s on CI per key. The token types are told apart above, before any key is read.
  if cfg!(miri) {
    return;
  }
  let device_key = public(KeyRole::Device);
  let sudo_key = public(KeyRole::Sudo);
  // The sudo key pinned where the device key should be.
  let result = device(&device_token, &pin(&sudo_key), &Context::new(IAT, CACHE));
  assert_eq!(result.err(), Some(VerifyError::UnknownKey));
  let request = request("POST", PURGE, Some(BODY));
  let result = sudo(&sudo_token, &pin(&device_key), &Context::new(IAT, ADMIN), &request);
  assert_eq!(result.err(), Some(VerifyError::UnknownKey));
}

/// The P-384 composite, with a test P-384 key and the vector device key's ML-DSA half. Without
/// the `es384` feature the algorithm is refused.
#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn es384_tokens_verify_only_with_the_feature() {
  use keris_core::{Algorithm, CompositePublicKey, Curve, EcPublicJwk};
  use p384::ecdsa::signature::Signer as _;
  let device_key = key(KeyRole::Device);
  let ec = p384::ecdsa::SigningKey::from_slice(&[7; 48]).unwrap();
  let point = ec.verifying_key().to_sec1_point(false);
  let jwk = EcPublicJwk::new(Curve::P384, point.x().unwrap(), point.y().unwrap()).unwrap();
  let public = CompositePublicKey::new(Algorithm::Es384MlDsa87, jwk, device_key.public_key().pq().clone()).unwrap();
  let unsigned = DeviceTokenBuilder::new(sub(), CACHE, IAT, jti(9))
    .build(Algorithm::Es384MlDsa87, public.kid(KeyRole::Device))
    .unwrap();
  let message = unsigned.signing_input().to_vec();
  let ecdsa: p384::ecdsa::Signature = ec.sign(&message);
  let ml_dsa = device_key.sign(&message, TokenType::Device.ml_dsa_context()).unwrap();
  let token = unsigned.finish(&ecdsa.to_bytes(), &ml_dsa[64..]).unwrap();
  let pin = PinnedKey {
    key: &public,
    ..pin(device_key.public_key())
  };
  for context in contexts(IAT, CACHE) {
    let result = device(&token, &pin, &context);
    if cfg!(feature = "es384") {
      assert!(result.is_ok(), "{result:?}");
      let bad = with_signature(&token, |s| s[5] ^= 1);
      assert_eq!(device(&bad, &pin, &context).err(), Some(VerifyError::Signature));
    } else {
      assert_eq!(result.err(), Some(VerifyError::Algorithm));
    }
  }
  // The P-256 pin for the same `kid` is the wrong algorithm, whatever the build.
  let p256_pin = PinnedKey {
    key: device_key.public_key(),
    ..pin
  };
  assert_eq!(
    device(&token, &p256_pin, &Context::new(IAT, CACHE)).err(),
    Some(VerifyError::UnknownKey)
  );
}

#[test]
fn the_scheme_and_typ_choose_the_path_together() {
  let device_token = token("/tier3_device_token/token");
  let ssh_token = token("/tier1_ssh_token/token");
  let enrollment = token("/enrollment_statement/token");
  let proof = token("/tier2_dpop/proof/token");
  assert_eq!(classify("Bearer", &device_token), Ok(TokenType::Device));
  assert_eq!(classify("bearer", &device_token), Ok(TokenType::Device));
  assert_eq!(classify("DPoP", &ssh_token), Ok(TokenType::Ssh));
  assert_eq!(classify("Bearer", &ssh_token), Ok(TokenType::Ssh));
  for (scheme, token) in [
    ("DPoP", &device_token),
    ("Basic", &device_token),
    ("Bearer", &enrollment),
    ("Bearer", &proof),
    ("DPoP", &proof),
  ] {
    assert_eq!(classify(scheme, token), Err(VerifyError::TypeMismatch), "{scheme}");
  }
  assert_eq!(classify("Bearer", "x.y"), Err(VerifyError::Malformed));
}

proptest! {
  #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

  /// Every backend reaches the same verdict on any single-byte change to the signature.
  #[test]
  #[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
  fn the_backends_agree_on_mutated_signatures(position in 0usize..(64 + 4627), xor in 1u8..=255) {
    let device_key = key(KeyRole::Device);
    let token = with_signature(&token("/tier3_device_token/token"), |s| s[position] ^= xor);
    let verdicts: Vec<_> = contexts(IAT, CACHE)
      .iter()
      .map(|context| device(&token, &pin(device_key.public_key()), context).err())
      .collect();
    prop_assert!(verdicts.iter().all(|verdict| *verdict == Some(VerifyError::Signature)), "{verdicts:?}");
  }

  /// Freshly minted tokens at any time verify at that time with every backend.
  #[test]
  #[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
  fn minted_device_tokens_verify(iat in IAT..IAT + 86_000) {
    let device_key = key(KeyRole::Device);
    let token = mint_device(CACHE, iat);
    for context in contexts(iat, CACHE) {
      prop_assert!(device(&token, &pin(device_key.public_key()), &context).is_ok());
    }
  }
}

/// The exchange form at the issuer's token endpoint: the committed vector verifies with its
/// `scope` and `resource` parameters, and nothing else stands in for it.
#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn the_exchange_form_verifies_at_the_token_endpoint() {
  const TOKEN_ENDPOINT: &str = "https://auth.elide.cloud/token";
  const SCOPE: &str = "admin:cache.purge";
  let sudo_key = public(KeyRole::Sudo);
  let exchange_token = token("/token_exchange/exchange_sudo_token/token");
  let exchange_for = |token: &str, context: &Context<'_>, scope: &str, resource: &str| {
    SudoToken::parse(token)?.verify_exchange(&pin(&sudo_key), context, scope, resource)
  };
  let exchange = |token: &str, context: &Context<'_>, scope: &str| exchange_for(token, context, scope, ADMIN);
  for context in contexts(IAT, TOKEN_ENDPOINT) {
    let unconsumed = exchange(&exchange_token, &context, SCOPE).unwrap();
    let replay = unconsumed.replay_key();
    assert_eq!(
      (replay.typ, replay.jti),
      (TokenType::Sudo, "8028b6b49edc2c194aa48a6aff48ca14")
    );
    assert_eq!(replay.record_until, IAT + 60 + 60);
    let verified = unconsumed.consumed(true).unwrap();
    assert_eq!(
      verified.claims().request,
      keris_core::claims::SudoRequest::Exchange {
        scope: SCOPE.into(),
        resource: ADMIN.into()
      }
    );
  }
  let context = Context::new(IAT, TOKEN_ENDPOINT);
  // The `scope` parameter must be the claim, byte for byte: no subset, superset, reordering or
  // other spacing.
  for scope in [
    "",
    "admin:cache",
    "admin:cache.purge admin:x",
    " admin:cache.purge",
    "ADMIN:cache.purge",
  ] {
    assert_eq!(
      exchange(&exchange_token, &context, scope).err(),
      Some(VerifyError::Request),
      "{scope}"
    );
  }
  // The `resource` parameter must be the claim, byte for byte: an approval for one resource server
  // is not one for another, nor for another spelling of the same origin.
  for resource in [
    "",
    CACHE,
    "https://admin.elide.cloud/",
    "https://admin.elide.cloud:443",
    "https://ADMIN.elide.cloud",
  ] {
    assert_eq!(
      exchange_for(&exchange_token, &context, SCOPE, resource).err(),
      Some(VerifyError::Request),
      "{resource}"
    );
  }
  // Another audience, a lapsed token, a key other than the pinned sudo key.
  assert_eq!(
    exchange(&exchange_token, &Context::new(IAT, ADMIN), SCOPE).err(),
    Some(VerifyError::Audience)
  );
  assert_eq!(
    exchange(&exchange_token, &Context::new(IAT + 121, TOKEN_ENDPOINT), SCOPE).err(),
    Some(VerifyError::Time)
  );
  let device_key = public(KeyRole::Device);
  let wrong_pin = SudoToken::parse(&exchange_token)
    .unwrap()
    .verify_exchange(&pin(&device_key), &context, SCOPE, ADMIN);
  assert_eq!(wrong_pin.err(), Some(VerifyError::UnknownKey));
  // The direct form is not an exchange.
  let direct = token("/tier4_sudo_token/token");
  assert_eq!(
    exchange(&direct, &Context::new(IAT, ADMIN), SCOPE).err(),
    Some(VerifyError::Request)
  );
}
