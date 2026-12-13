//! Sealing `epy` against the vector made by an independent HPKE implementation in
//! `vectors/gen_vectors.py`: the same seeds must give the same ciphertext, byte for byte.
#![cfg(feature = "epy")]

use keris_core::{
  Algorithm, Compact, CompositeKeyId, Curve, DeviceSecret, EcPublicJwk, ServerKeyId, Subject, base64url,
};
use keris_minter::{DeviceTokenBuilder, EphemeralKeyMaterial, EpySealer, Jti, MintError, ServerEncryptionKey};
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

  pub(super) fn epy() -> Value {
    let all: Value = serde_json::from_str(VECTORS).unwrap();
    all.get("epy").unwrap().clone()
  }

  pub(super) fn text<'a>(v: &'a Value, pointer: &str) -> &'a str {
    v.pointer(pointer).and_then(Value::as_str).unwrap()
  }

  pub(super) fn bytes(v: &Value, pointer: &str) -> Vec<u8> {
    base64url::decode(text(v, pointer)).unwrap()
  }

  pub(super) fn server(v: &Value) -> ServerEncryptionKey {
    let x = bytes(v, "/server_encryption_key/x");
    let y = bytes(v, "/server_encryption_key/y");
    let jwk = EcPublicJwk::new(Curve::P384, &x, &y).unwrap();
    let kid: ServerKeyId = text(v, "/server_encryption_key/kid").parse().unwrap();
    ServerEncryptionKey::new(kid, &jwk).unwrap()
  }

  pub(super) fn secret(v: &Value) -> DeviceSecret {
    DeviceSecret::from_slice(&bytes(v, "/device_secret")).unwrap()
  }

  pub(super) fn ikm(v: &Value) -> EphemeralKeyMaterial {
    EphemeralKeyMaterial::from_random_bytes(&bytes(v, "/ikm_e")).unwrap()
  }

  /// The private claims JSON as Python wrote it: the padded plaintext without its padding.
  /// (`serde_json` would sort the members.)
  pub(super) fn claims(v: &Value) -> String {
    text(v, "/plaintext").trim_end().to_owned()
  }

  pub(super) fn builder(v: &Value) -> DeviceTokenBuilder {
    let jti = Jti::from_random_bytes(&hex(text(v, "/device_token/payload/jti"))).unwrap();
    DeviceTokenBuilder::new(Subject::github(171_284).unwrap(), "https://cache.elide.cloud", IAT, jti)
  }

  pub(super) fn device_kid(v: &Value) -> CompositeKeyId {
    text(v, "/device_token/header/kid").parse().unwrap()
  }

  fn hex(text: &str) -> Vec<u8> {
    let pair = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    text.as_bytes().chunks(2).map(pair).collect()
  }
}

use support::*;

#[test]
#[cfg_attr(
  miri,
  ignore = "HPKE under Miri takes minutes per seal; cryptographic backends are tested natively and on WASM"
)]
fn reproduces_the_independent_ciphertext_byte_for_byte() {
  let v = epy();
  let server = server(&v);
  let secret = secret(&v);
  let sealer = EpySealer::new(&server, text(&v, "/psk_id"), &secret, &claims(&v)).unwrap();
  let unsigned = builder(&v)
    .build_sealed(Algorithm::Es256MlDsa87, device_kid(&v), &sealer, ikm(&v))
    .unwrap();
  let vector = text(&v, "/device_token/token");
  let expected = Compact::split(vector).unwrap().signing_input().to_owned();
  assert_eq!(std::str::from_utf8(unsigned.signing_input()).unwrap(), expected);
  let token = unsigned.finish(&[0; 64], &[0; 4627]).unwrap();
  let payload = base64url::decode(Compact::split(&token).unwrap().payload()).unwrap();
  let payload: Value = serde_json::from_slice(&payload).unwrap();
  assert_eq!(payload.get("epy").and_then(Value::as_str), Some(text(&v, "/epy")));
}

#[test]
fn sealing_inputs_are_checked() {
  let v = epy();
  let server = server(&v);
  let secret = secret(&v);
  let psk_id = text(&v, "/psk_id");
  for bad in ["", "not base64!", "QQ==", &"QUFB".repeat(33)] {
    assert!(
      matches!(EpySealer::new(&server, bad, &secret, "{}"), Err(MintError::Epy)),
      "{bad}"
    );
  }
  for bad in [r#"{"sub":"x"}"#, "[]", &format!(r#"{{"a":"{}"}}"#, "x".repeat(1017))] {
    assert!(matches!(
      EpySealer::new(&server, psk_id, &secret, bad),
      Err(MintError::Epy)
    ));
  }
  for len in [0, 32, 47, 49, 64] {
    assert!(
      matches!(
        EphemeralKeyMaterial::from_random_bytes(&vec![7; len]),
        Err(MintError::Epy)
      ),
      "{len}"
    );
  }
  assert_eq!(format!("{:?}", ikm(&v)), "EphemeralKeyMaterial(..)");
  let p256 = EcPublicJwk::new(Curve::P256, &[1; 32], &[1; 32]).unwrap();
  let kid: ServerKeyId = "srv-enc-2026-12".parse().unwrap();
  assert!(matches!(
    ServerEncryptionKey::new(kid.clone(), &p256),
    Err(MintError::KeyRole)
  ));
  // A P-384 JWK whose coordinates are not a point on the curve.
  let off_curve = EcPublicJwk::new(Curve::P384, &[1; 48], &[2; 48]).unwrap();
  assert!(matches!(
    ServerEncryptionKey::new(kid, &off_curve),
    Err(MintError::KeyRole)
  ));
  // The sudo key cannot carry an `epy`.
  let sealer = EpySealer::new(&server, psk_id, &secret, "{}").unwrap();
  let sk = CompositeKeyId::new(keris_core::KeyRole::Sudo, [2; 32]);
  assert!(matches!(
    builder(&v).build_sealed(Algorithm::Es256MlDsa87, sk, &sealer, ikm(&v)),
    Err(MintError::KeyRole)
  ));
}

#[test]
#[cfg_attr(
  miri,
  ignore = "HPKE under Miri takes minutes per seal; cryptographic backends are tested natively and on WASM"
)]
fn fresh_material_gives_a_fresh_ciphertext() {
  let v = epy();
  let server = server(&v);
  let secret = secret(&v);
  let sealer = EpySealer::new(&server, text(&v, "/psk_id"), &secret, &claims(&v)).unwrap();
  let seal = |byte: u8| {
    let ikm = EphemeralKeyMaterial::from_random_bytes(&[byte; 48]).unwrap();
    let unsigned = builder(&v)
      .build_sealed(Algorithm::Es256MlDsa87, device_kid(&v), &sealer, ikm)
      .unwrap();
    String::from_utf8(unsigned.signing_input().to_vec()).unwrap()
  };
  assert_ne!(seal(1), seal(2));
  assert_eq!(seal(3), seal(3));
}
