//! Opening `epy`: the vector sealed by the independent HPKE implementation in
//! `vectors/gen_vectors.py`, and every rejection of verification steps 2 to 6.
//!
//! Under Miri one HPKE open takes minutes, so only the checks that reject before opening run
//! there; everything runs natively and on WASM.
#![cfg(feature = "epy")]

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha384;
use hpke::kem::DhP384HkdfSha384;
use hpke::rand_core::{TryCryptoRng, TryRng};
use hpke::{Deserializable, Kem, OpModeS, PskBundle, Serializable};
use keris_core::{CompositeKeyId, DeviceSecret, EpyHeader, ServerKeyId, Subject, base64url};
use keris_verifier::{EpyOpenError, OuterToken, PskEntry, SealedPayload, ServerDecryptionKey};
use serde_json::Value;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const VECTORS: &str = include_str!("../../../vectors/elide-cloud-token-vectors.json");

/// A deterministic byte source for sealing test payloads.
struct Counter(u8);

impl TryRng for Counter {
  type Error = core::convert::Infallible;
  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    Ok(0)
  }
  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    Ok(0)
  }
  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
    for byte in dst {
      self.0 = self.0.wrapping_add(1);
      *byte = self.0;
    }
    Ok(())
  }
}

impl TryCryptoRng for Counter {}

/// Fixtures that may fail loudly, as tests may (`clippy.toml` allows it only in test code).
#[cfg(test)]
mod support {
  use super::*;

  pub(super) struct Fixture {
    pub(super) v: Value,
    pub(super) server: ServerDecryptionKey,
    pub(super) secret: DeviceSecret,
    pub(super) sub: Subject,
    pub(super) jti: String,
    pub(super) kid: CompositeKeyId,
  }

  pub(super) fn text<'a>(v: &'a Value, pointer: &str) -> &'a str {
    v.pointer(pointer).and_then(Value::as_str).unwrap()
  }

  pub(super) fn fixture() -> Fixture {
    let all: Value = serde_json::from_str(VECTORS).unwrap();
    let v = all.get("epy").unwrap().clone();
    let kid: ServerKeyId = text(&v, "/server_encryption_key/kid").parse().unwrap();
    let d = base64url::decode(text(&v, "/server_encryption_key/d")).unwrap();
    let server = ServerDecryptionKey::new(kid, &d).unwrap();
    let secret = DeviceSecret::from_slice(&base64url::decode(text(&v, "/device_secret")).unwrap()).unwrap();
    let sub = text(&v, "/device_token/payload/sub").parse().unwrap();
    let jti = text(&v, "/device_token/payload/jti").to_owned();
    let kid = text(&v, "/device_token/header/kid").parse().unwrap();
    Fixture {
      v,
      server,
      secret,
      sub,
      jti,
      kid,
    }
  }

  impl Fixture {
    pub(super) fn outer(&self) -> OuterToken<'_> {
      OuterToken {
        sub: &self.sub,
        jti: &self.jti,
        kid: &self.kid,
      }
    }

    pub(super) fn psk(&self) -> PskEntry<'_> {
      PskEntry {
        secret: &self.secret,
        enrollment_kid: &self.kid,
      }
    }

    pub(super) fn header(&self) -> EpyHeader {
      EpyHeader::from_json(self.v.get("header").unwrap().to_string().as_bytes()).unwrap()
    }

    pub(super) fn open(&self, epy: &str) -> Result<String, EpyOpenError> {
      SealedPayload::parse(epy)?.open(self.outer(), &self.server, self.psk())
    }

    /// Seals `plaintext` under `header_segment` (used verbatim as the aad) to the vector's
    /// server key, in PSK mode with `psk`, or in base mode when `psk` is `None`.
    pub(super) fn seal_raw(&self, header_segment: &str, plaintext: &[u8], psk: Option<(&[u8], &[u8])>) -> String {
      let x = base64url::decode(text(&self.v, "/server_encryption_key/x")).unwrap();
      let y = base64url::decode(text(&self.v, "/server_encryption_key/y")).unwrap();
      let point = [&[4u8][..], &x, &y].concat();
      let public = <DhP384HkdfSha384 as Kem>::PublicKey::from_bytes(&point).unwrap();
      let mode = match psk {
        Some((psk, psk_id)) => OpModeS::Psk(PskBundle::new(psk, psk_id).unwrap()),
        None => OpModeS::Base,
      };
      let (enc, ct) = hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha384, DhP384HkdfSha384>(
        &mode,
        &public,
        b"",
        plaintext,
        header_segment.as_bytes(),
        &mut Counter(0),
      )
      .unwrap();
      format!(
        "{header_segment}.{}..{}.",
        base64url::encode(&enc.to_bytes()),
        base64url::encode(&ct)
      )
    }

    /// Seals with the fixture's own device secret and the header's `psk_id`.
    pub(super) fn seal(&self, header: &EpyHeader, plaintext: &[u8]) -> String {
      let psk_id = header.psk_id_bytes().unwrap();
      self.seal_raw(&header.aad().unwrap(), plaintext, Some((self.secret.expose(), &psk_id)))
    }
  }
}

use support::*;

#[test]
#[cfg_attr(
  miri,
  ignore = "HPKE under Miri takes minutes per open; cryptographic backends are tested natively and on WASM"
)]
fn opens_the_independently_sealed_vector() {
  let f = fixture();
  let epy = text(&f.v, "/epy");
  let sealed = SealedPayload::parse(epy).unwrap();
  assert_eq!(sealed.kid().as_str(), "srv-enc-2026-12");
  assert_eq!(sealed.psk_id(), text(&f.v, "/psk_id"));
  let claims = sealed.open(f.outer(), &f.server, f.psk()).unwrap();
  assert_eq!(claims, text(&f.v, "/plaintext").trim_end());
  // The vector's device token carries exactly this value.
  assert_eq!(text(&f.v, "/device_token/payload/epy"), epy);
}

/// The whole path: verify the outer device token, record its `jti`, then open its `epy` with
/// the values of the verified token.
#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA under Miri takes minutes per verification; the path runs natively and on WASM"
)]
fn opens_the_epy_of_a_verified_device_token() {
  use keris_core::{CompositePublicKey, KeyRole};
  use keris_verifier::{Context, DeviceToken, PinnedKey};
  let f = fixture();
  let all: Value = serde_json::from_str(VECTORS).unwrap();
  let key = all["enrollment_statement"]["payload"]["keys"]["dk"].to_string();
  let key = CompositePublicKey::from_json(key.as_bytes()).unwrap();
  assert_eq!(key.kid(KeyRole::Device), f.kid);
  let pin = PinnedKey {
    key: &key,
    sub: f.sub,
    expires_at: u64::MAX,
    revoked: false,
  };
  let iat = all["epy"]["device_token"]["payload"]["iat"].as_u64().unwrap();
  let aud = text(&f.v, "/device_token/payload/aud");
  let token = DeviceToken::parse(text(&f.v, "/device_token/token")).unwrap();
  let verified = token
    .verify(&pin, &Context::new(iat, aud))
    .unwrap()
    .consumed(true)
    .unwrap();
  let outer = verified.outer_token().unwrap();
  assert_eq!(outer, f.outer());
  let sealed = SealedPayload::parse(verified.claims().epy.as_deref().unwrap()).unwrap();
  let claims = sealed.open(outer, &f.server, f.psk()).unwrap();
  assert_eq!(claims, text(&f.v, "/plaintext").trim_end());
}

#[test]
#[cfg_attr(
  miri,
  ignore = "HPKE under Miri takes minutes per open; cryptographic backends are tested natively and on WASM"
)]
fn rejects_wrong_keys_and_bindings() {
  let f = fixture();
  let epy = text(&f.v, "/epy");
  let sealed = SealedPayload::parse(epy).unwrap();
  // Wrong device secret.
  let wrong = DeviceSecret::new([7; 32]);
  let psk = PskEntry {
    secret: &wrong,
    enrollment_kid: &f.kid,
  };
  assert_eq!(sealed.open(f.outer(), &f.server, psk), Err(EpyOpenError::Decryption));
  // A device secret from another enrollment.
  let other = CompositeKeyId::new(keris_core::KeyRole::Device, [9; 32]);
  let psk = PskEntry {
    secret: &f.secret,
    enrollment_kid: &other,
  };
  assert_eq!(sealed.open(f.outer(), &f.server, psk), Err(EpyOpenError::Binding));
  // An outer token with another sub, jti or kid.
  let sub: Subject = "github:1".parse().unwrap();
  let mut outer = f.outer();
  outer.sub = &sub;
  assert_eq!(sealed.open(outer, &f.server, f.psk()), Err(EpyOpenError::Binding));
  let mut outer = f.outer();
  outer.jti = "00000000000000000000000000000000";
  assert_eq!(sealed.open(outer, &f.server, f.psk()), Err(EpyOpenError::Binding));
  let mut outer = f.outer();
  outer.kid = &other;
  let psk = PskEntry {
    secret: &f.secret,
    enrollment_kid: &other,
  };
  assert_eq!(sealed.open(outer, &f.server, psk), Err(EpyOpenError::Binding));
  // A server key with another kid, and the right kid on the wrong scalar.
  let d = base64url::decode(text(&f.v, "/server_encryption_key/d")).unwrap();
  let renamed = ServerDecryptionKey::new("srv-enc-2027-01".parse().unwrap(), &d).unwrap();
  assert_eq!(sealed.open(f.outer(), &renamed, f.psk()), Err(EpyOpenError::Binding));
  let mut other_d = d;
  other_d[47] ^= 1;
  let wrong_key = ServerDecryptionKey::new("srv-enc-2026-12".parse().unwrap(), &other_d).unwrap();
  assert_eq!(
    sealed.open(f.outer(), &wrong_key, f.psk()),
    Err(EpyOpenError::Decryption)
  );
  assert!(ServerDecryptionKey::new("k".parse().unwrap(), &[0; 48]).is_err());
  assert!(ServerDecryptionKey::new("k".parse().unwrap(), &[1; 47]).is_err());
}

#[test]
#[cfg_attr(
  miri,
  ignore = "HPKE under Miri takes minutes per open; cryptographic backends are tested natively and on WASM"
)]
fn the_psk_id_is_bound_into_the_key_schedule() {
  let f = fixture();
  let header = f.header();
  // Sealed with the right secret but another psk_id fed to HPKE than the header names.
  let sealed = f.seal_raw(
    &header.aad().unwrap(),
    b"{}",
    Some((f.secret.expose(), b"another id, 16+ B")),
  );
  assert_eq!(f.open(&sealed), Err(EpyOpenError::Decryption));
  // A header naming another psk_id than the one sealed with.
  let mut renamed = header.clone();
  renamed.psk_id = base64url::encode(b"another id, 16+ B");
  let sealed = f.seal(&header, b"{}");
  let swapped = sealed.replacen(&header.aad().unwrap(), &renamed.aad().unwrap(), 1);
  assert_eq!(f.open(&swapped), Err(EpyOpenError::Decryption));
}

#[test]
#[cfg_attr(
  miri,
  ignore = "HPKE under Miri takes minutes per open; cryptographic backends are tested natively and on WASM"
)]
fn rejects_tampering() {
  let f = fixture();
  let epy = text(&f.v, "/epy").to_owned();
  let parts: Vec<&str> = epy.split('.').collect();
  // A header re-encoded with the same members in another order is a different aad.
  let header_json = String::from_utf8(base64url::decode(parts[0]).unwrap()).unwrap();
  let reordered = header_json.replacen(
    r#""typ":"vnd.elide.cloud#epy+jwt","alg":"HPKE-1""#,
    r#""alg":"HPKE-1","typ":"vnd.elide.cloud#epy+jwt""#,
    1,
  );
  assert_ne!(reordered, header_json);
  let tampered = epy.replacen(parts[0], &base64url::encode(reordered.as_bytes()), 1);
  assert_eq!(f.open(&tampered), Err(EpyOpenError::Decryption));
  // A flipped ciphertext byte, and a ciphertext with its tag cut off.
  let mut ct = base64url::decode(parts[3]).unwrap();
  ct[0] ^= 1;
  let flipped = epy.replacen(parts[3], &base64url::encode(&ct), 1);
  assert_eq!(f.open(&flipped), Err(EpyOpenError::Decryption));
  let short = epy.replacen(parts[3], &base64url::encode(&ct[..10]), 1);
  assert_eq!(f.open(&short), Err(EpyOpenError::Decryption));
  // Truncated, off-curve and identity encapsulated keys.
  let enc = base64url::decode(parts[1]).unwrap();
  let truncated = epy.replacen(parts[1], &base64url::encode(&enc[..96]), 1);
  assert_eq!(f.open(&truncated), Err(EpyOpenError::Malformed));
  let mut off_curve = enc.clone();
  off_curve[96] ^= 1;
  let off_curve = epy.replacen(parts[1], &base64url::encode(&off_curve), 1);
  assert_eq!(f.open(&off_curve), Err(EpyOpenError::Decryption));
  let mut identity = vec![0u8; 97];
  identity[0] = 4;
  let identity = epy.replacen(parts[1], &base64url::encode(&identity), 1);
  assert_eq!(f.open(&identity), Err(EpyOpenError::Decryption));
  let compressed = epy.replacen(parts[1], &base64url::encode(&[&[2u8][..], &enc[1..49]].concat()), 1);
  assert_eq!(f.open(&compressed), Err(EpyOpenError::Malformed));
  // Non-empty IV or tag parts.
  for (index, value) in [(2, "AAAAAAAAAAAAAAAA"), (4, "AAAAAAAAAAAAAAAAAAAAAA")] {
    let mut with = parts.clone();
    with[index] = value;
    assert_eq!(f.open(&with.join(".")), Err(EpyOpenError::Malformed), "{index}");
  }
}

#[test]
#[cfg_attr(
  miri,
  ignore = "HPKE under Miri takes minutes per open; cryptographic backends are tested natively and on WASM"
)]
fn checks_the_plaintext() {
  let f = fixture();
  let header = f.header();
  let open = |plaintext: &[u8]| f.open(&f.seal(&header, plaintext));
  assert_eq!(
    open(br#"{"env":"prod"}"#),
    Ok(r#"{"env":"prod"}"#.to_owned()),
    "unpadded"
  );
  assert_eq!(
    open(b"{\"env\":\"prod\"} \t\r\n  "),
    Ok(r#"{"env":"prod"}"#.to_owned()),
    "trailing whitespace"
  );
  for reserved in ["sub", "aud", "iat", "exp", "jti"] {
    let plaintext = format!(r#"{{"{reserved}":"x"}}"#);
    assert_eq!(open(plaintext.as_bytes()), Err(EpyOpenError::Plaintext), "{reserved}");
  }
  let over = format!(r#"{{"a":"{}"}}"#, "x".repeat(1017));
  assert_eq!(open(over.as_bytes()), Err(EpyOpenError::Plaintext));
  let padded_over = [br#"{"a":1}"#.as_slice(), &[b' '; 1020]].concat();
  assert_eq!(open(&padded_over), Err(EpyOpenError::Plaintext));
  for bad in [&b"[]"[..], b"{\"a\":1,\"a\":2}", b"not json", b"\xff"] {
    assert_eq!(open(bad), Err(EpyOpenError::Plaintext));
  }
}

#[test]
#[cfg_attr(
  miri,
  ignore = "HPKE under Miri takes minutes per open; cryptographic backends are tested natively and on WASM"
)]
fn rejects_base_mode() {
  let f = fixture();
  let header = f.header();
  // Sealed in base mode under a header that names a psk_id: the PSK key schedule differs.
  let base = f.seal_raw(&header.aad().unwrap(), b"{}", None);
  assert_eq!(f.open(&base), Err(EpyOpenError::Decryption));
  // A header without psk_id, which is how base mode is signalled, does not parse.
  let json = header.to_json().unwrap();
  let psk_member = format!(r#","psk_id":"{}""#, header.psk_id);
  let without = json.replacen(&psk_member, "", 1);
  assert!(!without.contains("psk_id"));
  let base = f.seal_raw(&base64url::encode(without.as_bytes()), b"{}", None);
  assert_eq!(SealedPayload::parse(&base).err(), Some(EpyOpenError::Malformed));
  // Other header rejections: enc, wrong alg.
  for (from, to) in [
    (r#""alg":"HPKE-1""#, r#""alg":"HPKE-1","enc":"A256GCM""#),
    (r#""alg":"HPKE-1""#, r#""alg":"HPKE-0""#),
  ] {
    let bad = json.replacen(from, to, 1);
    let sealed = f.seal_raw(&base64url::encode(bad.as_bytes()), b"{}", None);
    assert_eq!(
      SealedPayload::parse(&sealed).err(),
      Some(EpyOpenError::Malformed),
      "{to}"
    );
  }
}
