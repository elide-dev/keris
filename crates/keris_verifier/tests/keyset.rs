//! The signed server key set against the committed vector, made by `vectors/gen_vectors.py`
//! independently of this crate: it verifies against the vector root keys through every ML-DSA
//! backend, and each mutation of section "Root of trust" is refused.
//!
//! Under Miri one ES384 or ML-DSA-87 verification takes minutes, so only the parsing tests run
//! there; everything runs natively and on WASM.
#![cfg(feature = "key-set")]

use keris_core::{EcPublicJwk, MlDsa87PublicJwk, RootKey, ServerKeyId, base64url, key_set_from_cert_rdata};
use keris_verifier::{KeySetDocument, KeySetError, MlDsaBackend, RootKeys};
use serde_json::Value;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const VECTORS: &str = include_str!("../../../vectors/elide-cloud-token-vectors.json");
/// The vector set's `iat` and `exp`.
const SET_IAT: u64 = 1_797_016_140;
const SET_EXP: u64 = SET_IAT + 7 * 86_400;
const NOW: u64 = 1_797_019_740;

/// Fixtures that may fail loudly, as tests may (`clippy.toml` allows it only in test code).
#[cfg(test)]
mod support {
  use super::*;

  /// One top-level member of the vector file, parsed on first use and kept for the process. Each
  /// test parses only the members it reads: serde_json takes tens of seconds over all 157 KB under
  /// Miri. The file is written with two-space indentation, so a top-level member is the text from
  /// its `\n  "name": ` line to the next line that starts a top-level member.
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

  pub(super) fn text(pointer: &str) -> &'static str {
    let (name, rest) = pointer.trim_start_matches('/').split_once('/').unwrap();
    vector(name)
      .pointer(&format!("/{rest}"))
      .and_then(Value::as_str)
      .unwrap()
  }

  pub(super) fn signed() -> &'static str {
    text("/server_key_set/signed_key_set")
  }

  pub(super) fn es384_root() -> RootKey {
    let json = vector("server_key_set")["root_keys"]["es384"].to_string();
    RootKey::es384(EcPublicJwk::from_json(json.as_bytes()).unwrap()).unwrap()
  }

  pub(super) fn ml_dsa_root() -> RootKey {
    let json = vector("server_key_set")["root_keys"]["ml_dsa_87"].to_string();
    RootKey::MlDsa87(MlDsa87PublicJwk::from_json(json.as_bytes()).unwrap())
  }

  pub(super) fn roots() -> RootKeys {
    RootKeys::new([es384_root(), ml_dsa_root()]).unwrap()
  }

  pub(super) fn verify(document: &str, now: u64, last: Option<u64>) -> Result<(), KeySetError> {
    KeySetDocument::parse(document.as_bytes())?
      .verify(&roots(), now, last)
      .map(|_| ())
  }

  /// The document with its JSON edited, then re-serialized compactly.
  pub(super) fn edited(edit: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(signed()).unwrap();
    edit(&mut value);
    value.to_string()
  }

  /// A test P-384 root that is not the vector's.
  pub(super) fn other_es384() -> (p384::ecdsa::SigningKey, RootKey) {
    let key = p384::ecdsa::SigningKey::from_slice(&[7; 48]).unwrap();
    let point = key.verifying_key().to_sec1_point(false);
    let jwk = EcPublicJwk::new(keris_core::Curve::P384, point.x().unwrap(), point.y().unwrap()).unwrap();
    (key, RootKey::es384(jwk).unwrap())
  }

  /// A test ML-DSA-87 root that is not the vector's.
  pub(super) fn other_ml_dsa() -> (ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87>, RootKey) {
    let key = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa87>::from_seed(&[3; 32].into());
    let jwk = MlDsa87PublicJwk::new(key.verifying_key().encode().as_slice()).unwrap();
    (key, RootKey::MlDsa87(jwk))
  }

  /// The document with one more ML-DSA-87 signature, by `key` as the root `root`, with the
  /// empty context string.
  pub(super) fn with_extra_ml_dsa_signature(
    document: &str,
    key: &ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87>,
    root: &RootKey,
  ) -> String {
    let protected = base64url::encode(root.protected_header().as_bytes());
    let mut value: Value = serde_json::from_str(document).unwrap();
    let payload = value["payload"].as_str().unwrap().to_owned();
    let signature = key
      .sign_deterministic(
        format!("{protected}.{payload}").as_bytes(),
        keris_core::ROOT_ML_DSA_CONTEXT,
      )
      .unwrap();
    value["signatures"]
      .as_array_mut()
      .unwrap()
      .push(serde_json::json!({"protected": protected, "signature": base64url::encode(signature.encode().as_slice())}));
    value.to_string()
  }

  /// The document with one more ES384 signature, by `key` as the root `root`.
  pub(super) fn with_extra_signature(key: &p384::ecdsa::SigningKey, root: &RootKey) -> String {
    use p384::ecdsa::signature::Signer as _;
    let protected = base64url::encode(root.protected_header().as_bytes());
    edited(|value| {
      let payload = value["payload"].as_str().unwrap().to_owned();
      let signature: p384::ecdsa::Signature = key.sign(format!("{protected}.{payload}").as_bytes());
      value["signatures"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"protected": protected, "signature": base64url::encode(&signature.to_bytes())}));
    })
  }
}

use support::*;

#[test]
fn root_keys_need_one_of_each_algorithm() {
  // Each root is decoded once, and only the last `RootKeys::new` reaches the ML-DSA thumbprint,
  // which costs tens of seconds under Miri: the refusals come on cheaper checks first.
  let (es, ml) = (es384_root(), ml_dsa_root());
  assert_eq!(RootKeys::new([es.clone()]).err(), Some(KeySetError::Malformed));
  assert_eq!(RootKeys::new([ml.clone()]).err(), Some(KeySetError::Malformed));
  assert_eq!(
    RootKeys::new([es.clone(), ml.clone(), es.clone()]).err(),
    Some(KeySetError::Malformed)
  );
  assert_eq!(
    RootKeys::new([es.clone(), ml.clone(), ml.clone()]).err(),
    Some(KeySetError::Malformed)
  );
  // Not a point on P-384.
  let off_curve = RootKey::es384(EcPublicJwk::new(keris_core::Curve::P384, &[1; 48], &[1; 48]).unwrap()).unwrap();
  assert_eq!(
    RootKeys::new([off_curve, ml.clone()]).err(),
    Some(KeySetError::Malformed)
  );
  // The roots are named by their thumbprints, which the vector lists.
  let debug = format!("{:?}", RootKeys::new([es, ml]).unwrap());
  assert_eq!(
    debug,
    format!(
      "[{:?}, {:?}]",
      text("/server_key_set/root_kids/es384"),
      text("/server_key_set/root_kids/ml_dsa_87")
    )
  );
}

#[test]
fn the_vector_parses_and_the_cert_record_carries_it() {
  let document = KeySetDocument::parse(signed().as_bytes()).unwrap();
  assert!(format!("{document:?}").starts_with("KeySetDocument"));
  // The record's bytes, in standard base64: the `Client-Cert` field form without its colons.
  // Decoding all 16 KB costs about a minute under Miri, so there only the first 66 bytes, the
  // framing and the start of the document, are compared with the record rebuilt from the
  // document; natively the whole record is.
  let encoded = text("/server_key_set/cert_rdata_base64");
  let rdata = keris_core::cert_rdata(signed().as_bytes()).unwrap();
  let (head, _) = encoded.split_at(88);
  assert!(rdata.starts_with(&keris_core::parse_client_cert_field(&format!(":{head}:")).unwrap()));
  if !cfg!(miri) {
    assert_eq!(
      keris_core::parse_client_cert_field(&format!(":{encoded}:")).unwrap(),
      rdata
    );
  }
  assert_eq!(key_set_from_cert_rdata(&rdata), Ok(signed().as_bytes()));
  assert_eq!(
    KeySetDocument::parse(&vec![b' '; keris_core::MAX_KEY_SET_BYTES + 1]).err(),
    Some(KeySetError::TooLarge)
  );
  // Edits of the 12 KB document by string, not through serde: each reparse costs seconds under
  // Miri. There only the first runs, which fails before the payload is decoded; keris_core's
  // tests reject every malformed serialization with a one-key set instead.
  let (payload, signatures) = signed().split_once(r#","signatures":"#).unwrap();
  let cases = [
    signed().replacen(r#"{"payload""#, r#"{"header":{},"payload""#, 1),
    format!("{payload},\"signatures\":[]}}"),
    {
      let (head, tail) = signatures.split_once(r#""signature":""#).unwrap();
      let (_, rest) = tail.split_once('"').unwrap();
      format!("{payload},\"signatures\":{head}\"signature\":\"AAAA\"{rest}")
    },
    format!(
      "{{\"payload\":\"{}\",\"signatures\":{signatures}",
      base64url::encode(b"{\"keys\":[],\"iat\":1,\"exp\":2}")
    ),
  ];
  let run = if cfg!(miri) { 1 } else { cases.len() };
  for bad in cases.iter().take(run) {
    assert_ne!(bad, signed());
    assert_eq!(
      KeySetDocument::parse(bad.as_bytes()).err(),
      Some(KeySetError::Malformed),
      "{:.80}",
      bad
    );
  }
}

/// Signed and verified: too slow for Miri.
#[cfg(test)]
mod signed {
  // A glob import of the parent would make `test` ambiguous in a JS host; name it here too.
  use super::*;
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  #[cfg_attr(
    miri,
    ignore = "ES384 and ML-DSA under Miri take minutes per operation; cryptographic backends are tested natively and on WASM"
  )]
  fn the_vector_verifies_with_every_backend() {
    for &backend in MlDsaBackend::ALL {
      let set = KeySetDocument::parse(signed().as_bytes())
        .unwrap()
        .with_ml_dsa(backend)
        .verify(&roots(), NOW, Some(SET_IAT))
        .unwrap();
      assert_eq!((set.iat(), set.exp()), (SET_IAT, SET_EXP));
      let issuer: ServerKeyId = "srv-sig-2026-12".parse().unwrap();
      let encryption: ServerKeyId = "srv-enc-2026-12".parse().unwrap();
      let key = set.issuer_key(&issuer).unwrap();
      assert_eq!(key.alg(), keris_core::Algorithm::Es384MlDsa87);
      assert_eq!(set.issuer_keys().len(), 1);
      assert_eq!(set.encryption_keys().len(), 1);
      assert_eq!(set.issuer_key(&encryption), None);
      // The encryption key is the `epy` vector's server key.
      let epy = &vector("epy")["server_encryption_key"];
      let jwk = set.encryption_key(&encryption).unwrap();
      assert_eq!(base64url::encode(jwk.x()), epy["x"].as_str().unwrap());
      assert_eq!(base64url::encode(jwk.y()), epy["y"].as_str().unwrap());
    }
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "ES384 and ML-DSA under Miri take minutes per operation; cryptographic backends are tested natively and on WASM"
  )]
  fn time_and_rollback_are_checked() {
    assert_eq!(verify(signed(), SET_EXP + 60, None), Ok(()));
    assert_eq!(verify(signed(), SET_EXP + 61, None), Err(KeySetError::Time));
    assert_eq!(verify(signed(), SET_IAT - 60, None), Ok(()));
    assert_eq!(verify(signed(), SET_IAT - 61, None), Err(KeySetError::Time));
    // Rollback: a lower `iat` than the last accepted set is refused, an equal one accepted.
    assert_eq!(verify(signed(), NOW, Some(SET_IAT + 1)), Err(KeySetError::Stale));
    assert_eq!(verify(signed(), NOW, Some(SET_IAT)), Ok(()));
    assert_eq!(verify(signed(), NOW, Some(SET_IAT - 1)), Ok(()));
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "ES384 and ML-DSA under Miri take minutes per operation; cryptographic backends are tested natively and on WASM"
  )]
  fn both_root_signatures_must_verify() {
    // Each signature flipped in turn, and each removed in turn.
    for index in 0..2 {
      let flipped = edited(|value| {
        let signature = value["signatures"][index]["signature"].as_str().unwrap();
        let mut bytes = base64url::decode(signature).unwrap();
        bytes[10] ^= 1;
        value["signatures"][index]["signature"] = Value::from(base64url::encode(&bytes));
      });
      assert_eq!(verify(&flipped, NOW, None), Err(KeySetError::Signature), "{index}");
      let removed = edited(|value| {
        value["signatures"].as_array_mut().unwrap().remove(index);
      });
      assert_eq!(verify(&removed, NOW, None), Err(KeySetError::Signature), "{index}");
    }
    // The payload changed under both signatures.
    let payload = edited(|value| {
      let json = base64url::decode(value["payload"].as_str().unwrap()).unwrap();
      let json = String::from_utf8(json)
        .unwrap()
        .replace("srv-enc-2026-12", "srv-enc-2026-13");
      value["payload"] = Value::from(base64url::encode(json.as_bytes()));
    });
    assert_eq!(verify(&payload, NOW, None), Err(KeySetError::Signature));
    // Signed by other roots than the configured ones.
    let (key, root) = other_es384();
    let others = RootKeys::new([root, ml_dsa_root()]).unwrap();
    let result = KeySetDocument::parse(signed().as_bytes())
      .unwrap()
      .verify(&others, NOW, None);
    assert_eq!(result.err(), Some(KeySetError::Signature));
    // A signature by a root this binary does not know is ignored, as in a root rotation; one by
    // a configured root must verify.
    let (_, other) = other_es384();
    let extra = with_extra_signature(&key, &other);
    assert_eq!(verify(&extra, NOW, None), Ok(()));
    let with_new_root = RootKeys::new([es384_root(), other.clone(), ml_dsa_root()]).unwrap();
    let verified = KeySetDocument::parse(extra.as_bytes())
      .unwrap()
      .verify(&with_new_root, NOW, None);
    assert!(verified.is_ok());
    let wrong_key = p384::ecdsa::SigningKey::from_slice(&[8; 48]).unwrap();
    let forged = with_extra_signature(&wrong_key, &other);
    let refused = KeySetDocument::parse(forged.as_bytes())
      .unwrap()
      .verify(&with_new_root, NOW, None);
    assert_eq!(refused.err(), Some(KeySetError::Signature));
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "ES384 and ML-DSA under Miri take minutes per operation; cryptographic backends are tested natively and on WASM"
  )]
  fn root_rotation_and_signature_counts() {
    // A new root pair, cross-signing beside the current one: four signatures. Old binaries,
    // new binaries and binaries that know both accept the set.
    let (es_key, es_root) = other_es384();
    let (ml_key, ml_root) = other_ml_dsa();
    let both = with_extra_ml_dsa_signature(&with_extra_signature(&es_key, &es_root), &ml_key, &ml_root);
    for (roots, what) in [
      (vec![es384_root(), ml_dsa_root()], "old roots"),
      (vec![es_root.clone(), ml_root.clone()], "new roots"),
      (
        vec![es384_root(), ml_dsa_root(), es_root.clone(), ml_root.clone()],
        "both",
      ),
    ] {
      let result = KeySetDocument::parse(both.as_bytes())
        .unwrap()
        .verify(&RootKeys::new(roots).unwrap(), NOW, None);
      assert!(result.is_ok(), "{what}");
    }
    // Only the new ES384 root and the old ML-DSA root configured: one of each family verifies.
    let mixed = RootKeys::new([es_root.clone(), ml_dsa_root()]).unwrap();
    assert!(
      KeySetDocument::parse(both.as_bytes())
        .unwrap()
        .verify(&mixed, NOW, None)
        .is_ok()
    );
    // One family missing: the new roots configured, but the set carries only the new ES384
    // signature.
    let one_family = with_extra_signature(&es_key, &es_root);
    let new_roots = RootKeys::new([es_root.clone(), ml_root.clone()]).unwrap();
    let result = KeySetDocument::parse(one_family.as_bytes())
      .unwrap()
      .verify(&new_roots, NOW, None);
    assert_eq!(result.err(), Some(KeySetError::Signature));
    // A configured ML-DSA root whose signature fails, beside one of the same family that
    // verifies: refused. The new ML-DSA root's signature is made with a non-empty context.
    let bad_context = {
      let protected = base64url::encode(ml_root.protected_header().as_bytes());
      let mut value: Value = serde_json::from_str(signed()).unwrap();
      let payload = value["payload"].as_str().unwrap().to_owned();
      let signature = ml_key
        .sign_deterministic(
          format!("{protected}.{payload}").as_bytes(),
          keris_core::KEY_SET_TYPE.as_bytes(),
        )
        .unwrap();
      value["signatures"].as_array_mut().unwrap().push(
        serde_json::json!({"protected": protected, "signature": base64url::encode(signature.encode().as_slice())}),
      );
      value.to_string()
    };
    let all = RootKeys::new([es384_root(), ml_dsa_root(), ml_root.clone()]).unwrap();
    let result = KeySetDocument::parse(bad_context.as_bytes())
      .unwrap()
      .verify(&all, NOW, None);
    assert_eq!(result.err(), Some(KeySetError::Signature));
    // Without that root configured, the same signature is an unknown root's and is ignored.
    assert_eq!(verify(&bad_context, NOW, None), Ok(()));
    // Five signatures are refused before any is checked.
    let five = with_extra_signature(&es_key, &es_root);
    let five = with_extra_ml_dsa_signature(&five, &ml_key, &ml_root);
    let five = {
      let mut value: Value = serde_json::from_str(&five).unwrap();
      // A fifth, distinct root: its kid differs from the other four.
      let fifth = p384::ecdsa::SigningKey::from_slice(&[8; 48]).unwrap();
      let point = fifth.verifying_key().to_sec1_point(false);
      let jwk = EcPublicJwk::new(keris_core::Curve::P384, point.x().unwrap(), point.y().unwrap()).unwrap();
      let protected = base64url::encode(RootKey::es384(jwk).unwrap().protected_header().as_bytes());
      let mut extra = value["signatures"][0].clone();
      extra["protected"] = Value::from(protected);
      value["signatures"].as_array_mut().unwrap().push(extra);
      value.to_string()
    };
    assert_eq!(
      KeySetDocument::parse(five.as_bytes()).err(),
      Some(KeySetError::Malformed)
    );
  }
}
