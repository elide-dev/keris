//! Key set publication against the committed vector: the same payload and signing inputs, the
//! vector document rebuilt byte for byte from its own signatures, and new documents signed by
//! the vector roots in software, checked by `keris_verifier` as a client checks them.
//!
//! Every test here signs or verifies ML-DSA, which under Miri takes minutes, so they run natively
//! and on WASM only.

use keris_core::{IssuerKey, KeySet, MlDsa87PublicJwk, RootAlgorithm, RootKey, base64url};
use keris_issuer::software::{SoftwareIssuerKey, SoftwareRootKey};
use keris_issuer::{IssueError, IssuerSigner, RootSigner, SigningRandomness, UnsignedKeySet};
use keris_verifier::{KeySetDocument, KeySetError, RootKeys};
use serde_json::Value;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const VECTORS: &str = include_str!("../../../vectors/elide-cloud-token-vectors.json");

/// Fixtures that may fail loudly, as tests may (`clippy.toml` allows it only in test code).
#[cfg(test)]
mod support {
  use super::*;

  pub(super) fn vectors() -> &'static Value {
    static PARSED: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| serde_json::from_str(VECTORS).unwrap());
    &PARSED
  }

  pub(super) fn value(pointer: &str) -> &'static Value {
    vectors().pointer(pointer).unwrap()
  }

  pub(super) fn text(pointer: &str) -> &'static str {
    value(pointer).as_str().unwrap()
  }

  pub(super) fn bytes<const N: usize>(pointer: &str) -> [u8; N] {
    base64url::decode(text(pointer)).unwrap().try_into().unwrap()
  }

  /// The vector key set, from its payload.
  pub(super) fn key_set() -> KeySet {
    KeySet::from_json(value("/server_key_set/payload").to_string().as_bytes()).unwrap()
  }

  pub(super) fn roots() -> Vec<RootKey> {
    let es =
      keris_core::EcPublicJwk::from_json(value("/server_key_set/root_keys/es384").to_string().as_bytes()).unwrap();
    let ml = MlDsa87PublicJwk::from_json(value("/server_key_set/root_keys/ml_dsa_87").to_string().as_bytes()).unwrap();
    vec![RootKey::es384(es).unwrap(), RootKey::MlDsa87(ml)]
  }

  pub(super) fn root_signers() -> (SoftwareRootKey, SoftwareRootKey) {
    (
      SoftwareRootKey::es384(&bytes("/server_key_set/private_keys/root_es384_d")).unwrap(),
      SoftwareRootKey::ml_dsa_87(&bytes("/server_key_set/private_keys/root_ml_dsa_87_seed")).unwrap(),
    )
  }

  pub(super) fn issuer_key() -> SoftwareIssuerKey {
    SoftwareIssuerKey::from_secrets(
      "srv-sig-2026-12".parse().unwrap(),
      &bytes("/server_key_set/private_keys/issuer_es384_d"),
      &bytes("/server_key_set/private_keys/issuer_ml_dsa_87_seed"),
    )
    .unwrap()
  }

  /// Distinct randomness for each call, as a CSPRNG would give.
  pub(super) fn counter(start: u8) -> impl FnMut() -> SigningRandomness {
    let mut next = start;
    move || {
      next = next.wrapping_add(1);
      SigningRandomness::new([next; 32])
    }
  }

  /// The vector document's signatures, in document order.
  pub(super) fn vector_signatures() -> Vec<Vec<u8>> {
    let document: Value = serde_json::from_str(text("/server_key_set/signed_key_set")).unwrap();
    document["signatures"]
      .as_array()
      .unwrap()
      .iter()
      .map(|signature| base64url::decode(signature["signature"].as_str().unwrap()).unwrap())
      .collect()
  }

  pub(super) fn verify(document: &str, roots: &[RootKey], now: u64) -> Result<(), KeySetError> {
    let roots = RootKeys::new(roots.iter().cloned()).unwrap();
    KeySetDocument::parse(document.as_bytes())?
      .verify(&roots, now, None)
      .map(|_| ())
  }
}

use support::*;

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA under Miri takes minutes per operation; tested natively and on WASM"
)]
fn the_vector_document_is_rebuilt_byte_for_byte() {
  let unsigned = UnsignedKeySet::new(key_set(), &roots()).unwrap();
  let document: Value = serde_json::from_str(text("/server_key_set/signed_key_set")).unwrap();
  let payload = document["payload"].as_str().unwrap();
  for (request, signature) in unsigned
    .signing_requests()
    .iter()
    .zip(document["signatures"].as_array().unwrap())
  {
    let protected = signature["protected"].as_str().unwrap();
    assert_eq!(request.signing_input(), format!("{protected}.{payload}").as_bytes());
  }
  let kids = value("/server_key_set/root_kids");
  assert_eq!(unsigned.signing_requests()[0].kid(), kids["es384"].as_str().unwrap());
  assert_eq!(
    unsigned.signing_requests()[1].kid(),
    kids["ml_dsa_87"].as_str().unwrap()
  );

  let published = unsigned.finish(&vector_signatures()).unwrap();
  assert_eq!(published.signed_document(), text("/server_key_set/signed_key_set"));
  let rdata = <base64ct::Base64 as base64ct::Encoding>::decode_vec(text("/server_key_set/cert_rdata_base64"));
  assert_eq!(published.cert_rdata(), rdata.unwrap());
  let plain: Value = serde_json::from_str(published.jwks()).unwrap();
  assert_eq!(plain["keys"], value("/server_key_set/payload")["keys"]);
  assert_eq!(plain.as_object().unwrap().len(), 1);
  assert_eq!(published.key_set(), &key_set());
}

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA under Miri takes minutes per operation; tested natively and on WASM"
)]
fn software_roots_sign_a_set_a_client_accepts() {
  let (es, ml) = root_signers();
  assert_eq!(vec![es.root(), ml.root()], roots());
  let published = UnsignedKeySet::new(key_set(), &roots())
    .unwrap()
    .sign_with(&[&ml, &es], counter(0))
    .unwrap();
  let iat = key_set().iat();
  assert_eq!(verify(published.signed_document(), &roots(), iat), Ok(()));
  let rdata = published.cert_rdata();
  assert_eq!(
    keris_core::key_set_from_cert_rdata(rdata),
    Ok(published.signed_document().as_bytes())
  );
  // ES384 is deterministic; hedged ML-DSA is not, so other randomness gives another signature.
  let again = UnsignedKeySet::new(key_set(), &roots())
    .unwrap()
    .sign_with(&[&es, &ml], counter(100))
    .unwrap();
  let signatures = |document: &str| {
    let document: Value = serde_json::from_str(document).unwrap();
    document["signatures"]
      .as_array()
      .unwrap()
      .iter()
      .map(|signature| signature["signature"].as_str().unwrap().to_owned())
      .collect::<Vec<_>>()
  };
  let (first, second) = (
    signatures(published.signed_document()),
    signatures(again.signed_document()),
  );
  assert_eq!(first[0], second[0]);
  assert_ne!(first[1], second[1]);
  assert_eq!(verify(again.signed_document(), &roots(), iat), Ok(()));
}

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA under Miri takes minutes per operation; tested natively and on WASM"
)]
fn a_rotation_carries_the_new_roots_signatures_too() {
  let (es, ml) = root_signers();
  let new_ml = SoftwareRootKey::ml_dsa_87(&[42; 32]).unwrap();
  let new_es = SoftwareRootKey::es384(&[42; 48]).unwrap();
  let all = [es.root(), ml.root(), new_es.root(), new_ml.root()];
  let published = UnsignedKeySet::new(key_set(), &all)
    .unwrap()
    .sign_with(&[&es, &ml, &new_es, &new_ml], counter(0))
    .unwrap();
  // Binaries that know either pair accept it.
  let iat = key_set().iat();
  assert_eq!(verify(published.signed_document(), &roots(), iat), Ok(()));
  assert_eq!(
    verify(published.signed_document(), &[new_es.root(), new_ml.root()], iat),
    Ok(())
  );
  // A root without a signer cannot be signed for.
  assert!(matches!(
    UnsignedKeySet::new(key_set(), &all)
      .unwrap()
      .sign_with(&[&es, &ml], counter(0)),
    Err(IssueError::KeySet(KeySetError::Malformed))
  ));
}

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA under Miri takes minutes per operation; tested natively and on WASM"
)]
fn a_bad_signature_is_caught_before_publication() {
  let mut signatures = vector_signatures();
  // One flipped bit, in the ML-DSA signature and then in the ES384 one.
  signatures[1][0] ^= 1;
  assert!(matches!(
    UnsignedKeySet::new(key_set(), &roots()).unwrap().finish(&signatures),
    Err(IssueError::KeySet(KeySetError::Signature))
  ));
  let mut signatures = vector_signatures();
  signatures[0][95] ^= 1;
  assert!(matches!(
    UnsignedKeySet::new(key_set(), &roots()).unwrap().finish(&signatures),
    Err(IssueError::KeySet(KeySetError::Signature))
  ));
  // A signature over another set.
  let (es, ml) = root_signers();
  let other = KeySet::new(
    key_set().iat() + 1,
    key_set().exp(),
    key_set().signing_keys().to_vec(),
    key_set().encryption_keys().to_vec(),
  )
  .unwrap();
  let mut randomness = counter(0);
  let foreign: Vec<Vec<u8>> = UnsignedKeySet::new(other, &roots())
    .unwrap()
    .signing_requests()
    .iter()
    .zip([&es as &dyn RootSigner, &ml])
    .map(|(request, signer)| signer.sign(request.signing_input(), randomness()).unwrap())
    .collect();
  assert!(matches!(
    UnsignedKeySet::new(key_set(), &roots()).unwrap().finish(&foreign),
    Err(IssueError::KeySet(KeySetError::Signature))
  ));
}

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA under Miri takes minutes per operation; tested natively and on WASM"
)]
fn the_software_issuer_key_is_the_vector_signing_key() {
  let key = issuer_key();
  let set = key_set();
  let published: &IssuerKey = &set.signing_keys()[0];
  assert_eq!(key.issuer_key(), published);
  assert_eq!(&key.kid(), published.kid());
  assert_eq!(&key.public_key(), published.key());
  assert!(format!("{key:?}").contains("srv-sig-2026-12"));
  assert_eq!(RootAlgorithm::Es384.signature_len(), 96);
  let message = b"signing input";
  let signature = key.sign(message, b"at+jwt", SigningRandomness::new([1; 32])).unwrap();
  assert_eq!(signature.len(), 96 + keris_core::ML_DSA_87_SIGNATURE_LEN);
  // The ECDSA half is deterministic; the ML-DSA half is hedged.
  let again = key.sign(message, b"at+jwt", SigningRandomness::new([2; 32])).unwrap();
  assert_eq!(signature[..96], again[..96]);
  assert_ne!(signature[96..], again[96..]);
  // Both halves verify on their own: ES384 over the message, and pure ML-DSA-87 with the context.
  let es_public = p384::ecdsa::VerifyingKey::from_sec1_bytes(
    &[&[4][..], published.key().ec().x(), published.key().ec().y()].concat(),
  )
  .unwrap();
  let es_signature = p384::ecdsa::Signature::from_slice(&signature[..96]).unwrap();
  p384::ecdsa::signature::Verifier::verify(&es_public, message, &es_signature).unwrap();
  let pq_public =
    ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&published.key().pq().public_key().try_into().unwrap());
  let pq_signature = ml_dsa::Signature::<ml_dsa::MlDsa87>::decode(&signature[96..].try_into().unwrap()).unwrap();
  assert!(pq_public.verify_with_context(message, b"at+jwt", &pq_signature));
  assert!(!pq_public.verify_with_context(message, b"", &pq_signature));
  // With all-zero randomness, hedged signing is FIPS 204's deterministic variant, which shows the
  // context is framed as pure ML-DSA frames it.
  let zero = key.sign(message, b"at+jwt", SigningRandomness::new([0; 32])).unwrap();
  let seed = bytes::<32>("/server_key_set/private_keys/issuer_ml_dsa_87_seed");
  let expanded = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa87>::from_seed(&seed.into());
  let deterministic = expanded.sign_deterministic(message, b"at+jwt").unwrap();
  assert_eq!(zero[96..], deterministic.encode()[..]);
  // A context longer than ML-DSA allows is refused, not truncated.
  assert!(key.sign(message, &[0; 256], SigningRandomness::new([1; 32])).is_err());
}
