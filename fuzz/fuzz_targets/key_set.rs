#![no_main]

//! The signed server key set (section "Server key publication profile"): any bytes, as the
//! document served at `signed_jwks_uri` and as the RDATA of its DNS CERT record. Nothing may
//! panic, an accepted set must re-serialize to a payload that parses back to itself, and the
//! verifier's parse must agree with the core one.

use keris_core::{KeySet, MAX_KEY_SET_BYTES, SignedKeySet, key_set_from_cert_rdata};
use keris_verifier::{KeySetDocument, KeySetError};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  if let Ok(signed) = SignedKeySet::parse(data) {
    assert!(data.len() <= MAX_KEY_SET_BYTES);
    assert!(!signed.signatures().is_empty());
    let set = signed.key_set_unverified();
    assert_eq!(KeySet::from_json(set.to_json().as_bytes()).as_ref(), Ok(set));
  }
  match KeySetDocument::parse(data) {
    Ok(_) => assert!(SignedKeySet::parse(data).is_ok()),
    Err(KeySetError::TooLarge) => assert!(data.len() > MAX_KEY_SET_BYTES),
    Err(_) => {}
  }
  if let Ok(inner) = key_set_from_cert_rdata(data) {
    assert!(!inner.is_empty() && inner.len() < data.len());
    let _ = SignedKeySet::parse(inner);
  }
});
