//! The committed specification vectors, as the first interoperability check.

use keris_core::{Compact, MAX_TOKEN_BYTES};
use serde_json::Value;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

// Compiled in, so the test also runs under Miri's filesystem isolation.
const VECTORS: &str = include_str!("../../../vectors/elide-cloud-token-vectors.json");

fn tokens(value: &Value, path: &str, out: &mut Vec<(String, String)>) {
  let Value::Object(map) = value else { return };
  for (key, child) in map {
    match child {
      Value::String(token) if key == "token" => out.push((path.to_owned(), token.clone())),
      _ => tokens(child, &format!("{path}/{key}"), out),
    }
  }
}

#[test]
fn every_vector_token_is_well_framed() {
  let vectors: Value = serde_json::from_str(VECTORS).unwrap();
  let mut found = Vec::new();
  tokens(&vectors, "", &mut found);
  assert_eq!(found.len(), 8, "the vector file holds eight tokens and proofs");
  for (path, token) in found {
    assert!(token.len() <= MAX_TOKEN_BYTES, "{path} is over the size limit");
    let compact = Compact::split(&token).unwrap_or_else(|error| panic!("{path}: {error}"));
    assert_eq!(format!("{}.{}", compact.signing_input(), compact.signature()), token);
  }
}
