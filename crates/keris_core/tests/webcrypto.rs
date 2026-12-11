//! Proves the JS host's WebCrypto is reachable from WASM, which a WebCrypto-backed
//! cryptographic backend depends on. Runs only where there is a JS host.
#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

use js_sys::{Array, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen]
extern "C" {
  // `crypto.subtle` is a global in browsers, Cloudflare Workers and Node.
  #[wasm_bindgen(js_namespace = ["crypto", "subtle"], js_name = digest)]
  fn subtle_digest(algorithm: &str, data: &[u8]) -> Promise;
  #[wasm_bindgen(js_namespace = ["crypto", "subtle"], js_name = generateKey)]
  fn subtle_generate_key(algorithm: &JsValue, extractable: bool, usages: &JsValue) -> Promise;
  #[wasm_bindgen(js_namespace = ["crypto", "subtle"], js_name = sign)]
  fn subtle_sign(algorithm: &JsValue, key: &JsValue, data: &[u8]) -> Promise;
  #[wasm_bindgen(js_namespace = ["crypto", "subtle"], js_name = verify)]
  fn subtle_verify(algorithm: &JsValue, key: &JsValue, signature: &JsValue, data: &[u8]) -> Promise;
}

fn ml_dsa_87(context: Option<&str>) -> JsValue {
  let algorithm = Object::new();
  Reflect::set(&algorithm, &"name".into(), &"ML-DSA-87".into()).unwrap();
  if let Some(context) = context {
    Reflect::set(&algorithm, &"context".into(), &Uint8Array::from(context.as_bytes())).unwrap();
  }
  algorithm.into()
}

#[wasm_bindgen_test]
async fn sha512_of_the_empty_string_matches_the_known_answer() {
  let digest = JsFuture::from(subtle_digest("SHA-512", b"")).await.unwrap();
  let digest = Uint8Array::new(&digest).to_vec();
  assert_eq!(digest.len(), 64);
  assert_eq!(digest[..4], [0xcf, 0x83, 0xe1, 0x35]);
}

/// The post-quantum half of every composite signature, with the `typ` value as its context
/// string (specification section 6). On Cloudflare Workers this needs the
/// `webcrypto_modern_algorithms` compatibility flag.
#[wasm_bindgen_test]
async fn ml_dsa_87_signs_and_verifies_with_a_context_string() {
  let message = b"header.payload";
  let usages = Array::of2(&"sign".into(), &"verify".into());
  let pair = JsFuture::from(subtle_generate_key(&ml_dsa_87(None), false, &usages))
    .await
    .unwrap();
  let private = Reflect::get(&pair, &"privateKey".into()).unwrap();
  let public = Reflect::get(&pair, &"publicKey".into()).unwrap();

  let device = ml_dsa_87(Some("vnd.elide.cloud+jwt"));
  let signature = JsFuture::from(subtle_sign(&device, &private, message)).await.unwrap();
  assert_eq!(Uint8Array::new(&signature).length(), 4627);

  let verified = JsFuture::from(subtle_verify(&device, &public, &signature, message))
    .await
    .unwrap();
  assert_eq!(verified.as_bool(), Some(true));

  // A device-token signature must not verify as a sudo-token signature.
  let sudo = ml_dsa_87(Some("vnd.elide.cloud#sudo+jwt"));
  let confused = JsFuture::from(subtle_verify(&sudo, &public, &signature, message))
    .await
    .unwrap();
  assert_eq!(confused.as_bool(), Some(false));
}
