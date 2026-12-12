#![no_main]

//! Device and sudo token verification end to end, against the vector keys: parse, the pin,
//! both signature halves, the claims checks and the request match. Nothing may panic, and the
//! typestate must agree with `classify`.

use std::sync::LazyLock;

use keris_core::{CompositePublicKey, KeyRole, Subject};
use keris_verifier::{
  ClientCertificate, Context, DeviceToken, HttpRequest, MlDsaBackend, PinnedKey, SudoToken, TokenType, classify,
};
use libfuzzer_sys::fuzz_target;

const VECTORS: &str = include_str!("../../vectors/elide-cloud-token-vectors.json");
const IAT: u64 = 1_797_019_740;

/// The JSON object that follows the first occurrence of `"name": ` in the vectors file.
fn object(name: &str) -> &'static str {
  let start = VECTORS.find(&format!("\"{name}\": {{")).unwrap() + name.len() + 4;
  let mut depth = 0usize;
  for (i, c) in VECTORS[start..].char_indices() {
    match c {
      '{' => depth += 1,
      '}' => {
        depth -= 1;
        if depth == 0 {
          return &VECTORS[start..=start + i];
        }
      }
      _ => {}
    }
  }
  unreachable!()
}

static DEVICE: LazyLock<CompositePublicKey> =
  LazyLock::new(|| CompositePublicKey::from_json(object("dk").as_bytes()).unwrap());
static SUDO: LazyLock<CompositePublicKey> =
  LazyLock::new(|| CompositePublicKey::from_json(object("sk").as_bytes()).unwrap());

/// The vector client certificate, for the certificate-bound device token.
static CERTIFICATE: LazyLock<ClientCertificate> = LazyLock::new(|| {
  let start = VECTORS.find("\"client_cert_header\": \"").unwrap() + 23;
  let len = VECTORS[start..].find('"').unwrap();
  ClientCertificate::from_client_cert_header(&VECTORS[start..start + len]).unwrap()
});

fn pin(key: &CompositePublicKey) -> PinnedKey<'_> {
  PinnedKey {
    key,
    sub: Subject::github(171_284).unwrap(),
    expires_at: IAT + 86_400,
    revoked: false,
  }
}

fuzz_target!(|data: &[u8]| {
  let Ok(token) = core::str::from_utf8(data) else { return };
  let context = Context::new(IAT, "https://cache.elide.cloud")
    .with_ml_dsa(MlDsaBackend::RustCrypto)
    .with_client_certificate(&CERTIFICATE);
  let typ = classify("Bearer", token);
  if let Ok(parsed) = DeviceToken::parse(token) {
    assert_eq!(typ, Ok(TokenType::Device));
    assert_eq!(parsed.kid().role(), KeyRole::Device);
    if let Ok(unconsumed) = parsed.verify(&pin(&DEVICE), &context) {
      let key = unconsumed.replay_key();
      assert!(key.record_until >= IAT);
      // Only a certificate-bound token may skip the jti record.
      let verified = match unconsumed.into_reusable() {
        Ok(verified) => {
          assert!(verified.claims().cnf.is_some());
          verified
        }
        Err(unconsumed) => unconsumed.consumed(true).unwrap(),
      };
      assert_eq!(verified.claims().aud, "https://cache.elide.cloud");
    }
  }
  if let Ok(parsed) = SudoToken::parse(token) {
    assert_eq!(typ, Ok(TokenType::Sudo));
    let request = HttpRequest {
      method: "POST",
      target_uri: "https://admin.elide.cloud/v1/cache/purge",
      content_digest: Some(
        "sha-512=:fcSxdCGgB90A9t9CxcF5+qzjV1+/NppAd+xVFgRE921Pu9IBZhBreN6FLjoG5UrCbbzW3V//b+c9zJyVkqHrsA==:",
      ),
      body: Some(br#"{"project":"elide-dev/elide","prefix":"ci/"}"#),
    };
    let context = Context::new(IAT, "https://admin.elide.cloud");
    let _ = parsed.verify(&pin(&SUDO), &context, &request);
  }
});
