#![no_main]

//! An access token and the request it signs (section "Token exchange profile"), against the
//! vector key set, issuer and device key. The input is a request's header lines, `Name: value`,
//! then an empty line and the body; with no `Authorization` line the vector token is used.
//! Nothing may panic, and an accepted request must hand out the record window the specification
//! gives the token.

use std::sync::LazyLock;

use keris_core::{
  Algorithm, CompositePublicKey, Curve, EcPublicJwk, KeyRole, MlDsa87PublicJwk, RootKey, Subject, TokenType, base64url,
  key_set_from_cert_rdata, parse_client_cert_field,
};
use keris_verifier::{AccessToken, Context, KeySetDocument, PinnedKey, RootKeys, SignedRequest, VerifiedKeySet};
use libfuzzer_sys::fuzz_target;

const VECTORS: &str = include_str!("../../vectors/elide-cloud-token-vectors.json");
const NOW: u64 = 1_797_019_750;

/// The string value of the first `"name": "..."` member after `after` in the vectors file.
fn value(after: &str, name: &str) -> &'static str {
  let start = VECTORS.find(after).unwrap();
  let rest = &VECTORS[start..];
  let key = format!("\"{name}\": \"");
  let from = rest.find(&key).unwrap() + key.len();
  let len = rest[from..].find('"').unwrap();
  &rest[from..from + len]
}

fn decoded(after: &str, name: &str) -> Vec<u8> {
  base64url::decode(value(after, name)).unwrap()
}

static KEY_SET: LazyLock<VerifiedKeySet> = LazyLock::new(|| {
  let at = "\"root_keys\"";
  let roots = RootKeys::new([
    RootKey::Es384(EcPublicJwk::new(Curve::P384, &decoded(at, "x"), &decoded(at, "y")).unwrap()),
    RootKey::MlDsa87(MlDsa87PublicJwk::new(&decoded(at, "pub")).unwrap()),
  ])
  .unwrap();
  // The CERT record carries the exact document, without the JSON string escaping; its base64 is
  // the standard alphabet, as a `Client-Cert` value is.
  let rdata = parse_client_cert_field(&format!(":{}:", value("\"server_key_set\"", "cert_rdata_base64"))).unwrap();
  let document = key_set_from_cert_rdata(&rdata).unwrap();
  KeySetDocument::parse(document)
    .unwrap()
    .verify(&roots, NOW, None)
    .unwrap()
});
static DEVICE: LazyLock<CompositePublicKey> = LazyLock::new(|| {
  let at = "\"device_key\"";
  let ec = EcPublicJwk::new(Curve::P256, &decoded(at, "x"), &decoded(at, "y")).unwrap();
  CompositePublicKey::new(
    Algorithm::Es256MlDsa87,
    ec,
    MlDsa87PublicJwk::new(&decoded(at, "pub")).unwrap(),
  )
  .unwrap()
});
static TOKEN: LazyLock<&str> = LazyLock::new(|| value("\"access_token\": {", "token"));

fuzz_target!(|data: &[u8]| {
  let Ok(text) = core::str::from_utf8(data) else { return };
  let (head, body) = match text.split_once("\n\n") {
    Some((head, body)) => (head, Some(body.as_bytes())),
    None => (text, None),
  };
  let headers: Vec<(&str, &str)> = head.lines().filter_map(|line| line.split_once(": ")).collect();
  let token = headers
    .iter()
    .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
    .and_then(|(_, value)| value.strip_prefix("Bearer "))
    .unwrap_or(*TOKEN);
  let request = SignedRequest {
    method: "POST",
    target_uri: "https://admin.elide.cloud/v1/cache/purge",
    headers: &headers,
    body,
  };
  let pin = PinnedKey {
    key: &DEVICE,
    sub: Subject::github(171_284).unwrap(),
    expires_at: NOW + 86_400,
    revoked: false,
  };
  let context = Context::new(NOW, "https://admin.elide.cloud");
  for nonce in [None, Some("n-1")] {
    let Ok(parsed) = AccessToken::parse(token) else { return };
    let Ok(issued) = parsed.verify(&KEY_SET, "https://auth.elide.cloud", &context) else {
      return;
    };
    if let Ok(unconsumed) = issued.verify_request(&pin, &request, &context, nonce) {
      let key = unconsumed.replay_key();
      assert_eq!(key.typ, TokenType::AccessToken);
      assert!(key.record_until <= NOW + 60 + 60 + 60);
      assert_eq!(
        unconsumed.consumed(true).unwrap().claims().cnf_kid,
        DEVICE.kid(KeyRole::Device)
      );
    }
  }
});
