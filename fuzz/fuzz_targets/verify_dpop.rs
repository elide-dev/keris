#![no_main]

//! A DPoP-bound SSH token with its proof (section "DPoP binding profile"), against the vector
//! SSH key and request. The input is a proof, or a token and a proof on two lines. Nothing may
//! panic, and an accepted proof must have the record window the specification gives it.

use std::sync::LazyLock;

use keris_core::{SshPublicKey, Subject, TokenType};
use keris_verifier::{Context, DpopProof, HttpRequest, SshAccount, SshToken};
use libfuzzer_sys::fuzz_target;

const VECTORS: &str = include_str!("../../vectors/elide-cloud-token-vectors.json");
const PROOF_IAT: u64 = 1_797_019_750;

/// The string value of the first `"name": "..."` member after `after` in the vectors file.
fn value(after: &str, name: &str) -> &'static str {
  let start = VECTORS.find(after).unwrap();
  let rest = &VECTORS[start..];
  let key = format!("\"{name}\": \"");
  let from = rest.find(&key).unwrap() + key.len();
  let len = rest[from..].find('"').unwrap();
  &rest[from..from + len]
}

static KEY: LazyLock<Vec<SshPublicKey>> =
  LazyLock::new(|| vec![value("\"ssh_public_key\"", "ssh_public_key").parse().unwrap()]);
static BOUND: LazyLock<&str> = LazyLock::new(|| value("\"bound_ssh_token\"", "token"));

fuzz_target!(|data: &[u8]| {
  let Ok(text) = core::str::from_utf8(data) else { return };
  let (token, proof) = text.split_once('\n').unwrap_or((*BOUND, text));
  let Ok(proof) = DpopProof::parse(&[proof]) else { return };
  let account = SshAccount { sub: Subject::github(171_284).unwrap(), login: "sgammon", keys: &KEY };
  let request = HttpRequest {
    method: "GET",
    target_uri: "https://api.elide.cloud/v1/projects/elide-dev/elide?page=2",
    content_digest: None,
    body: None,
  };
  let context = Context::new(PROOF_IAT, "https://api.elide.cloud");
  // Without a nonce requirement, and with one.
  for nonces in [&[][..], &["n-1"][..]] {
    let Ok(parsed) = SshToken::parse(token) else { return };
    if let Ok(verified) = parsed.verify_dpop(&account, &context, &proof, &request, nonces) {
      let key = verified.proof_replay_key();
      assert_eq!(key.typ, TokenType::DpopProof);
      assert!(key.record_until >= PROOF_IAT && key.record_until <= PROOF_IAT + 120);
      assert!(verified.into_token().claims().cnf.is_some());
    }
  }
});
