#![no_main]

//! SSH tokens and enrollment statements end to end, against every SSH key of the vectors: parse,
//! the account and key lookups, SSHSIG verification for each key type, and the claims checks.
//! Nothing may panic, and a statement's signer must agree with how it verifies.

use std::sync::LazyLock;

use keris_core::{CompositePublicKey, SshPublicKey, Subject};
use keris_verifier::{Context, EnrollmentSigner, EnrollmentStatement, PinnedKey, SshAccount, SshToken, VerifyError};
use libfuzzer_sys::fuzz_target;

const VECTORS: &str = include_str!("../../vectors/elide-cloud-token-vectors.json");
const IAT: u64 = 1_797_019_740;

/// Every OpenSSH public key line in the vectors file.
static KEYS: LazyLock<Vec<SshPublicKey>> = LazyLock::new(|| {
  let keys: Vec<SshPublicKey> = VECTORS
    .lines()
    .filter_map(|line| line.trim().strip_prefix("\"public_key\": \"").or_else(|| line.trim().strip_prefix("\"ssh_public_key\": \"")))
    .map(|rest| rest.trim_end_matches(['"', ',']).parse().unwrap())
    .collect();
  assert!(keys.len() >= 7);
  keys
});

/// The enrolled device key, for renewals.
static DEVICE: LazyLock<CompositePublicKey> = LazyLock::new(|| {
  let start = VECTORS.find("\"dk\": {").unwrap() + 6;
  let mut depth = 0usize;
  let end = VECTORS[start..]
    .char_indices()
    .find(|(_, c)| {
      match c {
        '{' => depth += 1,
        '}' => depth -= 1,
        _ => {}
      }
      depth == 0
    })
    .unwrap()
    .0;
  CompositePublicKey::from_json(VECTORS[start..=start + end].as_bytes()).unwrap()
});

fuzz_target!(|data: &[u8]| {
  let Ok(token) = core::str::from_utf8(data) else { return };
  let sub = Subject::github(171_284).unwrap();
  let account = SshAccount { sub, login: "sgammon", keys: &KEYS };
  if let Ok(parsed) = SshToken::parse(token) {
    if let Ok(verified) = parsed.verify(&account, &Context::new(IAT, "https://api.elide.cloud")) {
      assert!(verified.claims().cnf.is_none());
    }
  }
  let context = Context::new(IAT, "https://auth.elide.cloud/enroll");
  if let Ok(statement) = EnrollmentStatement::parse(token) {
    match statement.signer() {
      EnrollmentSigner::Ssh(_) => {
        let _ = statement.verify_ssh(&account, &context);
      }
      EnrollmentSigner::Device(_) => {
        let pin = PinnedKey { key: &DEVICE, sub, expires_at: IAT + 86_400, revoked: false };
        let ssh = EnrollmentStatement::parse(token).unwrap().verify_ssh(&account, &context);
        assert_eq!(ssh.err(), Some(VerifyError::UnknownKey));
        let github = keris_verifier::GitHubAccount { sub, login: "sgammon" };
        let _ = statement.verify_renewal(&pin, &github, &context);
      }
      _ => {}
    }
  }
});
