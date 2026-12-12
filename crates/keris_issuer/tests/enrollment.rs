//! Enrollment end to end: the committed SSH-signed statement and its possession proof accepted
//! and pinned, the response checked as the client checks it, renewals minted by `keris_minter`,
//! and every step that must refuse.
//!
//! Every test here verifies signatures, which under Miri takes minutes, so they run natively and
//! on WASM only.

use keris_core::claims::{DeviceInfo, EnrollmentKeys, MAX_ENROLLMENT_VALIDITY, Platform};
use keris_core::{CompositePublicKey, DeviceSecret, EnrollmentResponse, KeyRole, SshPublicKey, Subject, TokenType};
use keris_issuer::enrollment::{MAX_PSK_ID_BYTES, MIN_PSK_ID_BYTES};
use keris_issuer::{
  CurrentEnrollment, EnrollmentRequest, GitHubAccount, IssueError, NewDeviceSecret, PendingEnrollment, Renewal,
};
use keris_minter::software::{SoftwareCompositeKey, vector_seed};
use keris_minter::{CompositeSigner, DeviceTokenBuilder, EnrollmentBuilder, Jti};
use keris_verifier::{Context, EnrollmentSigner, PinnedKey, SshAccount, VerifyError};
use serde_json::Value;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const VECTORS: &str = include_str!("../../../vectors/elide-cloud-token-vectors.json");
const IAT: u64 = 1_797_019_740;
const ENROLL: &str = "https://auth.elide.cloud/enroll";
const NINETY_DAYS: u64 = MAX_ENROLLMENT_VALIDITY;

/// The specification's example response, with the `epy` members ("Core: enrollment").
const RESPONSE: &str = r#"{"sub":"github:171284","preferred_username":"sgammon","dk":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg","sk":"sk:melX--GU1RhCBKqF7mIhFLBBI10YOzZvHWur4NmD_No","expires_at":1804795740,"psk_id":"n9n6igTrfFuGn2lDUiHL0Q","psk":"SQwRrHi5zqgw-zkKcNBqiingnpuix_JMdCsXk2ea7Tw"}"#;

/// Fixtures that may fail loudly, as tests may (`clippy.toml` allows it only in test code).
#[cfg(test)]
mod support {
  use super::*;

  pub(super) fn vectors() -> &'static Value {
    static PARSED: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| serde_json::from_str(VECTORS).unwrap());
    &PARSED
  }

  pub(super) fn text(pointer: &str) -> String {
    vectors().pointer(pointer).and_then(Value::as_str).unwrap().to_owned()
  }

  pub(super) fn sub() -> Subject {
    Subject::github(171_284).unwrap()
  }

  pub(super) fn ssh_keys() -> Vec<SshPublicKey> {
    vec![text("/ssh_public_key").parse().unwrap()]
  }

  pub(super) fn account(keys: &[SshPublicKey]) -> SshAccount<'_> {
    SshAccount {
      sub: sub(),
      login: "sgammon",
      keys,
    }
  }

  pub(super) fn context() -> Context<'static> {
    Context::new(IAT, ENROLL)
  }

  /// The vector device secret and `psk_id`, as `gen_vectors.py` derives them.
  pub(super) fn vector_secret() -> NewDeviceSecret {
    let secret = DeviceSecret::new(vector_seed("device secret"));
    NewDeviceSecret::new(secret, &vector_seed("psk id")[..16]).unwrap()
  }

  pub(super) fn secret(byte: u8) -> NewDeviceSecret {
    NewDeviceSecret::new(DeviceSecret::new([byte; 32]), &[byte; 16]).unwrap()
  }

  /// The committed vector statement and possession proof, verified.
  pub(super) fn first() -> PendingEnrollment<keris_issuer::FirstEnrollment> {
    let statement = text("/enrollment_statement/token");
    let token = text("/enrollment_pop_device_token/token");
    let request = EnrollmentRequest::parse(&statement, &token).unwrap();
    request.verify_ssh(&account(&ssh_keys()), &context()).unwrap()
  }

  pub(super) fn key(role: KeyRole) -> SoftwareCompositeKey {
    SoftwareCompositeKey::vector_key(role).unwrap()
  }

  pub(super) fn new_key(role: KeyRole, label: &str) -> SoftwareCompositeKey {
    let ec = vector_seed(&format!("{label} ec"));
    let pq = vector_seed(&format!("{label} pq"));
    SoftwareCompositeKey::from_seeds(role, &ec, &pq).unwrap()
  }

  pub(super) fn jti(byte: u8) -> Jti {
    Jti::from_random_bytes(&[byte; 16]).unwrap()
  }

  /// A renewal statement for `login`, signed by `current`, enrolling `device` and `sudo`, with
  /// its possession proof signed by `device`.
  pub(super) fn renewal(
    current: &SoftwareCompositeKey,
    device: &SoftwareCompositeKey,
    sudo: &SoftwareCompositeKey,
    login: &str,
  ) -> (String, String) {
    let keys = EnrollmentKeys {
      dk: device.public_key().clone(),
      sk: sudo.public_key().clone(),
    };
    let info = DeviceInfo::new("sam-mbp", Platform::MacOs).unwrap();
    let statement = EnrollmentBuilder::new(sub(), login, ENROLL, IAT, jti(1), info, keys)
      .build_renewal(current.alg(), current.kid())
      .unwrap()
      .sign_with(current)
      .unwrap();
    let token = DeviceTokenBuilder::new(sub(), ENROLL, IAT, jti(2))
      .build(device.alg(), device.kid())
      .unwrap()
      .sign_with(device)
      .unwrap();
    (statement, token)
  }

  pub(super) fn pin(key: &CompositePublicKey, expires_at: u64) -> PinnedKey<'_> {
    PinnedKey {
      key,
      sub: sub(),
      expires_at,
      revoked: false,
    }
  }

  /// A verified renewal of the vector enrollment, which had a device secret.
  pub(super) fn renew(login: &str) -> Result<PendingEnrollment<Renewal>, IssueError> {
    let current = key(KeyRole::Device);
    let (statement, token) = renewal(
      &current,
      &new_key(KeyRole::Device, "renewed device"),
      &new_key(KeyRole::Sudo, "renewed sudo"),
      login,
    );
    let enrollment = CurrentEnrollment {
      pin: pin(current.public_key(), IAT + 3_600),
      psk_id: Some("n9n6igTrfFuGn2lDUiHL0Q"),
    };
    let github = GitHubAccount {
      sub: sub(),
      login: "SGammon",
    };
    EnrollmentRequest::parse(&statement, &token)?.verify_renewal(&enrollment, &github, &context())
  }
}

use support::*;

#[test]
#[cfg_attr(
  miri,
  ignore = "signature verification under Miri takes minutes; tested natively and on WASM"
)]
fn the_vector_enrollment_is_accepted_and_answered_with_the_example_response() {
  let statement = text("/enrollment_statement/token");
  let token = text("/enrollment_pop_device_token/token");
  let request = EnrollmentRequest::parse(&statement, &token).unwrap();
  assert!(matches!(request.signer(), EnrollmentSigner::Ssh(_)));
  assert_eq!(request.claimed_subject(), sub());
  let pending = request.verify_ssh(&account(&ssh_keys()), &context()).unwrap();
  let [statement_key, token_key] = pending.replay_keys();
  assert_eq!(
    (statement_key.typ, statement_key.jti, statement_key.record_until),
    (
      TokenType::Enrollment,
      "b4759e534dac4d2cb5819e377439046a",
      IAT + 300 + 60
    )
  );
  assert_eq!(
    (token_key.typ, token_key.jti, token_key.record_until),
    (TokenType::Device, "37b6a4eeda98ff426f8b821ec285b110", IAT + 60 + 60)
  );
  let accepted = pending.consumed(true, true).unwrap();
  assert_eq!((accepted.sub(), accepted.login()), (sub(), "sgammon"));
  assert_eq!(accepted.device().name, "sam-mbp");
  assert_eq!(&accepted.keys().dk, key(KeyRole::Device).public_key());

  let staged = accepted.stage(NINETY_DAYS, Some(vector_secret())).unwrap();
  let record = staged.pin_record();
  assert_eq!(
    record.dk().to_string(),
    "dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg"
  );
  assert_eq!(
    record.sk().to_string(),
    "sk:melX--GU1RhCBKqF7mIhFLBBI10YOzZvHWur4NmD_No"
  );
  assert_eq!(record.device_key(), key(KeyRole::Device).public_key());
  assert_eq!(record.sudo_key(), key(KeyRole::Sudo).public_key());
  assert_eq!((record.enrolled_at(), record.expires_at()), (IAT, 1_804_795_740));
  assert_eq!(record.replaces(), None);
  assert_eq!(record.psk_id(), Some("n9n6igTrfFuGn2lDUiHL0Q"));
  assert_eq!(
    record.secret_for_envelope_encryption().unwrap().expose(),
    &vector_seed("device secret")
  );
  assert_eq!(record.device_pin().key, record.device_key());
  assert_eq!(record.sudo_pin().expires_at, record.expires_at());
  let debug = format!("{staged:?}");
  assert!(debug.contains(r#"psk_id: Some("n9n6igTrfFuGn2lDUiHL0Q")"#), "{debug}");
  assert!(!debug.contains("SQwR"), "{debug}");

  let response = staged.pinned(true).unwrap();
  assert_eq!(response.as_str(), RESPONSE);
  // The client accepts it.
  let parsed = EnrollmentResponse::from_json(response.as_bytes()).unwrap();
  let (dk, sk) = (key(KeyRole::Device).kid(), key(KeyRole::Sudo).kid());
  assert_eq!(parsed.check(&sub(), &dk, &sk, IAT), Ok(()));
}

#[test]
#[cfg_attr(
  miri,
  ignore = "signature verification under Miri takes minutes; tested natively and on WASM"
)]
fn a_core_server_sends_no_secret() {
  let response = first()
    .consumed(true, true)
    .unwrap()
    .stage(86_400, None)
    .unwrap()
    .pinned(true)
    .unwrap();
  let parsed = EnrollmentResponse::from_json(response.as_bytes()).unwrap();
  assert!(parsed.secret().is_none());
  assert_eq!(parsed.expires_at, IAT + 86_400);
}

#[test]
#[cfg_attr(
  miri,
  ignore = "signature verification under Miri takes minutes; tested natively and on WASM"
)]
fn each_jti_is_accepted_once() {
  for (statement_fresh, token_fresh) in [(false, true), (true, false), (false, false)] {
    let error = first().consumed(statement_fresh, token_fresh).err();
    assert!(
      matches!(error, Some(IssueError::Verify(VerifyError::Replay))),
      "{error:?}"
    );
  }
}

#[test]
#[cfg_attr(
  miri,
  ignore = "signature verification under Miri takes minutes; tested natively and on WASM"
)]
fn an_enrollment_lasts_at_most_90_days() {
  for lifetime in [0, NINETY_DAYS + 1, u64::MAX] {
    let staged = first().consumed(true, true).unwrap().stage(lifetime, None);
    assert!(matches!(staged, Err(IssueError::Lifetime)), "{lifetime}");
  }
  assert!(first().consumed(true, true).unwrap().stage(1, None).is_ok());
}

#[test]
#[cfg_attr(
  miri,
  ignore = "signature verification under Miri takes minutes; tested natively and on WASM"
)]
fn no_response_unless_pinned() {
  let staged = first()
    .consumed(true, true)
    .unwrap()
    .stage(NINETY_DAYS, Some(secret(3)))
    .unwrap();
  assert!(matches!(staged.pinned(false), Err(IssueError::NotPinned)));
}

#[test]
#[cfg_attr(
  miri,
  ignore = "signature verification under Miri takes minutes; tested natively and on WASM"
)]
fn the_statement_and_proof_must_verify() {
  let statement = text("/enrollment_statement/token");
  let keys = ssh_keys();
  let verify = |token: &str, account: &SshAccount<'_>| {
    EnrollmentRequest::parse(&statement, token)
      .unwrap()
      .verify_ssh(account, &context())
      .err()
  };
  let proof = text("/enrollment_pop_device_token/token");
  // Another login, or an SSH key not on the account.
  let renamed = SshAccount {
    login: "someone",
    ..account(&keys)
  };
  assert!(matches!(
    verify(&proof, &renamed),
    Some(IssueError::Verify(VerifyError::Subject))
  ));
  assert!(matches!(
    verify(&proof, &account(&[])),
    Some(IssueError::Verify(VerifyError::UnknownKey))
  ));
  // A device token for another audience, or signed by a key the statement does not name.
  assert!(matches!(
    verify(&text("/tier3_device_token/token"), &account(&keys)),
    Some(IssueError::Verify(VerifyError::Audience))
  ));
  let stranger = new_key(KeyRole::Device, "stranger");
  let token = DeviceTokenBuilder::new(sub(), ENROLL, IAT, jti(9))
    .build(stranger.alg(), stranger.kid())
    .unwrap()
    .sign_with(&stranger)
    .unwrap();
  assert!(matches!(
    verify(&token, &account(&keys)),
    Some(IssueError::Verify(VerifyError::UnknownKey))
  ));
  // A renewal statement cannot be verified as an SSH one, nor the other way round.
  let current = key(KeyRole::Device);
  let (renewal, renewal_proof) = renewal(&current, &current, &key(KeyRole::Sudo), "sgammon");
  let request = EnrollmentRequest::parse(&renewal, &renewal_proof).unwrap();
  assert!(matches!(request.signer(), EnrollmentSigner::Device(_)));
  assert!(matches!(
    request.verify_ssh(&account(&keys), &context()),
    Err(IssueError::Verify(VerifyError::UnknownKey))
  ));
  let request = EnrollmentRequest::parse(&statement, &proof).unwrap();
  let enrollment = CurrentEnrollment {
    pin: pin(current.public_key(), IAT + 1),
    psk_id: None,
  };
  let github = GitHubAccount {
    sub: sub(),
    login: "sgammon",
  };
  assert!(matches!(
    request.verify_renewal(&enrollment, &github, &context()),
    Err(IssueError::Verify(VerifyError::UnknownKey))
  ));
}

#[test]
#[cfg_attr(
  miri,
  ignore = "signature verification under Miri takes minutes; tested natively and on WASM"
)]
fn a_renewal_rotates_the_secret_and_retires_the_enrollment_it_replaces() {
  // The login is compared without regard to ASCII case, and GitHub's spelling is stored.
  let accepted = renew("sgammon").unwrap().consumed(true, true).unwrap();
  assert_eq!(accepted.login(), "SGammon");
  let replaced = key(KeyRole::Device).kid();
  assert_eq!(accepted.kind().replaces(), &replaced);

  // The current enrollment has a device secret: the renewal must bring a new one, under a new
  // psk_id.
  assert!(matches!(
    renew("sgammon")
      .unwrap()
      .consumed(true, true)
      .unwrap()
      .stage(NINETY_DAYS, None),
    Err(IssueError::DeviceSecret)
  ));
  assert!(matches!(
    renew("sgammon")
      .unwrap()
      .consumed(true, true)
      .unwrap()
      .stage(NINETY_DAYS, Some(vector_secret())),
    Err(IssueError::DeviceSecret)
  ));
  let staged = accepted.stage(NINETY_DAYS, Some(secret(5))).unwrap();
  assert_eq!(staged.replaces(), &replaced);
  let record = staged.pin_record();
  assert_eq!(record.replaces(), Some(&replaced));
  assert_eq!(record.dk(), &new_key(KeyRole::Device, "renewed device").kid());
  assert_eq!(record.expires_at(), IAT + NINETY_DAYS);
  let new_psk_id = record.psk_id().unwrap().to_owned();
  assert_ne!(new_psk_id, "n9n6igTrfFuGn2lDUiHL0Q");

  let response = staged.pinned_replacing(true).unwrap();
  let parsed = EnrollmentResponse::from_json(response.as_bytes()).unwrap();
  let (dk, sk) = (
    new_key(KeyRole::Device, "renewed device").kid(),
    new_key(KeyRole::Sudo, "renewed sudo").kid(),
  );
  assert_eq!(parsed.check(&sub(), &dk, &sk, IAT), Ok(()));
  assert_eq!(parsed.preferred_username, "SGammon");
  assert_eq!(parsed.secret().unwrap().psk_id(), new_psk_id);
  assert_eq!(parsed.secret().unwrap().secret().expose(), &[5; 32]);

  let staged = renew("sgammon")
    .unwrap()
    .consumed(true, true)
    .unwrap()
    .stage(1, Some(secret(6)))
    .unwrap();
  assert!(matches!(staged.pinned_replacing(false), Err(IssueError::NotPinned)));
}

#[test]
#[cfg_attr(
  miri,
  ignore = "signature verification under Miri takes minutes; tested natively and on WASM"
)]
fn a_renewal_needs_a_live_pin_and_the_account_s_identity() {
  // The statement's login must be the account's current one. The refusal comes before
  // `replay_keys()` exists, so neither jti is recorded and the client may retry.
  assert!(matches!(
    renew("someone"),
    Err(IssueError::Verify(VerifyError::Subject))
  ));
  let current = key(KeyRole::Device);
  let device = new_key(KeyRole::Device, "renewed device");
  let (statement, token) = renewal(&current, &device, &key(KeyRole::Sudo), "sgammon");
  let github = GitHubAccount {
    sub: sub(),
    login: "sgammon",
  };
  let verify = |enrollment: &CurrentEnrollment<'_>, github: &GitHubAccount<'_>| {
    EnrollmentRequest::parse(&statement, &token)
      .unwrap()
      .verify_renewal(enrollment, github, &context())
  };
  // After expiry (or once revoked), the client enrolls again with its SSH key.
  for pin in [
    pin(current.public_key(), IAT),
    PinnedKey {
      revoked: true,
      ..pin(current.public_key(), IAT + 1)
    },
  ] {
    let enrollment = CurrentEnrollment { pin, psk_id: None };
    assert!(matches!(
      verify(&enrollment, &github),
      Err(IssueError::Verify(VerifyError::UnknownKey))
    ));
  }
  // Another account.
  let enrollment = CurrentEnrollment {
    pin: pin(current.public_key(), IAT + 1),
    psk_id: None,
  };
  let other = GitHubAccount {
    sub: Subject::github(1).unwrap(),
    login: "sgammon",
  };
  assert!(matches!(
    verify(&enrollment, &other),
    Err(IssueError::Verify(VerifyError::Subject))
  ));
  // Without a secret before, the renewal may go without one, or get its first.
  let staged = verify(&enrollment, &github).unwrap().consumed(true, true).unwrap();
  assert!(staged.stage(NINETY_DAYS, None).is_ok());
  // A renewal may keep its device key; the pin record then updates the same key ID.
  let (statement, token) = renewal(&current, &current, &key(KeyRole::Sudo), "sgammon");
  let kept = EnrollmentRequest::parse(&statement, &token)
    .unwrap()
    .verify_renewal(&enrollment, &github, &context())
    .unwrap()
    .consumed(true, true)
    .unwrap()
    .stage(NINETY_DAYS, None)
    .unwrap();
  assert_eq!(kept.pin_record().replaces(), Some(kept.pin_record().dk()));
}

#[test]
fn psk_ids_are_random_and_bounded() {
  let secret = || DeviceSecret::new([1; 32]);
  assert!(NewDeviceSecret::new(secret(), &[0; MIN_PSK_ID_BYTES]).is_ok());
  assert!(NewDeviceSecret::new(secret(), &[0; MAX_PSK_ID_BYTES]).is_ok());
  assert!(matches!(
    NewDeviceSecret::new(secret(), &[0; MIN_PSK_ID_BYTES - 1]),
    Err(IssueError::DeviceSecret)
  ));
}
