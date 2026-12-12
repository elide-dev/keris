//! Enrollment statements in both forms, with the possession-proof device token: the committed
//! SSH-signed vector, renewals signed by the vector device key, and the mutations the
//! enrollment rules refuse.
//!
//! Under Miri one signature verification takes minutes, so only the checks that reject before
//! any signature run there; everything runs natively and on WASM.

use keris_core::claims::{DeviceInfo, EnrollmentKeys, Platform};
use keris_core::{CompositePublicKey, KeyRole, Subject, TokenType, base64url};
use keris_minter::software::{SoftwareCompositeKey, vector_seed};
use keris_minter::{CompositeSigner, DeviceTokenBuilder, EnrollmentBuilder, Jti};
use keris_verifier::{Context, EnrollmentSigner, EnrollmentStatement, GitHubAccount, PinnedKey, VerifyError};
use serde_json::Value;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const VECTORS: &str = include_str!("../../../vectors/elide-cloud-token-vectors.json");
const IAT: u64 = 1_797_019_740;
const ENROLL: &str = "https://auth.elide.cloud/enroll";

/// Fixtures that may fail loudly, as tests may (`clippy.toml` allows it only in test code).
#[cfg(test)]
mod support {
  use super::*;

  /// The vector file, parsed once per test process: each parse costs seconds under Miri.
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

  pub(super) fn key(role: KeyRole) -> SoftwareCompositeKey {
    SoftwareCompositeKey::vector_key(role).unwrap()
  }

  /// A composite key that is not the vector's.
  pub(super) fn other_key(role: KeyRole) -> SoftwareCompositeKey {
    SoftwareCompositeKey::from_seeds(role, &vector_seed("other ec"), &vector_seed("other pq")).unwrap()
  }

  /// The vector account, as GitHub reports it.
  pub(super) fn github() -> GitHubAccount<'static> {
    GitHubAccount {
      sub: sub(),
      login: "SGammon",
    }
  }

  pub(super) fn pin(key: &CompositePublicKey) -> PinnedKey<'_> {
    PinnedKey {
      key,
      sub: sub(),
      expires_at: IAT + 86_400,
      revoked: false,
    }
  }

  pub(super) fn jti(byte: u8) -> Jti {
    Jti::from_random_bytes(&[byte; 16]).unwrap()
  }

  /// A renewal enrolling `new_device` and `new_sudo`, signed by `current`.
  pub(super) fn renewal(
    current: &SoftwareCompositeKey,
    new_device: &CompositePublicKey,
    new_sudo: &CompositePublicKey,
  ) -> String {
    let keys = EnrollmentKeys {
      dk: new_device.clone(),
      sk: new_sudo.clone(),
    };
    let device = DeviceInfo::new("sam-mbp", Platform::MacOs).unwrap();
    EnrollmentBuilder::new(sub(), "sgammon", ENROLL, IAT, jti(1), device, keys)
      .build_renewal(current.alg(), current.kid())
      .unwrap()
      .sign_with(current)
      .unwrap()
  }

  /// A device token for the enrollment endpoint, signed by `key`.
  pub(super) fn possession(key: &SoftwareCompositeKey, aud: &str) -> String {
    DeviceTokenBuilder::new(sub(), aud, IAT, jti(2))
      .build(key.alg(), key.kid())
      .unwrap()
      .sign_with(key)
      .unwrap()
  }

  /// The token with its composite signature re-made over its (edited) signing input.
  pub(super) fn resign(token: &str, key: &SoftwareCompositeKey, context: &[u8]) -> String {
    let (input, _) = token.rsplit_once('.').unwrap();
    format!(
      "{input}.{}",
      base64url::encode(&key.sign(input.as_bytes(), context).unwrap())
    )
  }

  #[cfg(feature = "ssh")]
  pub(super) fn account(keys: &[keris_core::SshPublicKey]) -> keris_verifier::SshAccount<'_> {
    keris_verifier::SshAccount {
      sub: sub(),
      login: "sgammon",
      keys,
    }
  }

  #[cfg(feature = "ssh")]
  pub(super) fn ssh_keys() -> Vec<keris_core::SshPublicKey> {
    vec![text("/ssh_public_key").parse().unwrap()]
  }

  #[cfg(feature = "ssh")]
  pub(super) fn verify_ssh(
    statement: &str,
    context: &Context<'_>,
  ) -> Result<keris_verifier::Unconsumed<keris_core::claims::EnrollmentClaims>, VerifyError> {
    EnrollmentStatement::parse(statement)?.verify_ssh(&account(&ssh_keys()), context)
  }
}

use support::*;

#[cfg(feature = "ssh")]
#[test]
#[cfg_attr(
  miri,
  ignore = "SSH signature verification under Miri takes minutes; cryptographic backends are tested natively and on WASM"
)]
fn the_ssh_signed_statement_verifies() {
  let statement = text("/enrollment_statement/token");
  let parsed = EnrollmentStatement::parse(&statement).unwrap();
  assert!(matches!(parsed.signer(), EnrollmentSigner::Ssh(_)));
  assert_eq!(parsed.claimed_subject(), sub());
  let unconsumed = verify_ssh(&statement, &Context::new(IAT, ENROLL)).unwrap();
  let replay = unconsumed.replay_key();
  assert_eq!(replay.typ, TokenType::Enrollment);
  assert_eq!(replay.record_until, IAT + 300 + 60);
  let verified = unconsumed.consumed(true).unwrap();
  assert_eq!(verified.claims().device.name, "sam-mbp");
}

#[cfg(feature = "ssh")]
#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn the_vector_possession_proof_verifies_against_the_statement() {
  let context = Context::new(IAT, ENROLL);
  let statement = verify_ssh(&text("/enrollment_statement/token"), &context).unwrap();
  let proof = statement
    .verify_possession(&text("/enrollment_pop_device_token/token"), &context)
    .unwrap();
  assert_eq!(proof.replay_key().typ, TokenType::Device);
  assert_eq!(proof.consumed(true).unwrap().claims().aud, ENROLL);
  // A device token for another service, or signed by a key the statement does not name.
  let wrong_aud = statement.verify_possession(&text("/tier3_device_token/token"), &context);
  assert_eq!(wrong_aud.err(), Some(VerifyError::Audience));
  let stranger = possession(&other_key(KeyRole::Device), ENROLL);
  assert_eq!(
    statement.verify_possession(&stranger, &context).err(),
    Some(VerifyError::UnknownKey)
  );
  // The sudo key cannot sign it, whatever the token says.
  let sudo = key(KeyRole::Sudo);
  let unsigned = DeviceTokenBuilder::new(sub(), ENROLL, IAT, jti(3)).build(sudo.alg(), sudo.kid());
  assert!(unsigned.is_err());
}

#[cfg(feature = "ssh")]
#[test]
#[cfg_attr(
  miri,
  ignore = "SSH signature verification under Miri takes minutes; cryptographic backends are tested natively and on WASM"
)]
fn ssh_statement_checks() {
  let statement = text("/enrollment_statement/token");
  // The enrollment endpoint is the audience, byte for byte.
  for audience in ["https://auth.elide.cloud/enroll/", "https://api.elide.cloud"] {
    assert_eq!(
      verify_ssh(&statement, &Context::new(IAT, audience)).err(),
      Some(VerifyError::Audience)
    );
  }
  let exp = IAT + 300;
  assert!(verify_ssh(&statement, &Context::new(exp + 60, ENROLL)).is_ok());
  assert_eq!(
    verify_ssh(&statement, &Context::new(exp + 61, ENROLL)).err(),
    Some(VerifyError::Time)
  );
  // Not the account's key, or not its login.
  let parsed = EnrollmentStatement::parse(&statement).unwrap();
  let none = parsed.verify_ssh(&account(&[]), &Context::new(IAT, ENROLL));
  assert_eq!(none.err(), Some(VerifyError::UnknownKey));
  let keys = ssh_keys();
  let renamed = keris_verifier::SshAccount {
    login: "someone",
    ..account(&keys)
  };
  let parsed = EnrollmentStatement::parse(&statement).unwrap();
  assert_eq!(
    parsed.verify_ssh(&renamed, &Context::new(IAT, ENROLL)).err(),
    Some(VerifyError::Subject)
  );
  // An SSH token is not an enrollment statement, nor the reverse.
  let ssh_token = text("/tier1_ssh_token/token");
  assert_eq!(
    EnrollmentStatement::parse(&ssh_token).err(),
    Some(VerifyError::TypeMismatch)
  );
  assert_eq!(
    keris_verifier::SshToken::parse(&statement).err(),
    Some(VerifyError::TypeMismatch)
  );
}

#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn a_renewal_verifies_against_the_current_device_key() {
  let current = key(KeyRole::Device);
  let next_device = other_key(KeyRole::Device);
  let next_sudo = SoftwareCompositeKey::from_seeds(
    KeyRole::Sudo,
    &vector_seed("next sudo ec"),
    &vector_seed("next sudo pq"),
  )
  .unwrap();
  let statement = renewal(&current, next_device.public_key(), next_sudo.public_key());
  // A renewal carries two composite public keys and a composite signature: past the 12 KB
  // token limit, within the 24 KB enrollment limit.
  assert!(statement.len() > keris_core::MAX_TOKEN_BYTES, "{}", statement.len());
  let context = Context::new(IAT, ENROLL);
  let parsed = EnrollmentStatement::parse(&statement).unwrap();
  assert_eq!(parsed.signer(), EnrollmentSigner::Device(current.kid()));
  let unconsumed = parsed
    .verify_renewal(&pin(current.public_key()), &github(), &context)
    .unwrap();
  // Possession is proven by the new device key, not the current one.
  let proof = possession(&next_device, ENROLL);
  assert!(unconsumed.verify_possession(&proof, &context).is_ok());
  let old_proof = possession(&current, ENROLL);
  assert_eq!(
    unconsumed.verify_possession(&old_proof, &context).err(),
    Some(VerifyError::UnknownKey)
  );
  let verified = unconsumed.consumed(true).unwrap();
  assert_eq!(verified.claims().keys.dk, *next_device.public_key());

  // The current pin must be live, for this key and account.
  for bad_pin in [
    PinnedKey {
      revoked: true,
      ..pin(current.public_key())
    },
    PinnedKey {
      expires_at: IAT,
      ..pin(current.public_key())
    },
    pin(next_device.public_key()),
  ] {
    let result = EnrollmentStatement::parse(&statement)
      .unwrap()
      .verify_renewal(&bad_pin, &github(), &context);
    assert_eq!(result.err(), Some(VerifyError::UnknownKey));
  }
  let other_account = PinnedKey {
    sub: Subject::github(1).unwrap(),
    ..pin(current.public_key())
  };
  let result = EnrollmentStatement::parse(&statement)
    .unwrap()
    .verify_renewal(&other_account, &github(), &context);
  assert_eq!(result.err(), Some(VerifyError::Subject));
  // GitHub must still report the statement's account and login; a login that changed hands
  // or an account that is not the pin's is refused before any jti is handed out.
  for account in [
    GitHubAccount {
      login: "someone-else",
      ..github()
    },
    GitHubAccount {
      sub: Subject::github(1).unwrap(),
      ..github()
    },
  ] {
    let result =
      EnrollmentStatement::parse(&statement)
        .unwrap()
        .verify_renewal(&pin(current.public_key()), &account, &context);
    assert_eq!(result.err(), Some(VerifyError::Subject), "{account:?}");
  }
  // Signed with another token type's ML-DSA context.
  let cross = resign(&statement, &current, TokenType::Device.ml_dsa_context());
  let result =
    EnrollmentStatement::parse(&cross)
      .unwrap()
      .verify_renewal(&pin(current.public_key()), &github(), &context);
  assert_eq!(result.err(), Some(VerifyError::Signature));
  #[cfg(feature = "ssh")]
  {
    let result = EnrollmentStatement::parse(&statement)
      .unwrap()
      .verify_ssh(&account(&ssh_keys()), &context);
    assert_eq!(result.err(), Some(VerifyError::UnknownKey));
  }
}

#[test]
#[cfg_attr(miri, ignore = "ML-DSA under Miri takes minutes per operation; see the module docs")]
fn the_enrollment_size_limit_is_24_kb() {
  let current = key(KeyRole::Device);
  let statement = renewal(
    &current,
    other_key(KeyRole::Device).public_key(),
    key(KeyRole::Sudo).public_key(),
  );
  let (header, rest) = statement.split_once('.').unwrap();
  let padded = format!("{header}.{}{rest}", "A".repeat(24 * 1024 - statement.len() + 1));
  assert_eq!(EnrollmentStatement::parse(&padded).err(), Some(VerifyError::TooLarge));
  // A device token may not use the enrollment limit.
  let device_token = possession(&current, ENROLL);
  let big = format!("{device_token}{}", "A".repeat(keris_core::MAX_TOKEN_BYTES));
  assert_eq!(
    keris_verifier::DeviceToken::parse(&big).err(),
    Some(VerifyError::TooLarge)
  );
}

#[test]
fn a_statement_needs_an_ssh_or_device_kid() {
  let statement = text("/enrollment_statement/token");
  let (header, rest) = statement.split_once('.').unwrap();
  let json = String::from_utf8(base64url::decode(header).unwrap()).unwrap();
  let sudo_kid = text("/sudo_key/kid");
  let ssh_kid = text("/ssh_fingerprint");
  let edited = json
    .replace("SSHSIG-ED25519", "ES256+ML-DSA-87")
    .replace(&ssh_kid, &sudo_kid);
  let bad = format!("{}.{rest}", base64url::encode(edited.as_bytes()));
  assert_eq!(EnrollmentStatement::parse(&bad).err(), Some(VerifyError::UnknownKey));
}
