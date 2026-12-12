//! Accepting an enrollment (sections "Enrollment flow", "Enrollment rules", "Enrollment
//! response" and "Device secret").
//!
//! An enrollment moves through four types, and only the last step produces the response, so a
//! response cannot go out for keys the caller has not pinned:
//!
//! 1. [`EnrollmentRequest`]: the statement and the possession-proof device token, parsed. Look
//!    up the account or the current pin from [`EnrollmentRequest::signer`].
//! 2. [`PendingEnrollment`]: both verified. Record both replay keys with an insert-if-absent.
//! 3. [`AcceptedEnrollment`]: fresh. Apply local policy, then [`AcceptedEnrollment::stage`]
//!    with the lifetime and, with the `epy` profile, a new device secret.
//! 4. [`StagedEnrollment`]: write its [`PinRecord`] atomically, then report the outcome to get
//!    the response.
//!
//! A first enrollment (or one after expiry) is signed by an SSH key and is typed
//! [`FirstEnrollment`]; a renewal before expiry is signed by the current device key and is typed
//! [`Renewal`]. The two finish with different methods, [`StagedEnrollment::pinned`] and
//! [`StagedEnrollment::pinned_replacing`], so a renewal's response cannot be produced without the
//! caller having retired the enrollment it replaces.

use core::fmt;

use keris_core::claims::{DeviceClaims, DeviceInfo, EnrollmentClaims, EnrollmentKeys, MAX_ENROLLMENT_VALIDITY};
use keris_core::{
  CompositeKeyId, CompositePublicKey, DeviceSecret, EnrollmentResponse, EnrollmentResponseJson, EnrollmentSecret,
  KeyRole, MAX_PSK_ID_LEN, Subject, base64url,
};
use keris_verifier::{
  Context, EnrollmentSigner, EnrollmentStatement, GitHubAccount, PinnedKey, ReplayKey, SshAccount, Unconsumed,
  VerifyError,
};

use crate::IssueError;

/// The fewest random bytes a `psk_id` may encode (section "Encrypted payload protected header"),
/// the minimum every receiver enforces.
pub use keris_core::MIN_PSK_ID_BYTES;

/// The most bytes a `psk_id` may encode: [`MAX_PSK_ID_LEN`] characters of unpadded base64url.
pub const MAX_PSK_ID_BYTES: usize = MAX_PSK_ID_LEN / 4 * 3;

/// The enrollment a renewal replaces, as the pin store holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CurrentEnrollment<'a> {
  /// The current device key's pin. It must be live: a renewal comes before expiry.
  pub pin: PinnedKey<'a>,
  /// The current enrollment's `psk_id`, if it has a device secret. A renewal must then rotate
  /// the secret under a new `psk_id`.
  pub psk_id: Option<&'a str>,
}

/// A first enrollment, or one after expiry: signed by an SSH key on the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirstEnrollment;

/// A renewal before expiry, signed by the current device key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Renewal {
  replaces: CompositeKeyId,
  previous_psk_id: Option<String>,
}

impl Renewal {
  /// The device key ID of the enrollment this renewal replaces.
  #[must_use]
  pub const fn replaces(&self) -> &CompositeKeyId {
    &self.replaces
  }
}

/// An enrollment request: the statement (the body) and the possession-proof device token (the
/// `Authorization: Bearer` credential), parsed. **Nothing in it is verified.**
pub struct EnrollmentRequest<'a> {
  statement: EnrollmentStatement<'a>,
  device_token: &'a str,
}

impl<'a> EnrollmentRequest<'a> {
  /// Parses the statement, the request body (at most 24 KB), and keeps the device token for
  /// verification.
  ///
  /// # Errors
  ///
  /// As [`EnrollmentStatement::parse`].
  pub fn parse(statement: &'a str, device_token: &'a str) -> Result<Self, IssueError> {
    Ok(Self {
      statement: EnrollmentStatement::parse(statement)?,
      device_token,
    })
  }

  /// Which key signed the statement: an SSH key for a first enrollment, the current device key
  /// for a renewal. Look up the account's keys or the current pin from it.
  #[must_use]
  pub const fn signer(&self) -> EnrollmentSigner {
    self.statement.signer()
  }

  /// The `sub` the statement claims, **unverified**: only for looking up the account or pin.
  #[must_use]
  pub const fn claimed_subject(&self) -> Subject {
    self.statement.claimed_subject()
  }

  /// Verifies a first enrollment: the statement against the SSH keys and login GitHub reports for
  /// `account`, then the possession proof against the new device key it names. `context` is the
  /// enrollment endpoint at the current time.
  ///
  /// The login stored with the pin is `account.login`, GitHub's current spelling.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::Verify`] with the error of the first check that fails.
  pub fn verify_ssh(
    self,
    account: &SshAccount<'_>,
    context: &Context<'_>,
  ) -> Result<PendingEnrollment<FirstEnrollment>, IssueError> {
    let statement = self.statement.verify_ssh(account, context)?;
    let possession = statement.verify_possession(self.device_token, context)?;
    Ok(PendingEnrollment {
      statement,
      possession,
      login: account.login.to_owned(),
      now: context.now(),
      kind: FirstEnrollment,
    })
  }

  /// Verifies a renewal: the statement against the current device key's pin, which must be
  /// live, and against `account`, what GitHub reports now for the pin's account (the statement's
  /// `sub` and `preferred_username` must match it); then the possession proof against the new
  /// device key it names. Every check runs before the replay keys exist, so a refused renewal
  /// records no `jti`.
  ///
  /// The login stored with the pin is `account.login`, GitHub's current spelling.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::Verify`] with the error of the first check that fails.
  pub fn verify_renewal(
    self,
    current: &CurrentEnrollment<'_>,
    account: &GitHubAccount<'_>,
    context: &Context<'_>,
  ) -> Result<PendingEnrollment<Renewal>, IssueError> {
    let statement = self.statement.verify_renewal(&current.pin, account, context)?;
    let possession = statement.verify_possession(self.device_token, context)?;
    Ok(PendingEnrollment {
      statement,
      possession,
      login: account.login.to_owned(),
      now: context.now(),
      kind: Renewal {
        replaces: current.pin.key.kid(KeyRole::Device),
        previous_psk_id: current.psk_id.map(str::to_owned),
      },
    })
  }
}

impl fmt::Debug for EnrollmentRequest<'_> {
  /// Shows only the signer: nothing else is verified.
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("EnrollmentRequest")
      .field("signer", &self.signer())
      .finish_non_exhaustive()
  }
}

/// An enrollment whose statement and possession proof verified, waiting for the single-use
/// checks. Its claims cannot be read yet.
///
/// Record both [`PendingEnrollment::replay_keys`] with an insert-if-absent operation, then pass
/// whether each was fresh to [`PendingEnrollment::consumed`].
#[must_use = "an enrollment is accepted only once both jti values have been recorded"]
pub struct PendingEnrollment<K> {
  statement: Unconsumed<EnrollmentClaims>,
  possession: Unconsumed<DeviceClaims>,
  login: String,
  now: u64,
  kind: K,
}

impl<K> PendingEnrollment<K> {
  /// What to record: the statement's `jti`, then the device token's (section "Enrollment rules":
  /// each statement is accepted once, and the device token is recorded like any other).
  #[must_use]
  pub fn replay_keys(&self) -> [ReplayKey<'_>; 2] {
    [self.statement.replay_key(), self.possession.replay_key()]
  }

  /// Finishes verification with the outcome of the two insert-if-absent operations: `true` when
  /// the `jti` was not recorded before.
  ///
  /// # Errors
  ///
  /// Returns [`VerifyError::Replay`] when either was recorded before.
  pub fn consumed(self, statement_fresh: bool, token_fresh: bool) -> Result<AcceptedEnrollment<K>, IssueError> {
    let statement = self.statement.consumed(statement_fresh);
    let possession = self.possession.consumed(token_fresh);
    let (_, claims) = statement?.into_parts();
    possession?;
    Ok(AcceptedEnrollment {
      claims,
      login: self.login,
      now: self.now,
      kind: self.kind,
    })
  }
}

impl<K: fmt::Debug> fmt::Debug for PendingEnrollment<K> {
  /// Shows only the replay keys and the kind: the claims are not readable yet.
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PendingEnrollment")
      .field("replay_keys", &self.replay_keys())
      .field("kind", &self.kind)
      .finish_non_exhaustive()
  }
}

/// A verified, fresh enrollment, before anything is written. Read it to apply local policy (how
/// many machines an account may enroll, say), then stage it.
#[derive(Debug)]
pub struct AcceptedEnrollment<K> {
  claims: EnrollmentClaims,
  login: String,
  now: u64,
  kind: K,
}

impl<K> AcceptedEnrollment<K> {
  /// The GitHub account.
  #[must_use]
  pub const fn sub(&self) -> Subject {
    self.claims.sub
  }

  /// The login to store beside the pin: the account's current login as GitHub reports it.
  #[must_use]
  pub fn login(&self) -> &str {
    &self.login
  }

  /// The enrolling machine, self-reported. A display label: never authorize on it.
  #[must_use]
  pub const fn device(&self) -> &DeviceInfo {
    &self.claims.device
  }

  /// The device and sudo keys being enrolled.
  #[must_use]
  pub const fn keys(&self) -> &EnrollmentKeys {
    &self.claims.keys
  }

  /// The enrollment kind: [`FirstEnrollment`] or [`Renewal`].
  #[must_use]
  pub const fn kind(&self) -> &K {
    &self.kind
  }

  /// The pin record, expiring `lifetime` seconds after the time of the verification context.
  fn record(self, lifetime: u64, secret: Option<NewDeviceSecret>) -> Result<(PinRecord, K), IssueError> {
    if lifetime == 0 || lifetime > MAX_ENROLLMENT_VALIDITY {
      return Err(IssueError::Lifetime);
    }
    let expires_at = self.now.checked_add(lifetime).ok_or(IssueError::Lifetime)?;
    let dk = self.claims.keys.dk.kid(KeyRole::Device);
    let sk = self.claims.keys.sk.kid(KeyRole::Sudo);
    // Every member is checked now, so nothing can fail once the caller has pinned.
    EnrollmentResponse::new(self.claims.sub, self.login.as_str(), dk, sk, expires_at, None)
      .map_err(|_| IssueError::Verify(VerifyError::Subject))?;
    let record = PinRecord {
      sub: self.claims.sub,
      login: self.login,
      device: self.claims.device,
      keys: self.claims.keys,
      dk,
      sk,
      enrolled_at: self.now,
      expires_at,
      replaces: None,
      secret: secret.map(|secret| secret.0),
    };
    Ok((record, self.kind))
  }
}

impl AcceptedEnrollment<FirstEnrollment> {
  /// Fixes what the caller must pin: the enrollment expires `lifetime` seconds after the time of
  /// the verification context, at most 90 days. With the `epy` profile, `secret` is the new
  /// device secret; without it, `None`.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::Lifetime`] for a zero lifetime or one over 90 days.
  pub fn stage(
    self,
    lifetime: u64,
    secret: Option<NewDeviceSecret>,
  ) -> Result<StagedEnrollment<FirstEnrollment>, IssueError> {
    let (record, kind) = self.record(lifetime, secret)?;
    Ok(StagedEnrollment { record, kind })
  }
}

impl AcceptedEnrollment<Renewal> {
  /// As for a first enrollment; `expires_at` restarts from the renewal (section "Enrollment
  /// response"). When the enrollment being replaced has a device secret, `secret` must be a new
  /// one under a different `psk_id`: a renewal must rotate the secret (section "Device secret").
  /// An enrollment that has none may get its first one here.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::Lifetime`] for a zero lifetime or one over 90 days, and
  /// [`IssueError::DeviceSecret`] when the secret is not rotated.
  pub fn stage(self, lifetime: u64, secret: Option<NewDeviceSecret>) -> Result<StagedEnrollment<Renewal>, IssueError> {
    if let Some(previous) = &self.kind.previous_psk_id {
      let rotated = secret
        .as_ref()
        .is_some_and(|secret| secret.psk_id().as_bytes() != previous.as_bytes());
      if !rotated {
        return Err(IssueError::DeviceSecret);
      }
    }
    let (mut record, kind) = self.record(lifetime, secret)?;
    record.replaces = Some(kind.replaces);
    Ok(StagedEnrollment { record, kind })
  }
}

/// A device secret drawn for a new enrollment, with its `psk_id` (section "Device secret").
///
/// `Debug` shows the `psk_id` but never the secret, and the secret is overwritten with zeros when
/// it is dropped.
#[derive(Debug)]
pub struct NewDeviceSecret(EnrollmentSecret);

impl NewDeviceSecret {
  /// A device secret of 32 bytes from the server's CSPRNG, unique to this enrollment, and the
  /// random bytes its `psk_id` encodes: [`MIN_PSK_ID_BYTES`] to [`MAX_PSK_ID_BYTES`] fresh from
  /// the CSPRNG, never derived from the secret.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::DeviceSecret`] for a `psk_id` of the wrong length.
  pub fn new(secret: DeviceSecret, psk_id_random: &[u8]) -> Result<Self, IssueError> {
    if !(MIN_PSK_ID_BYTES..=MAX_PSK_ID_BYTES).contains(&psk_id_random.len()) {
      return Err(IssueError::DeviceSecret);
    }
    EnrollmentSecret::new(base64url::encode(psk_id_random), secret)
      .map(Self)
      .map_err(|_| IssueError::DeviceSecret)
  }

  /// The `psk_id`, unpadded base64url.
  #[must_use]
  pub fn psk_id(&self) -> &str {
    self.0.psk_id()
  }
}

/// What the caller must write to the pin store (section "Pin store"), all of it or none.
///
/// For a first enrollment, insert it, failing if either key ID is already pinned. For a renewal
/// ([`PinRecord::replaces`]), in one transaction: retire the enrollment it replaces, on the
/// condition that it is still live and not already replaced (so two renewals of one enrollment
/// cannot both succeed); insert this record (an update, when the renewal keeps the same device
/// key); and replace the stored device secret.
///
/// The device secret, if any, **must be envelope-encrypted under a KMS or HSM key before it is
/// written**, and only the service that opens `epy` may decrypt it (section "Device secret"). It
/// is reachable only through [`PinRecord::secret_for_envelope_encryption`], never appears in
/// `Debug` output, and is overwritten with zeros when the record is dropped.
pub struct PinRecord {
  sub: Subject,
  login: String,
  device: DeviceInfo,
  keys: EnrollmentKeys,
  dk: CompositeKeyId,
  sk: CompositeKeyId,
  enrolled_at: u64,
  expires_at: u64,
  replaces: Option<CompositeKeyId>,
  secret: Option<EnrollmentSecret>,
}

impl PinRecord {
  /// The GitHub account.
  #[must_use]
  pub const fn sub(&self) -> Subject {
    self.sub
  }

  /// The GitHub login, stored for display (section "Enrollment rules"). Refresh it at the daily
  /// recheck; never authorize on it.
  #[must_use]
  pub fn login(&self) -> &str {
    &self.login
  }

  /// The enrolling machine, self-reported, for display.
  #[must_use]
  pub const fn device(&self) -> &DeviceInfo {
    &self.device
  }

  /// The device key, pinned under [`PinRecord::dk`].
  #[must_use]
  pub const fn device_key(&self) -> &CompositePublicKey {
    &self.keys.dk
  }

  /// The sudo key, pinned under [`PinRecord::sk`].
  #[must_use]
  pub const fn sudo_key(&self) -> &CompositePublicKey {
    &self.keys.sk
  }

  /// The device key ID, `dk:`.
  #[must_use]
  pub const fn dk(&self) -> &CompositeKeyId {
    &self.dk
  }

  /// The sudo key ID, `sk:`.
  #[must_use]
  pub const fn sk(&self) -> &CompositeKeyId {
    &self.sk
  }

  /// When the enrollment was accepted, in seconds since the epoch.
  #[must_use]
  pub const fn enrolled_at(&self) -> u64 {
    self.enrolled_at
  }

  /// When the enrollment expires, in seconds since the epoch.
  #[must_use]
  pub const fn expires_at(&self) -> u64 {
    self.expires_at
  }

  /// For a renewal, the device key ID of the enrollment to retire in the same transaction.
  #[must_use]
  pub const fn replaces(&self) -> Option<&CompositeKeyId> {
    self.replaces.as_ref()
  }

  /// The device secret's `psk_id`, with the `epy` profile.
  #[must_use]
  pub fn psk_id(&self) -> Option<&str> {
    self.secret.as_ref().map(EnrollmentSecret::psk_id)
  }

  /// The device secret, **to envelope-encrypt under a KMS or HSM key before it is stored**. Never
  /// write, log or cache these bytes in the clear.
  #[must_use]
  pub fn secret_for_envelope_encryption(&self) -> Option<&DeviceSecret> {
    self.secret.as_ref().map(EnrollmentSecret::secret)
  }

  /// The device key's pin, as the verifier takes it once the record is stored.
  #[must_use]
  pub const fn device_pin(&self) -> PinnedKey<'_> {
    self.pin(&self.keys.dk)
  }

  /// The sudo key's pin, as the verifier takes it once the record is stored.
  #[must_use]
  pub const fn sudo_pin(&self) -> PinnedKey<'_> {
    self.pin(&self.keys.sk)
  }

  const fn pin<'a>(&self, key: &'a CompositePublicKey) -> PinnedKey<'a> {
    PinnedKey {
      key,
      sub: self.sub,
      expires_at: self.expires_at,
      revoked: false,
    }
  }
}

impl fmt::Debug for PinRecord {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PinRecord")
      .field("sub", &self.sub)
      .field("login", &self.login)
      .field("device", &self.device)
      .field("dk", &self.dk)
      .field("sk", &self.sk)
      .field("enrolled_at", &self.enrolled_at)
      .field("expires_at", &self.expires_at)
      .field("replaces", &self.replaces)
      .field("psk_id", &self.psk_id())
      .finish_non_exhaustive()
  }
}

/// An enrollment ready to be pinned. Write [`StagedEnrollment::pin_record`], then report the
/// outcome to get the response.
#[must_use = "the response is produced only once the pin record is written"]
#[derive(Debug)]
pub struct StagedEnrollment<K> {
  record: PinRecord,
  kind: K,
}

impl<K> StagedEnrollment<K> {
  /// What to write to the pin store, as [`PinRecord`] describes.
  #[must_use]
  pub const fn pin_record(&self) -> &PinRecord {
    &self.record
  }

  fn respond(self, committed: bool) -> Result<EnrollmentResponseJson, IssueError> {
    if !committed {
      return Err(IssueError::NotPinned);
    }
    let record = self.record;
    EnrollmentResponse::new(
      record.sub,
      record.login,
      record.dk,
      record.sk,
      record.expires_at,
      record.secret,
    )
    .map(|response| response.to_json())
    .map_err(|_| IssueError::Verify(VerifyError::Subject))
  }
}

impl StagedEnrollment<FirstEnrollment> {
  /// Produces the enrollment response once the caller has inserted the pin record. `stored` is
  /// whether the insert committed: `false` when either key ID was already pinned, or the write
  /// failed.
  ///
  /// Send the response with `Cache-Control: no-store`, over TLS 1.3 with a hybrid post-quantum
  /// key exchange when it carries a device secret (section "Device secret").
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::NotPinned`] when `stored` is `false`.
  pub fn pinned(self, stored: bool) -> Result<EnrollmentResponseJson, IssueError> {
    self.respond(stored)
  }
}

impl StagedEnrollment<Renewal> {
  /// The device key ID of the enrollment this renewal replaces.
  #[must_use]
  pub const fn replaces(&self) -> &CompositeKeyId {
    &self.kind.replaces
  }

  /// Produces the enrollment response once the caller has committed the renewal's transaction:
  /// the enrollment named by [`StagedEnrollment::replaces`] retired (only if it was still live and
  /// not already replaced), the new pin record written, and the device secret replaced, all
  /// together. `committed` is whether that transaction committed.
  ///
  /// Send the response as [`StagedEnrollment::pinned`] says.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::NotPinned`] when `committed` is `false`.
  pub fn pinned_replacing(self, committed: bool) -> Result<EnrollmentResponseJson, IssueError> {
    self.respond(committed)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn psk_ids_carry_enough_randomness_and_fit_the_header() {
    let secret = || DeviceSecret::new([1; 32]);
    assert_eq!(MAX_PSK_ID_BYTES, 96);
    let id = NewDeviceSecret::new(secret(), &[0x9f; 16]).unwrap();
    assert_eq!(id.psk_id(), "n5-fn5-fn5-fn5-fn5-fnw");
    assert!(!format!("{id:?}").contains("AQEB"));
    let longest = NewDeviceSecret::new(secret(), &[0; MAX_PSK_ID_BYTES]).unwrap();
    assert_eq!(longest.psk_id().len(), MAX_PSK_ID_LEN);
    for len in [0, 1, MIN_PSK_ID_BYTES - 1, MAX_PSK_ID_BYTES + 1] {
      assert!(
        matches!(
          NewDeviceSecret::new(secret(), &vec![0; len]),
          Err(IssueError::DeviceSecret)
        ),
        "{len}"
      );
    }
  }

  #[test]
  fn requests_parse_without_verifying() {
    assert!(matches!(
      EnrollmentRequest::parse("not.a.statement", ""),
      Err(IssueError::Verify(_))
    ));
  }
}
