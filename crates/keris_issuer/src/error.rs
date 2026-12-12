//! Why the issuer refused, and why a signer failed.

use keris_verifier::{KeySetError, VerifyError};

/// A signing backend failed: an HSM or KMS call, or a software key.
#[derive(Debug, thiserror::Error)]
#[error("signer failure")]
pub struct SignerError(#[source] Box<dyn core::error::Error + Send + Sync + 'static>);

impl SignerError {
  /// Wraps the backend's own error.
  pub fn new<E: core::error::Error + Send + Sync + 'static>(source: E) -> Self {
    Self(Box::new(source))
  }
}

/// Why the issuer refused a request or could not produce what was asked.
///
/// Errors that come from what a client presented ([`IssueError::Verify`]) are coarse on purpose:
/// answer `401` without saying which check failed (section "Failure handling"), and log the
/// variant with the `kid` and `jti`, never the token. The other variants describe the caller's own
/// inputs or state, and are for the operator.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IssueError {
  /// What the client presented did not verify, or its `jti` was already recorded.
  #[error("verification failed: {0}")]
  Verify(#[from] VerifyError),
  /// The enrollment's lifetime is zero or longer than 90 days (section "Enrollment rules").
  #[error("enrollment lifetime out of range")]
  Lifetime,
  /// The device secret is unacceptable: a `psk_id` of the wrong form or with too little
  /// randomness, or a renewal of an enrollment that had a device secret without a new one under
  /// a new `psk_id` (section "Device secret").
  #[error("device secret not acceptable")]
  DeviceSecret,
  /// The caller reported that the pin store did not commit the enrollment, so no response may be
  /// sent.
  #[error("the pin store did not record the enrollment")]
  NotPinned,
  /// The key set could not be published: roots that do not cover both algorithms, a missing or
  /// failing root signature, or a document over the size limit.
  #[error("key set: {0}")]
  KeySet(#[from] KeySetError),
  /// The token exchange request is malformed: not a form the issuer accepts, a parameter given
  /// twice, or one missing (RFC 6749 section 5.2, `invalid_request`).
  #[error("malformed token exchange request")]
  Request,
  /// The `grant_type` is not the token exchange grant (`unsupported_grant_type`).
  #[error("unsupported grant type")]
  GrantType,
  /// The account holds no role for a requested scope (section "Exchange": never issue a scope
  /// the policy does not grant, even in part), or the `scope` parameter is malformed or lists a
  /// scope twice; `invalid_scope`.
  #[error("scope not granted")]
  Scope,
  /// The request's `resource` is missing, repeated or not an origin (RFC 8707 section 2), or it
  /// carries `audience`, which this profile does not use (RFC 8693 section 2.2.2); both are
  /// `invalid_target`.
  #[error("malformed target")]
  Target,
  /// The policy does not allow a requested scope at the requested resource, or the issuer does
  /// not issue tokens for it (`invalid_target`).
  #[error("target not granted")]
  TargetRefused,
  /// The access token cannot be issued as built: an invalid claim, a signature of the wrong
  /// length, a signer whose `kid` is not the token's, or a token over the size limit.
  #[error("access token cannot be issued")]
  AccessToken,
  /// An exchange's enrollment names a device key ID without the `dk:` role.
  #[error("not a device key ID")]
  DeviceKey,
  /// Signing randomness must be exactly 32 bytes.
  #[error("signing randomness must be 32 bytes")]
  Randomness,
  /// A signer failed.
  #[error(transparent)]
  Signer(#[from] SignerError),
}
