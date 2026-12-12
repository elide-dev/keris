//! Errors of the minter.

use keris_core::{ClaimsError, HeaderError, LifetimeError};

/// A failure reported by a [`crate::SshSigner`], [`crate::CompositeSigner`] or
/// [`crate::Es256Signer`]: an agent that refused, hardware that was unavailable, a user who
/// declined the presence prompt. The cause is kept as the error's source.
#[derive(Debug, thiserror::Error)]
#[error("signer failed")]
pub struct SignerError(#[source] Box<dyn core::error::Error + Send + Sync + 'static>);

impl SignerError {
  /// Wraps the signer's own error.
  pub fn new<E: core::error::Error + Send + Sync + 'static>(source: E) -> Self {
    Self(Box::new(source))
  }
}

/// Why a token could not be minted.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MintError {
  /// A claim would not parse back: an empty `aud`, a `htu` with a query, a malformed scope.
  #[error("invalid claims: {0}")]
  Claims(#[from] ClaimsError),
  /// The header would not parse back: an algorithm not allowed for the token type, or a key
  /// identifier of the wrong form.
  #[error("invalid header: {0}")]
  Header(#[from] HeaderError),
  /// The lifetime is zero, overflows, or exceeds the token type's limit. Limits are enforced,
  /// never clamped.
  #[error("invalid lifetime: {0}")]
  Lifetime(#[from] LifetimeError),
  /// The `jti` has fewer random bytes than the token type requires.
  #[error("jti has too little entropy")]
  Jti,
  /// The key has the wrong role for this token: a sudo key for a device token, a device key for a
  /// sudo token, or a key that is not a P-256 key where one is required.
  #[error("key has the wrong role for this token")]
  KeyRole,
  /// An `epy` input is not acceptable: a pre-built value that is not a five-part compact JWE,
  /// private claims that break the plaintext rules, a malformed `psk_id`, or ephemeral key
  /// material of the wrong length.
  #[error("encrypted payload is malformed")]
  Epy,
  /// HPKE sealing failed.
  #[error("encrypted payload could not be sealed")]
  Encryption,
  /// The signature does not fit the token: wrong length or parts for `alg`, an SSHSIG with the
  /// wrong namespace or key, or a signer whose key is not the one in the header.
  #[error("signature does not fit the token")]
  Signature,
  /// A request cannot be signed: it lacks a field the signature must cover, a covered value is
  /// not printable ASCII, or the label or nonce cannot be written as a Structured Field.
  #[error("request cannot be signed")]
  HttpSignature,
  /// The finished token exceeds the size limit for its type: `MAX_ENROLLMENT_BYTES` for an
  /// enrollment statement, `MAX_TOKEN_BYTES` for every other.
  #[error("token exceeds the size limit")]
  TooLarge,
  /// The token given for a token exchange request is not an exchange-form sudo token.
  #[error("not an exchange-form sudo token")]
  ExchangeToken,
  /// The signer failed.
  #[error(transparent)]
  Signer(#[from] SignerError),
}
