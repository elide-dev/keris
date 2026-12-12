//! SSH tokens (section "SSH token"), plain or bound.

use keris_core::claims::{SSH_TOKEN_MAX_LIFETIME, SshClaims};
use keris_core::{Confirmation, Curve, EcPublicJwk, Kid, SshPublicKey, Subject, TokenType, certificate_thumbprint};

use crate::common::{encode, expiry, header};
use crate::{Jti, MintError, UnsignedSshToken};

/// Builds an SSH token: tier 1, or tier 2 when bound by DPoP or mTLS.
///
/// The lifetime defaults to 600 seconds, the limit of a plain or mTLS-bound token; a
/// DPoP-bound token may be given up to 86,400. A longer lifetime is an error, never clamped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshTokenBuilder {
  sub: Subject,
  preferred_username: String,
  aud: String,
  iat: u64,
  jti: Jti,
  lifetime: u64,
  cnf: Option<Confirmation>,
}

impl SshTokenBuilder {
  /// Starts a token for `sub`, whose GitHub login is `preferred_username`, addressed to the
  /// origin `aud`, minted at `iat`.
  #[must_use]
  pub fn new(sub: Subject, preferred_username: impl Into<String>, aud: impl Into<String>, iat: u64, jti: Jti) -> Self {
    Self {
      sub,
      preferred_username: preferred_username.into(),
      aud: aud.into(),
      iat,
      jti,
      lifetime: SSH_TOKEN_MAX_LIFETIME,
      cnf: None,
    }
  }

  /// Sets `exp - iat`, in seconds.
  #[must_use]
  pub const fn lifetime(mut self, seconds: u64) -> Self {
    self.lifetime = seconds;
    self
  }

  /// Binds the token to a DPoP delegated key through `cnf.jkt`. Replaces any earlier binding:
  /// a token is bound one way only.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::KeyRole`] when the key is not a P-256 key, which ES256 proofs need.
  pub fn dpop_bound(mut self, delegated_key: &EcPublicJwk) -> Result<Self, MintError> {
    if delegated_key.crv() != Curve::P256 {
      return Err(MintError::KeyRole);
    }
    self.cnf = Some(Confirmation::Jkt(delegated_key.thumbprint()));
    Ok(self)
  }

  /// Binds the token to a TLS client certificate through `cnf["x5t#S256"]`. Replaces any
  /// earlier binding.
  #[must_use]
  pub fn mtls_bound(mut self, certificate_der: &[u8]) -> Self {
    self.cnf = Some(Confirmation::X5tS256(certificate_thumbprint(certificate_der)));
    self
  }

  /// Builds the unsigned token for `key` to sign.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Lifetime`] when the lifetime is zero or over the limit for the
  /// binding, and [`MintError::Claims`] when a claim is empty.
  pub fn build(self, key: &SshPublicKey) -> Result<UnsignedSshToken, MintError> {
    let claims = SshClaims {
      sub: self.sub,
      preferred_username: self.preferred_username,
      aud: self.aud,
      iat: self.iat,
      exp: expiry(self.iat, self.lifetime)?,
      jti: self.jti.as_str().to_owned(),
      cnf: self.cnf,
    };
    claims.check_lifetime()?;
    let header = header(TokenType::Ssh, key.algorithm(), Kid::Ssh(key.fingerprint()))?;
    UnsignedSshToken::new(TokenType::Ssh, key, encode(&header, &claims)?)
  }
}
