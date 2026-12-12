//! Enrollment statements (section "Enrollment statement").

use keris_core::claims::{DeviceInfo, ENROLLMENT_MAX_LIFETIME, EnrollmentClaims, EnrollmentKeys};
use keris_core::{Algorithm, CompositeKeyId, HeaderError, KeyRole, Kid, SshPublicKey, Subject, TokenType};

use crate::common::{encode, expiry, header};
use crate::{Jti, MintError, UnsignedCompositeToken, UnsignedSshToken};

/// Builds an enrollment statement, signed by the SSH key or, for a renewal, by the current
/// device key. The lifetime defaults to its limit, 300 seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentBuilder {
  claims: EnrollmentClaims,
  lifetime: u64,
}

impl EnrollmentBuilder {
  /// Starts a statement enrolling `keys` on `device` for `sub`, addressed to the enrollment
  /// endpoint `aud`, minted at `iat`.
  #[must_use]
  pub fn new(
    sub: Subject,
    preferred_username: impl Into<String>,
    aud: impl Into<String>,
    iat: u64,
    jti: Jti,
    device: DeviceInfo,
    keys: EnrollmentKeys,
  ) -> Self {
    Self {
      claims: EnrollmentClaims {
        sub,
        preferred_username: preferred_username.into(),
        aud: aud.into(),
        iat,
        exp: iat,
        jti: jti.as_str().to_owned(),
        device,
        keys,
      },
      lifetime: ENROLLMENT_MAX_LIFETIME,
    }
  }

  /// Sets `exp - iat`, in seconds.
  #[must_use]
  pub const fn lifetime(mut self, seconds: u64) -> Self {
    self.lifetime = seconds;
    self
  }

  /// Builds the statement for the SSH key to sign.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Lifetime`] when the lifetime is zero or over 300 seconds, and
  /// [`MintError::Claims`] when a claim is empty or the device and sudo keys share a half.
  pub fn build_ssh(self, key: &SshPublicKey) -> Result<UnsignedSshToken, MintError> {
    let claims = self.claims()?;
    let header = header(TokenType::Enrollment, key.algorithm(), Kid::Ssh(key.fingerprint()))?;
    UnsignedSshToken::new(TokenType::Enrollment, key, encode(&header, &claims)?)
  }

  /// Builds a renewal for the current device key to sign: a composite `alg` and a `dk:` `kid`.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::KeyRole`] when `kid` is not a device key, [`MintError::Header`] when
  /// `alg` is not a composite, and the errors of [`Self::build_ssh`].
  pub fn build_renewal(self, alg: Algorithm, kid: CompositeKeyId) -> Result<UnsignedCompositeToken, MintError> {
    if kid.role() != KeyRole::Device {
      return Err(MintError::KeyRole);
    }
    if !alg.is_composite() {
      return Err(MintError::Header(HeaderError::Algorithm));
    }
    let claims = self.claims()?;
    let header = header(TokenType::Enrollment, alg, Kid::Composite(kid))?;
    Ok(UnsignedCompositeToken::new(
      TokenType::Enrollment,
      alg,
      kid,
      encode(&header, &claims)?,
    ))
  }

  fn claims(self) -> Result<EnrollmentClaims, MintError> {
    let mut claims = self.claims;
    claims.exp = expiry(claims.iat, self.lifetime)?;
    claims.check_lifetime()?;
    Ok(claims)
  }
}
