//! Device tokens (section "Device token").

use keris_core::claims::{DEVICE_TOKEN_SINGLE_USE_LIFETIME, DeviceClaims};
use keris_core::{
  Algorithm, CompositeKeyId, Confirmation, EncryptedPayload, KeyRole, Kid, Subject, TokenType, certificate_thumbprint,
};

use crate::common::{encode, expiry, header};
use crate::{Jti, MintError, UnsignedCompositeToken};

/// Builds a device token, tier 3.
///
/// The lifetime defaults to 60 seconds, which the specification asks of single-use tokens. It
/// may be up to 600 seconds; a longer lifetime is an error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceTokenBuilder {
  claims: DeviceClaims,
  lifetime: u64,
}

impl DeviceTokenBuilder {
  /// Starts a token for `sub`, addressed to the origin `aud`, minted at `iat`.
  #[must_use]
  pub fn new(sub: Subject, aud: impl Into<String>, iat: u64, jti: Jti) -> Self {
    Self {
      claims: DeviceClaims {
        sub,
        preferred_username: None,
        aud: aud.into(),
        iat,
        exp: iat,
        jti: jti.as_str().to_owned(),
        cnf: None,
        epy: None,
      },
      lifetime: DEVICE_TOKEN_SINGLE_USE_LIFETIME,
    }
  }

  /// Sets `exp - iat`, in seconds.
  #[must_use]
  pub const fn lifetime(mut self, seconds: u64) -> Self {
    self.lifetime = seconds;
    self
  }

  /// Adds the GitHub login, for display; it must equal the login stored with the pin.
  #[must_use]
  pub fn preferred_username(mut self, login: impl Into<String>) -> Self {
    self.claims.preferred_username = Some(login.into());
    self
  }

  /// Binds the token to a TLS client certificate through `cnf["x5t#S256"]`.
  #[must_use]
  pub fn mtls_bound(mut self, certificate_der: &[u8]) -> Self {
    self.claims.cnf = Some(Confirmation::X5tS256(certificate_thumbprint(certificate_der)));
    self
  }

  /// Adds an encrypted payload made elsewhere. Only its framing is checked here.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Epy`] when the value is not a five-part compact JWE.
  pub fn epy(mut self, value: impl Into<String>) -> Result<Self, MintError> {
    let value = value.into();
    EncryptedPayload::parse(&value).map_err(|_| MintError::Epy)?;
    self.claims.epy = Some(value);
    Ok(self)
  }

  /// Seals private claims into `epy` and builds the unsigned token, in one step.
  ///
  /// The `epy` header's `sub`, `jti` and `cnf.jkt` are this token's `sub`, `jti` and `kid`, so
  /// they cannot disagree. `ikm` must be fresh CSPRNG output; see [`crate::EphemeralKeyMaterial`].
  /// Any `epy` set earlier is replaced.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Encryption`] when HPKE fails, and the errors of [`Self::build`].
  #[cfg(feature = "epy")]
  pub fn build_sealed(
    mut self,
    alg: Algorithm,
    kid: CompositeKeyId,
    sealer: &crate::EpySealer<'_>,
    ikm: crate::EphemeralKeyMaterial,
  ) -> Result<UnsignedCompositeToken, MintError> {
    if kid.role() != KeyRole::Device {
      return Err(MintError::KeyRole);
    }
    let epy = sealer.seal(&self.claims.sub, &self.claims.jti, kid, ikm)?;
    self.claims.epy = Some(epy);
    self.build(alg, kid)
  }

  /// Builds the unsigned token for the device key `kid`, whose pinned algorithm is `alg`.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::KeyRole`] when `kid` is not a device key, [`MintError::Header`] when
  /// `alg` is not a composite, [`MintError::Lifetime`] when the lifetime is zero or over 600
  /// seconds, and [`MintError::Claims`] when a claim is empty.
  pub fn build(self, alg: Algorithm, kid: CompositeKeyId) -> Result<UnsignedCompositeToken, MintError> {
    if kid.role() != KeyRole::Device {
      return Err(MintError::KeyRole);
    }
    let mut claims = self.claims;
    claims.exp = expiry(claims.iat, self.lifetime)?;
    claims.check_lifetime()?;
    let header = header(TokenType::Device, alg, Kid::Composite(kid))?;
    Ok(UnsignedCompositeToken::new(
      TokenType::Device,
      alg,
      kid,
      encode(&header, &claims)?,
    ))
  }
}
