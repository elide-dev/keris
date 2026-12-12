//! What the caller supplies: the clock, the audience, the pinned key and the request.

use keris_core::claims::{MAX_CLOCK_SKEW, Subject, check_lifetime};
use keris_core::{CompositeKeyId, CompositePublicKey, KeyRole};

use crate::{ClientCertificate, MlDsaBackend, VerifyError};

/// The verifier's side of every check: its clock, its own identifier and, on a connection that
/// presented one, the TLS client certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context<'a> {
  now: u64,
  audience: &'a str,
  ml_dsa: MlDsaBackend,
  client_certificate: Option<&'a ClientCertificate>,
}

impl<'a> Context<'a> {
  /// A context at `now`, in seconds since the epoch, for the service whose identifier is
  /// `audience`: its exact origin, such as `https://cache.elide.cloud`.
  ///
  /// `aud` is compared with `audience` byte for byte, with no normalization.
  #[must_use]
  pub const fn new(now: u64, audience: &'a str) -> Self {
    Self {
      now,
      audience,
      ml_dsa: MlDsaBackend::DEFAULT,
      client_certificate: None,
    }
  }

  /// The same context for a request on a TLS connection that presented `certificate` (section
  /// "mTLS binding profile"). Without it, a certificate-bound token is refused.
  #[must_use]
  pub const fn with_client_certificate(mut self, certificate: &'a ClientCertificate) -> Self {
    self.client_certificate = Some(certificate);
    self
  }

  /// The connection's client certificate, if it presented one.
  #[must_use]
  pub const fn client_certificate(&self) -> Option<&'a ClientCertificate> {
    self.client_certificate
  }

  /// The same context with an explicit ML-DSA backend.
  #[must_use]
  pub const fn with_ml_dsa(mut self, backend: MlDsaBackend) -> Self {
    self.ml_dsa = backend;
    self
  }

  /// The current time, in seconds since the epoch.
  #[must_use]
  pub const fn now(&self) -> u64 {
    self.now
  }

  /// The service identifier `aud` must equal.
  #[must_use]
  pub const fn audience(&self) -> &'a str {
    self.audience
  }

  /// The ML-DSA backend in use.
  #[must_use]
  pub const fn ml_dsa(&self) -> MlDsaBackend {
    self.ml_dsa
  }

  /// `aud` must equal this service's identifier exactly.
  pub(crate) fn check_audience(&self, aud: &str) -> Result<(), VerifyError> {
    if aud.as_bytes() == self.audience.as_bytes() {
      Ok(())
    } else {
      Err(VerifyError::Audience)
    }
  }

  /// `iat` and `exp` against the clock with [`MAX_CLOCK_SKEW`], and the lifetime against `max`.
  pub(crate) fn check_time(&self, iat: u64, exp: u64, max: u64) -> Result<(), VerifyError> {
    check_lifetime(iat, exp, max).map_err(|_| VerifyError::Time)?;
    if iat > self.now.saturating_add(MAX_CLOCK_SKEW) || self.now > exp.saturating_add(MAX_CLOCK_SKEW) {
      return Err(VerifyError::Time);
    }
    Ok(())
  }
}

/// A device or sudo key as the [pin store](https://elide-dev.github.io/keris/#pin-store) holds
/// it, which the caller looks up by the token's `kid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinnedKey<'a> {
  /// The pinned public key. Its `alg` is the algorithm pinned for the key.
  pub key: &'a CompositePublicKey,
  /// The account the enrollment belongs to.
  pub sub: Subject,
  /// When the enrollment expires, in seconds since the epoch.
  pub expires_at: u64,
  /// Whether the enrollment was revoked.
  pub revoked: bool,
}

impl PinnedKey<'_> {
  /// The pin must be the key `kid` names, in the expected role, and live at `now`.
  pub(crate) fn check(&self, kid: &CompositeKeyId, role: KeyRole, now: u64) -> Result<(), VerifyError> {
    if kid.role() != role || self.key.kid(role) != *kid || self.revoked || self.expires_at <= now {
      return Err(VerifyError::UnknownKey);
    }
    Ok(())
  }
}

/// A GitHub account as GitHub reports it now: the numeric ID and the current login. For a
/// renewal, the server confirms the login still resolves to the ID (section "Enrollment rules").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GitHubAccount<'a> {
  /// The GitHub account.
  pub sub: Subject,
  /// The account's current login, in GitHub's canonical case.
  pub login: &'a str,
}

impl GitHubAccount<'_> {
  /// `sub` must be this account, and `preferred_username` its login. GitHub logins are
  /// case-insensitive, so the login is compared without regard to ASCII case.
  pub(crate) fn check_identity(&self, sub: Subject, preferred_username: &str) -> Result<(), VerifyError> {
    if sub != self.sub || !preferred_username.eq_ignore_ascii_case(self.login) {
      return Err(VerifyError::Subject);
    }
    Ok(())
  }
}

/// The facts of the HTTP request a token arrived with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpRequest<'a> {
  /// The method, such as `POST`.
  pub method: &'a str,
  /// The absolute target URI, including any query string.
  pub target_uri: &'a str,
  /// The `Content-Digest` header value, if the request has one.
  pub content_digest: Option<&'a str>,
  /// The body, if the request has one (even an empty one).
  pub body: Option<&'a [u8]>,
}
