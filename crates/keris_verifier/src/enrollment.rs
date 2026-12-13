//! The enrollment statement (sections "Enrollment flow", "Enrollment statement" and
//! "Enrollment rules"), in both forms: signed by an SSH key on the account, or, for a renewal,
//! by the current device key. Either way the request's credential is a device token signed by
//! the new device key the statement names, which proves possession of it.

use keris_core::claims::{DeviceClaims, ENROLLMENT_MAX_LIFETIME, EnrollmentClaims, Subject};
use keris_core::{Compact, CompositeKeyId, KeyRole, Kid, SshFingerprint, Unverified};

use crate::context::{Context, GitHubAccount, PinnedKey};
use crate::state::Unconsumed;
use crate::token::{DeviceToken, decode};
use crate::{VerifyError, composite};

/// The key that signed an enrollment statement, to look up before verifying it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EnrollmentSigner {
  /// A first enrollment, or one after expiry: an SSH key that must be on the account. Verify
  /// with `EnrollmentStatement::verify_ssh` (the `ssh` feature).
  Ssh(SshFingerprint),
  /// A renewal before expiry, signed by the current device key. Verify with
  /// [`EnrollmentStatement::verify_renewal`].
  Device(CompositeKeyId),
}

/// An enrollment statement whose header and claims parsed. **Nothing in it is verified.**
pub struct EnrollmentStatement<'a> {
  token: Unverified<'a, EnrollmentClaims>,
  signer: EnrollmentSigner,
}

impl<'a> EnrollmentStatement<'a> {
  /// Parses an enrollment statement, the request body: framing within the 24 KB enrollment
  /// limit, `typ`, the `alg` allowlist, and the claims' structure, including `device` and the
  /// two distinct keys.
  ///
  /// # Errors
  ///
  /// Returns [`VerifyError::TooLarge`], [`VerifyError::TypeMismatch`],
  /// [`VerifyError::Algorithm`], [`VerifyError::UnknownKey`] for a `kid` that is neither an SSH
  /// fingerprint nor a device key ID, or [`VerifyError::Malformed`].
  pub fn parse(body: &'a str) -> Result<Self, VerifyError> {
    let compact = Compact::split_enrollment(body).map_err(|error| match error {
      keris_core::FramingError::TooLarge => VerifyError::TooLarge,
      _ => VerifyError::Malformed,
    })?;
    let token = decode::<EnrollmentClaims>(compact)?;
    let signer = match token.header().kid() {
      Kid::Ssh(kid) => EnrollmentSigner::Ssh(*kid),
      Kid::Composite(kid) if kid.role() == KeyRole::Device => EnrollmentSigner::Device(*kid),
      _ => return Err(VerifyError::UnknownKey),
    };
    Ok(Self { token, signer })
  }

  /// Which key signed it.
  #[must_use]
  pub const fn signer(&self) -> EnrollmentSigner {
    self.signer
  }

  /// The `sub` the statement claims, **unverified**: only for looking up the account or pin.
  #[must_use]
  pub const fn claimed_subject(&self) -> Subject {
    self.token.claims().sub
  }

  /// Verifies a statement signed by an SSH key on the account `sub` names: the account and
  /// login, the key, the SSHSIG in the `enroll@elide.cloud` namespace, then the shared claim
  /// checks.
  ///
  /// Whether `account` really is the GitHub account, with that login and those keys, is the
  /// caller's to establish from GitHub.
  ///
  /// # Errors
  ///
  /// Returns the [`VerifyError`] of the first check that fails: [`VerifyError::UnknownKey`]
  /// for a statement signed by a device key.
  #[cfg(feature = "ssh")]
  pub fn verify_ssh(
    self,
    account: &crate::SshAccount<'_>,
    context: &Context<'_>,
  ) -> Result<Unconsumed<EnrollmentClaims>, VerifyError> {
    let EnrollmentSigner::Ssh(kid) = self.signer else {
      return Err(VerifyError::UnknownKey);
    };
    let sig = crate::ssh::parse_sshsig(&self.token)?;
    let claims = self.token.claims();
    account.check_identity(claims.sub, &claims.preferred_username)?;
    account.check_signature(&kid, &sig, self.token.signing_input().as_bytes())?;
    self.finish(context)
  }

  /// Verifies a renewal signed by the current device key, against its pin: the pin, both
  /// signature parts with the enrollment `typ` as ML-DSA context, `sub` against the pin, `sub`
  /// and `preferred_username` against `account`, then the shared claim checks. Every check runs
  /// before the `jti` is handed out to record, so a refused renewal records nothing.
  ///
  /// Whether `account` really is the GitHub account, with that login, is the caller's to
  /// establish from GitHub, as for a first enrollment.
  ///
  /// # Errors
  ///
  /// Returns the [`VerifyError`] of the first check that fails: [`VerifyError::UnknownKey`]
  /// for a statement signed by an SSH key, and [`VerifyError::Subject`] for another account or
  /// a login that is not the account's (compared without regard to ASCII case).
  pub fn verify_renewal(
    self,
    pin: &PinnedKey<'_>,
    account: &GitHubAccount<'_>,
    context: &Context<'_>,
  ) -> Result<Unconsumed<EnrollmentClaims>, VerifyError> {
    let EnrollmentSigner::Device(kid) = self.signer else {
      return Err(VerifyError::UnknownKey);
    };
    pin.check(&kid, KeyRole::Device, context.now())?;
    composite::verify(
      pin.key,
      self.token.alg(),
      self.token.signing_input().as_bytes(),
      self.token.signature(),
      keris_core::TokenType::Enrollment.ml_dsa_context(),
      context.ml_dsa(),
    )?;
    let claims = self.token.claims();
    if claims.sub != pin.sub {
      return Err(VerifyError::Subject);
    }
    account.check_identity(claims.sub, &claims.preferred_username)?;
    self.finish(context)
  }

  /// `aud` is the enrollment endpoint this context names, and the statement lives at most 300
  /// seconds. The `jti` is the caller's to record.
  fn finish(self, context: &Context<'_>) -> Result<Unconsumed<EnrollmentClaims>, VerifyError> {
    let (header, claims, _) = self.token.into_parts();
    context.check_audience(&claims.aud)?;
    context.check_time(claims.iat, claims.exp, ENROLLMENT_MAX_LIFETIME)?;
    let (jti, exp) = (claims.jti.clone(), claims.exp);
    Ok(Unconsumed::new(header, claims, &jti, exp))
  }
}

impl Unconsumed<EnrollmentClaims> {
  /// Verifies the request's credential, a device token signed by the new device key this
  /// statement names, for the same account, with `aud` the enrollment endpoint (section
  /// "Enrollment rules"). Its `jti` is recorded like any device token's.
  ///
  /// # Errors
  ///
  /// As [`DeviceToken::verify`], with [`VerifyError::UnknownKey`] when the token is signed by
  /// any other key.
  pub fn verify_possession(
    &self,
    device_token: &str,
    context: &Context<'_>,
  ) -> Result<Unconsumed<DeviceClaims>, VerifyError> {
    let claims = self.pending_claims();
    let token = DeviceToken::parse(device_token)?;
    let pin = PinnedKey {
      key: &claims.keys.dk,
      sub: claims.sub,
      // Not pinned yet: the key lives as long as this enrollment request.
      expires_at: u64::MAX,
      revoked: false,
    };
    token.verify(&pin, context)
  }
}

impl core::fmt::Debug for EnrollmentStatement<'_> {
  /// Shows only the signer: nothing else is verified.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("EnrollmentStatement")
      .field("signer", &self.signer())
      .finish_non_exhaustive()
  }
}
