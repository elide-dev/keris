//! The SSH token (section "SSH token", tier 1): a JWT signed with SSHSIG by one of the account's
//! SSH keys on GitHub.

use keris_core::claims::{Claims, SshClaims, Subject};
use keris_core::{SshFingerprint, SshPublicKey, SshSig, SshsigError, Unverified};

use crate::context::Context;
use crate::mtls::check_binding;
use crate::state::Verified;
use crate::token::decode;
use crate::{VerifyError, sshsig};

/// What the server knows about the GitHub account a token names, from its own view of GitHub:
/// the account, its current login, and its SSH authentication keys (step 3 of section "SSH
/// token, Verification").
///
/// Look it up from the token's unverified [`SshToken::claimed_subject`]. Servers may cache an
/// account's keys for up to 5 minutes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SshAccount<'a> {
  /// The GitHub account.
  pub sub: Subject,
  /// The account's current GitHub login.
  pub login: &'a str,
  /// The account's SSH authentication keys.
  pub keys: &'a [SshPublicKey],
}

impl SshAccount<'_> {
  /// `sub` must be this account, and `preferred_username` its login. GitHub logins are
  /// case-insensitive, so the login is compared without regard to ASCII case.
  pub(crate) fn check_identity(&self, sub: Subject, preferred_username: &str) -> Result<(), VerifyError> {
    if sub != self.sub || !preferred_username.eq_ignore_ascii_case(self.login) {
      return Err(VerifyError::Subject);
    }
    Ok(())
  }

  /// The SSHSIG must be by the account key `kid` names, and verify over `message` (step 4).
  pub(crate) fn check_signature(&self, kid: &SshFingerprint, sig: &SshSig, message: &[u8]) -> Result<(), VerifyError> {
    let key = self
      .keys
      .iter()
      .find(|key| key.fingerprint() == *kid)
      .ok_or(VerifyError::UnknownKey)?;
    if key.blob() != sig.public_key().blob() {
      return Err(VerifyError::UnknownKey);
    }
    if sshsig::verify(sig, message) {
      Ok(())
    } else {
      Err(VerifyError::Signature)
    }
  }
}

/// The SSHSIG in the signature segment, with errors as the verifier reports them.
pub(crate) fn parse_sshsig<C: Claims<Header = keris_core::JwsHeader>>(
  token: &Unverified<'_, C>,
) -> Result<SshSig, VerifyError> {
  token.sshsig().map_err(|error| match error {
    SshsigError::KeyType | SshsigError::SignatureAlgorithm => VerifyError::Algorithm,
    SshsigError::Namespace => VerifyError::Signature,
    _ => VerifyError::Malformed,
  })
}

/// An SSH token whose header, claims and SSHSIG parsed. **Nothing in it is verified.**
pub struct SshToken<'a> {
  pub(crate) raw: &'a str,
  pub(crate) token: Unverified<'a, SshClaims>,
  pub(crate) sig: SshSig,
  pub(crate) kid: SshFingerprint,
}

impl<'a> SshToken<'a> {
  /// Parses an SSH token: size, framing, `typ`, the SSH `alg` allowlist, the claims' structure,
  /// and the SSHSIG (steps 1 and 2 of section "SSH token, Verification"; the scheme is
  /// [`crate::classify`]'s).
  ///
  /// # Errors
  ///
  /// Returns [`VerifyError::TooLarge`], [`VerifyError::TypeMismatch`],
  /// [`VerifyError::Algorithm`] (also for an SSHSIG key of another type than `alg`),
  /// [`VerifyError::Signature`] for an SSHSIG in another namespace, or
  /// [`VerifyError::Malformed`].
  pub fn parse(raw: &'a str) -> Result<Self, VerifyError> {
    let token = decode::<SshClaims>(crate::framed(raw)?)?;
    let keris_core::Kid::Ssh(kid) = token.header().kid() else {
      return Err(VerifyError::Malformed);
    };
    let kid = *kid;
    let sig = parse_sshsig(&token)?;
    Ok(Self { raw, token, sig, kid })
  }

  /// The SSH key fingerprint, to find among the account's keys.
  #[must_use]
  pub const fn kid(&self) -> &SshFingerprint {
    &self.kid
  }

  /// The `sub` the token claims, **unverified**: only for looking up the [`SshAccount`].
  #[must_use]
  pub const fn claimed_subject(&self) -> Subject {
    self.token.claims().sub
  }

  /// Verifies a token presented under `Bearer` against the account its `sub` names (steps 3
  /// to 6).
  ///
  /// SSH tokens may be reused until they expire and need no `jti` record, so the result is
  /// [`Verified`] directly. A token bound to a client certificate (`cnf.x5t#S256`) needs that
  /// certificate in the [`Context`] (section "mTLS binding profile"). A DPoP-bound token
  /// (`cnf.jkt`) is refused here: it is accepted only under the `DPoP` scheme, through
  /// `SshToken::verify_dpop`.
  ///
  /// # Errors
  ///
  /// Returns the [`VerifyError`] of the first check that fails.
  pub fn verify(self, account: &SshAccount<'_>, context: &Context<'_>) -> Result<Verified<SshClaims>, VerifyError> {
    self.check(account, context)?;
    let (header, claims, _) = self.token.into_parts();
    check_binding(claims.cnf.as_ref(), context, None)?;
    Ok(Verified::new(header, claims))
  }

  /// Steps 3 to 5, shared with the DPoP path: the account, the signature, `aud` and the time
  /// window, with the lifetime the token's binding allows.
  pub(crate) fn check(&self, account: &SshAccount<'_>, context: &Context<'_>) -> Result<(), VerifyError> {
    let claims = self.token.claims();
    account.check_identity(claims.sub, &claims.preferred_username)?;
    account.check_signature(&self.kid, &self.sig, self.token.signing_input().as_bytes())?;
    context.check_audience(&claims.aud)?;
    context.check_time(claims.iat, claims.exp, claims.max_lifetime())
  }
}

impl core::fmt::Debug for SshToken<'_> {
  /// Shows only the `kid`: nothing else is verified.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("SshToken")
      .field("kid", &self.kid)
      .finish_non_exhaustive()
  }
}
