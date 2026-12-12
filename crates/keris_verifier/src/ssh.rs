//! The SSH token (section "SSH token", tier 1): a JWT signed with SSHSIG by one of the account's
//! SSH keys on GitHub.

use keris_core::claims::{Claims, SshClaims, Subject};
use keris_core::{SshFingerprint, SshPublicKey, SshSig, SshsigError, Unverified};

use crate::context::Context;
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
  token: Unverified<'a, SshClaims>,
  sig: SshSig,
  kid: SshFingerprint,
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
  pub fn parse(token: &'a str) -> Result<Self, VerifyError> {
    let token = decode::<SshClaims>(crate::framed(token)?)?;
    let keris_core::Kid::Ssh(kid) = token.header().kid() else {
      return Err(VerifyError::Malformed);
    };
    let kid = *kid;
    let sig = parse_sshsig(&token)?;
    Ok(Self { token, sig, kid })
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

  /// Verifies the token against the account its `sub` names (steps 3 to 6).
  ///
  /// SSH tokens may be reused until they expire and need no `jti` record, so the result is
  /// [`Verified`] directly. A token that carries `cnf` is refused: it is bound, and its binding
  /// is not checked on this path.
  ///
  /// # Errors
  ///
  /// Returns the [`VerifyError`] of the first check that fails.
  pub fn verify(self, account: &SshAccount<'_>, context: &Context<'_>) -> Result<Verified<SshClaims>, VerifyError> {
    let claims = self.token.claims();
    account.check_identity(claims.sub, &claims.preferred_username)?;
    account.check_signature(&self.kid, &self.sig, self.token.signing_input().as_bytes())?;
    let (header, claims, _) = self.token.into_parts();
    context.check_audience(&claims.aud)?;
    context.check_time(claims.iat, claims.exp, claims.max_lifetime())?;
    if claims.cnf.is_some() {
      return Err(VerifyError::Binding);
    }
    Ok(Verified::new(header, claims))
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
