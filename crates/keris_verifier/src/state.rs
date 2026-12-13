//! The typestates a token moves through after its signature checks: [`Unconsumed`] until the
//! caller has recorded its `jti`, then [`Verified`].

use core::fmt;

use keris_core::TokenType;
use keris_core::claims::{Claims, MAX_CLOCK_SKEW};

use crate::VerifyError;

/// What a single-use token asks the caller to record: its `jti`, until `record_until`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReplayKey<'a> {
  /// The token type, to keep records of different types apart if the caller wants to.
  pub typ: TokenType,
  /// The token's `jti`.
  pub jti: &'a str,
  /// Until when the record must be kept, in seconds since the epoch: `exp` plus the clock skew a
  /// verifier allows, since the token is accepted until then.
  pub record_until: u64,
}

/// A token that passed every check except the single-use check.
///
/// Its claims cannot be read. Record [`Unconsumed::replay_key`] with an insert-if-absent
/// operation, then pass whether the `jti` was fresh to [`Unconsumed::consumed`].
#[must_use = "a token is verified only once its jti has been recorded with `consumed`"]
pub struct Unconsumed<C: Claims> {
  token: Verified<C>,
  jti: String,
  record_until: u64,
  reusable: bool,
}

impl<C: Claims> Unconsumed<C> {
  pub(crate) fn new(header: C::Header, claims: C, jti: &str, exp: u64) -> Self {
    Self {
      token: Verified { header, claims },
      jti: jti.to_owned(),
      record_until: exp.saturating_add(MAX_CLOCK_SKEW),
      reusable: false,
    }
  }

  /// Marks a token that may be reused until it expires: a device token whose certificate
  /// binding was verified (step 10 of section "Device token, Verification").
  pub(crate) const fn mark_reusable(mut self) -> Self {
    self.reusable = true;
    self
  }

  /// The claims, for checks that belong to the same verification, such as an enrollment
  /// statement's possession proof. Not for the caller: it reads them from [`Verified`].
  pub(crate) const fn pending_claims(&self) -> &C {
    &self.token.claims
  }

  /// What to record.
  #[must_use]
  pub fn replay_key(&self) -> ReplayKey<'_> {
    ReplayKey {
      typ: C::TOKEN_TYPE,
      jti: &self.jti,
      record_until: self.record_until,
    }
  }

  /// Finishes verification without a `jti` record, for a token the specification lets the
  /// client reuse: a device token bound to the connection's client certificate (section "mTLS
  /// binding profile"). Any other token is handed back, to be recorded.
  ///
  /// # Errors
  ///
  /// Returns `self` when the token must be recorded with [`Unconsumed::consumed`].
  pub fn into_reusable(self) -> Result<Verified<C>, Self> {
    if self.reusable { Ok(self.token) } else { Err(self) }
  }

  /// Finishes verification with the outcome of the caller's insert-if-absent of
  /// [`Unconsumed::replay_key`]: `true` when the `jti` was not recorded before.
  ///
  /// # Errors
  ///
  /// Returns [`VerifyError::Replay`] when `was_fresh` is `false`.
  pub fn consumed(self, was_fresh: bool) -> Result<Verified<C>, VerifyError> {
    if was_fresh {
      Ok(self.token)
    } else {
      Err(VerifyError::Replay)
    }
  }
}

/// A token that passed every check the specification requires of a verifier. Only the
/// authorization decision is left to the caller.
pub struct Verified<C: Claims> {
  header: C::Header,
  claims: C,
}

impl<C: Claims> Verified<C> {
  /// A token that needs no single-use check, such as an SSH token.
  #[cfg(feature = "ssh")]
  pub(crate) const fn new(header: C::Header, claims: C) -> Self {
    Self { header, claims }
  }

  /// The verified protected header.
  #[must_use]
  pub const fn header(&self) -> &C::Header {
    &self.header
  }

  /// The verified claims.
  #[must_use]
  pub const fn claims(&self) -> &C {
    &self.claims
  }

  /// The verified header and claims, by value.
  #[must_use]
  pub fn into_parts(self) -> (C::Header, C) {
    (self.header, self.claims)
  }
}

#[cfg(feature = "epy")]
impl Verified<keris_core::claims::DeviceClaims> {
  /// The values the token's `epy` must be bound to, for [`crate::SealedPayload::open`]. `None`
  /// when the `kid` is not a composite key ID, which a verified device token never has.
  #[must_use]
  pub fn outer_token(&self) -> Option<crate::OuterToken<'_>> {
    let keris_core::Kid::Composite(kid) = self.header.kid() else {
      return None;
    };
    Some(crate::OuterToken {
      sub: &self.claims.sub,
      jti: &self.claims.jti,
      kid,
    })
  }
}

impl<C: Claims> fmt::Debug for Unconsumed<C> {
  /// Shows only the replay key: the claims are not readable yet.
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Unconsumed")
      .field("replay_key", &self.replay_key())
      .field("reusable", &self.reusable)
      .finish_non_exhaustive()
  }
}

impl<C> fmt::Debug for Verified<C>
where
  C: Claims + fmt::Debug,
  C::Header: fmt::Debug,
{
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Verified")
      .field("header", &self.header)
      .field("claims", &self.claims)
      .finish()
  }
}

impl<C> Clone for Verified<C>
where
  C: Claims + Clone,
  C::Header: Clone,
{
  fn clone(&self) -> Self {
    Self {
      header: self.header.clone(),
      claims: self.claims.clone(),
    }
  }
}
