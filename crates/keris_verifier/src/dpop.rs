//! The DPoP binding profile (section "DPoP binding profile", tier 2): an SSH token bound to a
//! delegated P-256 key by `cnf.jkt`, presented under the `DPoP` scheme with a proof by that key
//! (RFC 9449).

use keris_core::claims::{Confirmation, DPOP_PROOF_MAX_AGE, DpopProofClaims, SshClaims};
use keris_core::{TokenType, Unverified, ath, decode_unverified};

use crate::context::{Context, HttpRequest};
use crate::state::{ReplayKey, Verified};
use crate::{SshAccount, SshToken, VerifyError, composite};

/// A DPoP proof whose header and claims parsed (RFC 9449 section 4.3, items 1 to 5 and 7).
/// **Nothing in it is verified.**
pub struct DpopProof<'a> {
  token: Unverified<'a, DpopProofClaims>,
}

impl<'a> DpopProof<'a> {
  /// Parses the request's `DPoP` header field, given every value the request carried for it:
  /// there must be exactly one (item 1), holding one well-formed JWT (item 2) with every
  /// required claim, `ath` included (item 3), `typ` `dpop+jwt` (item 4), `alg` `ES256` (item
  /// 5), and a public `jwk` on P-256 (item 7).
  ///
  /// # Errors
  ///
  /// Returns [`VerifyError::DpopProof`].
  pub fn parse(field_values: &[&'a str]) -> Result<Self, VerifyError> {
    let [value] = field_values else {
      return Err(VerifyError::DpopProof);
    };
    let compact = crate::framed(value).map_err(|_| VerifyError::DpopProof)?;
    let token = decode_unverified::<DpopProofClaims>(&compact).map_err(|_| VerifyError::DpopProof)?;
    Ok(Self { token })
  }
}

impl core::fmt::Debug for DpopProof<'_> {
  /// Shows nothing: nothing is verified.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("DpopProof").finish_non_exhaustive()
  }
}

/// A DPoP-bound SSH token that verified with its proof.
///
/// The proof's `jti` may be recorded, which the specification recommends but does not require
/// (section "DPoP binding profile, Verification"): record [`DpopVerified::proof_replay_key`]
/// and finish with [`DpopVerified::proof_consumed`], or skip the record with
/// [`DpopVerified::into_token`].
#[must_use = "the token is read through `into_token` or `proof_consumed`"]
pub struct DpopVerified {
  token: Verified<SshClaims>,
  proof_jti: String,
  record_until: u64,
}

impl DpopVerified {
  /// What to record for the proof: its `jti`, until its `iat` falls out of the acceptance
  /// window.
  #[must_use]
  pub fn proof_replay_key(&self) -> ReplayKey<'_> {
    ReplayKey {
      typ: TokenType::DpopProof,
      jti: &self.proof_jti,
      record_until: self.record_until,
    }
  }

  /// Finishes with the outcome of the caller's insert-if-absent of
  /// [`DpopVerified::proof_replay_key`]: `true` when the `jti` was not recorded before.
  ///
  /// # Errors
  ///
  /// Returns [`VerifyError::DpopProof`] when `was_fresh` is `false`.
  pub fn proof_consumed(self, was_fresh: bool) -> Result<Verified<SshClaims>, VerifyError> {
    if was_fresh {
      Ok(self.token)
    } else {
      Err(VerifyError::DpopProof)
    }
  }

  /// The verified token, without a record of the proof's `jti`.
  #[must_use]
  pub fn into_token(self) -> Verified<SshClaims> {
    self.token
  }
}

impl core::fmt::Debug for DpopVerified {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("DpopVerified")
      .field("token", &self.token)
      .field("proof_replay_key", &self.proof_replay_key())
      .finish()
  }
}

impl SshToken<'_> {
  /// Verifies a token presented under the `DPoP` scheme with its `proof`, for `request`
  /// (section "DPoP binding profile, Verification"):
  ///
  /// 1. Steps 3 to 5 of section "SSH token, Verification", with the 24-hour lifetime of a
  ///    bound token. The token must carry `cnf.jkt` ([`VerifyError::Binding`]).
  /// 2. The proof, as RFC 9449 section 4.3 lists it: the `ES256` signature by its `jwk` (item
  ///    6); `htm` equal to the request method (item 8); `htu` equal to the request's target URI
  ///    without its query and fragment, byte for byte (item 9); the nonce (item 10); `iat`
  ///    within 60 seconds of the clock (item 11); and `ath` equal to the hash of this token
  ///    (item 12). Each failure is [`VerifyError::DpopProof`], except the nonce.
  /// 3. The thumbprint of the proof's `jwk` must equal `cnf.jkt` ([`VerifyError::Binding`]).
  ///
  /// `nonces` are the `DPoP-Nonce` values the server accepts now. When it is empty, no nonce is
  /// required and a proof's nonce is ignored; otherwise a proof without one of them fails with
  /// [`VerifyError::DpopNonce`].
  ///
  /// # Errors
  ///
  /// Returns the [`VerifyError`] of the first check that fails.
  pub fn verify_dpop(
    self,
    account: &SshAccount<'_>,
    context: &Context<'_>,
    proof: &DpopProof<'_>,
    request: &HttpRequest<'_>,
    nonces: &[&str],
  ) -> Result<DpopVerified, VerifyError> {
    self.check(account, context)?;
    let Some(Confirmation::Jkt(jkt)) = self.token.claims().cnf else {
      return Err(VerifyError::Binding);
    };

    let jwk = proof.token.header().jwk();
    let claims = proof.token.claims();
    if !composite::es256(jwk, proof.token.signing_input().as_bytes(), proof.token.signature()) {
      return Err(VerifyError::DpopProof);
    }
    if claims.htm != request.method || claims.htu != without_query(request.target_uri) {
      return Err(VerifyError::DpopProof);
    }
    if !nonces.is_empty() && !claims.nonce.as_deref().is_some_and(|nonce| nonces.contains(&nonce)) {
      return Err(VerifyError::DpopNonce);
    }
    if claims.iat.abs_diff(context.now()) > DPOP_PROOF_MAX_AGE {
      return Err(VerifyError::DpopProof);
    }
    if claims.ath != ath(self.raw) {
      return Err(VerifyError::DpopProof);
    }
    if jwk.thumbprint() != jkt {
      return Err(VerifyError::Binding);
    }

    let (proof_jti, record_until) = (claims.jti.clone(), claims.iat.saturating_add(DPOP_PROOF_MAX_AGE));
    let (header, token_claims, _) = self.token.into_parts();
    Ok(DpopVerified {
      token: Verified::new(header, token_claims),
      proof_jti,
      record_until,
    })
  }
}

/// The target URI without its query and fragment, as `htu` holds it (RFC 9449 section 4.2).
fn without_query(target_uri: &str) -> &str {
  target_uri
    .split_once(['?', '#'])
    .map_or(target_uri, |(before, _)| before)
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn htu_leaves_out_the_query_and_fragment() {
    for (uri, htu) in [
      ("https://api.elide.cloud/v1/a", "https://api.elide.cloud/v1/a"),
      ("https://api.elide.cloud/v1/a?b=1", "https://api.elide.cloud/v1/a"),
      ("https://api.elide.cloud/v1/a#c", "https://api.elide.cloud/v1/a"),
      ("https://api.elide.cloud/v1/a?b=1#c", "https://api.elide.cloud/v1/a"),
      ("https://api.elide.cloud/v1/a#c?b=1", "https://api.elide.cloud/v1/a"),
    ] {
      assert_eq!(without_query(uri), htu, "{uri}");
    }
  }

  #[test]
  fn exactly_one_dpop_field_is_required() {
    assert_eq!(DpopProof::parse(&[]).err(), Some(VerifyError::DpopProof));
    assert_eq!(
      DpopProof::parse(&["a.b.c", "a.b.c"]).err(),
      Some(VerifyError::DpopProof)
    );
    assert_eq!(DpopProof::parse(&["a.b"]).err(), Some(VerifyError::DpopProof));
  }
}
