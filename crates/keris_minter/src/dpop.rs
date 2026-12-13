//! DPoP proofs (section "DPoP proof"; RFC 9449 section 4.2).

use keris_core::claims::DpopProofClaims;
use keris_core::{DpopHeader, EcPublicJwk, ath};

use crate::common::encode;
use crate::{DpopJti, MintError, UnsignedDpopProof};

/// Builds a DPoP proof for one request, presented with a DPoP-bound SSH token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpopProofBuilder {
  jwk: EcPublicJwk,
  claims: DpopProofClaims,
}

impl DpopProofBuilder {
  /// Starts a proof by the delegated key `jwk` for the request `htm` on `htu`, made at `iat`,
  /// with `ath` computed from `presented_token`, the SSH token sent in `Authorization`.
  #[must_use]
  pub fn new(
    jwk: EcPublicJwk,
    jti: DpopJti,
    htm: impl Into<String>,
    htu: impl Into<String>,
    iat: u64,
    presented_token: &str,
  ) -> Self {
    Self {
      jwk,
      claims: DpopProofClaims {
        jti: jti.as_str().to_owned(),
        htm: htm.into(),
        htu: htu.into(),
        iat,
        ath: ath(presented_token),
        nonce: None,
      },
    }
  }

  /// Adds the nonce the server sent in `DPoP-Nonce`.
  #[must_use]
  pub fn nonce(mut self, nonce: impl Into<String>) -> Self {
    self.claims.nonce = Some(nonce.into());
    self
  }

  /// Builds the unsigned proof.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Header`] when the key is not a P-256 key, and [`MintError::Claims`]
  /// for an invalid method, a `htu` with a query or fragment, or an empty nonce.
  pub fn build(self) -> Result<UnsignedDpopProof, MintError> {
    let header = DpopHeader::new(self.jwk.clone())?;
    Ok(UnsignedDpopProof::new(self.jwk, encode(&header, &self.claims)?))
  }
}
