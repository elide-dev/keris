//! Verification of Elide Cloud tokens.
//!
//! This crate is the server side of the
//! [token specification](https://elide-dev.github.io/keris/).
//! It never signs and never depends on `keris_minter`, so a gateway can link it without
//! carrying any minting code. It performs no I/O, reads no clock and draws no randomness: the
//! caller supplies the time, its own identifier, the request, and the results of its pin store
//! and `jti` record lookups.
//!
//! Verification is in two steps, so key and replay lookups can be asynchronous on the caller's
//! side:
//!
//! 1. Parse: [`DeviceToken::parse`], [`SudoToken::parse`], [`EnrollmentStatement::parse`] or
//!    `SshToken::parse` checks size, framing, `typ`, `alg` and structure, and exposes only what
//!    the caller needs to look the key up.
//! 2. Verify with the [`PinnedKey`] (or, for SSH signatures, the `SshAccount`), a [`Context`]
//!    and, for a sudo token, the [`HttpRequest`]. For single-use tokens the result is
//!    [`Unconsumed`]: it hands out only the [`ReplayKey`] to record, and
//!    [`Unconsumed::consumed`] turns it into a [`Verified`] token once the caller reports that
//!    the `jti` was fresh. Claims are readable only from [`Verified`]. An SSH token needs no
//!    `jti` record and verifies to [`Verified`] directly.
//!
//! Bindings (section "mTLS binding profile" and "DPoP binding profile"): a token bound to a TLS
//! client certificate verifies only with that [`ClientCertificate`] in the [`Context`], and a
//! certificate-bound device token may be reused ([`Unconsumed::into_reusable`]). A DPoP-bound
//! SSH token verifies only under the `DPoP` scheme, with its `DpopProof`, through
//! `SshToken::verify_dpop`.
//!
//! An access token (feature `access`, section "Token exchange profile") takes one more step,
//! because two keys are looked up: `AccessToken::parse` names the issuer key,
//! `AccessToken::verify` checks it against a `VerifiedKeySet` and names the device key, and
//! `IssuedAccessToken::verify_request` checks the request's HTTP message signature by that
//! pinned key before handing out [`Unconsumed`].
//!
//! Every failure is a [`VerifyError`], for logs; answer the peer with
//! [`VerifyError::challenge`] only.
//!
//! # Features
//!
//! - `ssh`: SSH tokens (tier 1), DPoP-bound SSH tokens (tier 2) and SSH-signed enrollment
//!   statements, with every SSH key type the specification allows (`SshToken`, `SshAccount`,
//!   `DpopProof`, `EnrollmentStatement::verify_ssh`).
//!   Renewals signed by the device key need no feature.
//! - `es384`: the `ES384+ML-DSA-87` composite (Extended level).
//! - `aws-lc`: ML-DSA-87 verification through AWS-LC instead of the pure-Rust `ml-dsa` crate,
//!   on targets that can build it; see [`MlDsaBackend`]. Building AWS-LC needs a C compiler and,
//!   on Windows x86-64, NASM on `PATH`.
//! - `epy`: opening the encrypted `epy` claim of a verified device token (`SealedPayload`).
//! - `key-set` (implies `es384`): the signed server key set, verified against the root keys the
//!   caller ships (`KeySetDocument`, `RootKeys`, `VerifiedKeySet`).
//! - `access` (implies `key-set`): access tokens of the token exchange profile, with the HTTP
//!   message signature each request must carry (`AccessToken`, `IssuedAccessToken`,
//!   `SignedRequest`).

#[cfg(feature = "access")]
mod access;
mod composite;
mod context;
#[cfg(feature = "ssh")]
mod dpop;
mod enrollment;
mod error;
#[cfg(feature = "key-set")]
mod keyset;
mod ml_dsa;
mod mtls;
#[cfg(feature = "es384")]
pub mod piv;
#[cfg(feature = "ssh")]
mod ssh;
#[cfg(feature = "ssh")]
mod sshsig;
mod state;
mod token;

#[cfg(feature = "epy")]
mod epy;
#[cfg(feature = "epy")]
mod hpke1;

#[cfg(feature = "access")]
pub use access::{AccessToken, IssuedAccessToken, SignedRequest};
pub use context::{Context, GitHubAccount, HttpRequest, PinnedKey};
#[cfg(feature = "ssh")]
pub use dpop::{DpopProof, DpopVerified};
pub use enrollment::{EnrollmentSigner, EnrollmentStatement};
#[cfg(feature = "epy")]
pub use epy::{EpyOpenError, OuterToken, PskEntry, SealedPayload, ServerDecryptionKey};
pub use error::{Challenge, Scheme, VerifyError};
pub use keris_core::{Compact, DeviceSecret, FramingError, MAX_TOKEN_BYTES, TokenType};
#[cfg(feature = "key-set")]
pub use keyset::{KeySetDocument, KeySetError, RootKeys, VerifiedKeySet};
pub use ml_dsa::MlDsaBackend;
pub use mtls::{CertificateError, ClientCertificate, MAX_CERTIFICATE_BYTES};
#[cfg(feature = "ssh")]
pub use ssh::{SshAccount, SshToken};
pub use state::{ReplayKey, Unconsumed, Verified};
pub use token::{CompositeToken, DeviceToken, SudoToken};

/// Checks a presented token's size and framing, before any parsing or cryptography: the first
/// step of every verification path.
///
/// A token that passes is **not** verified: nothing about its signature or claims has been
/// checked.
///
/// # Errors
///
/// Returns a [`FramingError`] for a token over [`MAX_TOKEN_BYTES`] or that is not a compact JWS.
pub fn frame(token: &str) -> Result<Compact<'_>, FramingError> {
  Compact::split(token)
}

/// [`frame`], with the error as a [`VerifyError`].
pub(crate) fn framed(token: &str) -> Result<Compact<'_>, VerifyError> {
  frame(token).map_err(|error| match error {
    FramingError::TooLarge => VerifyError::TooLarge,
    _ => VerifyError::Malformed,
  })
}

/// The token type a request's credential must be verified as, from its `Authorization` scheme
/// and the token's `typ` together (section "Tiers"). The scheme is compared without regard to
/// case (RFC 9110 section 11.1).
///
/// `Bearer` carries SSH, device, sudo and access tokens; `DPoP` carries only an SSH token. Any
/// other pairing, and any other scheme, is refused.
///
/// # Errors
///
/// Returns [`VerifyError::TypeMismatch`] for a scheme and `typ` that do not go together, and
/// [`VerifyError::TooLarge`] or [`VerifyError::Malformed`] when the token is not a compact JWS
/// of acceptable size with a readable `typ`.
pub fn classify(scheme: &str, token: &str) -> Result<TokenType, VerifyError> {
  let typ = keris_core::peek_type(&framed(token)?).map_err(|_| VerifyError::Malformed)?;
  let allowed = match Scheme::parse(scheme) {
    Some(Scheme::Bearer) => matches!(
      typ,
      TokenType::Ssh | TokenType::Device | TokenType::Sudo | TokenType::AccessToken
    ),
    Some(Scheme::Dpop) => typ == TokenType::Ssh,
    None => false,
  };
  if allowed {
    Ok(typ)
  } else {
    Err(VerifyError::TypeMismatch)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn frames_a_compact_token() {
    assert_eq!(frame("a.b.c").unwrap().signature(), "c");
    assert_eq!(frame("a.b"), Err(FramingError::SegmentCount));
    assert_eq!(framed("a.b"), Err(VerifyError::Malformed));
    assert_eq!(framed(&"a".repeat(MAX_TOKEN_BYTES + 1)), Err(VerifyError::TooLarge));
  }
}
