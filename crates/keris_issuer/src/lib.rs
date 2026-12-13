//! Server-side issuance for Elide Cloud.
//!
//! This crate carries out the steps of the
//! [token specification](https://elide-dev.github.io/keris/)
//! that end with the server granting something:
//!
//! - [`enrollment`]: accepting an enrollment statement, producing the record the pin store must
//!   hold and, once the caller has written it, the enrollment response (sections "Enrollment
//!   flow", "Enrollment rules", "Enrollment response" and "Device secret").
//! - [`exchange`]: exchanging a sudo token for a single-use access token bound to the
//!   enrollment's device key, signed by the issuer key (section "Token exchange profile").
//! - [`UnsignedKeySet`]: publishing the server key set signed by the offline roots, as the signed
//!   document, the plain JWK Set and the DNS CERT record, and [`ServerMetadata`], the RFC 8414
//!   document at [`METADATA_PATH`] that points to them (section "Server key publication
//!   profile").
//!
//! It builds on `keris_verifier`, because every issuance starts by verifying what the client
//! presented. Like the rest of Keris it is synchronous and performs no I/O: the pin store, the
//! `jti` record, the clock and every random byte are supplied by the caller, and the types are
//! ordered so that nothing is handed back before the caller has recorded what it must.
//!
//! Signing keys are reached through [`IssuerSigner`] and [`RootSigner`], or two-step through the
//! signing inputs. The `software-signer` feature adds keys held in process memory
//! ([`software`]), which are legitimate for a server, unlike a client's device keys.

pub mod enrollment;
mod error;
pub mod exchange;
mod keyset;
mod signer;
#[cfg(feature = "software-signer")]
pub mod software;

use keris_core::TokenType;
pub use keris_core::{METADATA_PATH, ServerMetadata};
pub use keris_verifier::{Compact, FramingError, GitHubAccount};

pub use enrollment::{
  AcceptedEnrollment, CurrentEnrollment, EnrollmentRequest, FirstEnrollment, NewDeviceSecret, PendingEnrollment,
  PinRecord, Renewal, StagedEnrollment,
};
pub use error::{IssueError, SignerError};
pub use exchange::{
  ExchangeEnrollment, ExchangeRequest, Grant, GrantedExchange, IssuedExchange, PendingExchange, TokenEndpointError,
  UnsignedAccessToken, VerifiedExchange, token_endpoint_error,
};
pub use keyset::{PublishedKeySet, RootSigningRequest, UnsignedKeySet};
pub use signer::{IssuerSigner, RootSigner, SIGNING_RANDOMNESS_LEN, SigningRandomness};

/// A request an issuer answers, named by the token that opens it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Request {
  /// An enrollment statement: verify it and pin the device and sudo keys it names.
  Enrollment,
  /// A sudo token presented for exchange: verify it and issue a single-use access token.
  TokenExchange,
}

impl Request {
  /// The request a token of this type opens, if an issuer answers that type at all.
  #[must_use]
  pub const fn for_token(typ: TokenType) -> Option<Self> {
    match typ {
      TokenType::Enrollment => Some(Self::Enrollment),
      TokenType::Sudo => Some(Self::TokenExchange),
      _ => None,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn only_enrollment_and_sudo_tokens_open_a_request() {
    assert_eq!(Request::for_token(TokenType::Enrollment), Some(Request::Enrollment));
    assert_eq!(Request::for_token(TokenType::Sudo), Some(Request::TokenExchange));
    for typ in [
      TokenType::Ssh,
      TokenType::Device,
      TokenType::DpopProof,
      TokenType::EncryptedPayload,
      TokenType::AccessToken,
    ] {
      assert_eq!(Request::for_token(typ), None);
    }
  }
}
