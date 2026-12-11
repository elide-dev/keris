//! Server-side issuance for Elide Cloud.
//!
//! This crate carries out the steps of the
//! [token specification](https://github.com/elide-dev/keris/blob/main/spec/token-spec.md)
//! that end with the server granting something: accepting an enrollment statement and pinning
//! its keys (section 4), and exchanging a sudo token for an issuer-signed access token
//! (section 13). It builds on `keris_verifier`, because every issuance starts by verifying
//! what the client presented, and it performs no I/O: the pin store, the `jti` record and the
//! clock are supplied by the caller.
//!
//! Issuance is not implemented yet. [`Request`] names the requests an issuer will answer.

use keris_core::TokenType;
pub use keris_verifier::{Compact, FramingError};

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
