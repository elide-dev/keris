//! The one verification error, and the challenge it maps to (sections "Failure handling" and
//! "Transport").

/// Why a token was rejected.
///
/// The variants follow the specification's rejection reasons, for logs and metrics. They are
/// **not** for the peer: "Responses MUST NOT reveal which check failed" (section "Failure
/// handling"). Answer the peer with [`VerifyError::challenge`] only. No variant carries token
/// content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VerifyError {
  /// The token is not well formed: framing, base64url, header or claims.
  #[error("token is malformed")]
  Malformed,
  /// The token exceeds the size limit of its type.
  #[error("token is too large")]
  TooLarge,
  /// The `Authorization` scheme and the token's `typ` do not go together, or the token is not of
  /// the type this path verifies.
  #[error("token type does not match the scheme or path")]
  TypeMismatch,
  /// `alg` is not allowed here, is not implemented by this build, or is not the algorithm pinned
  /// for the key.
  #[error("algorithm not accepted")]
  Algorithm,
  /// The key is not the one `kid` names, or is unknown, expired or revoked.
  #[error("key unknown, expired or revoked")]
  UnknownKey,
  /// A signature does not verify. For a composite, either part failing is enough.
  #[error("signature does not verify")]
  Signature,
  /// `sub` is not the subject the key is enrolled to.
  #[error("subject does not match the key")]
  Subject,
  /// `aud` is not exactly this service's identifier.
  #[error("audience does not match")]
  Audience,
  /// `iat` or `exp` is outside the clock-skew window, or the lifetime is too long.
  #[error("token is expired, not yet valid, or too long-lived")]
  Time,
  /// The `jti` was seen before.
  #[error("token was already used")]
  Replay,
  /// The token carries a binding (`cnf`) that this path does not verify, or that does not hold.
  #[error("binding does not hold")]
  Binding,
  /// The token does not match the request: method, URI, query string or body digest.
  #[error("token does not match the request")]
  Request,
}

/// The HTTP answer to a rejected request (RFC 6750 section 3, RFC 9110 section 11.6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge {
  /// The status code.
  pub status: u16,
  /// The `error` parameter of the `WWW-Authenticate` challenge, under the scheme the request
  /// used.
  pub error: &'static str,
}

impl VerifyError {
  /// The challenge to answer the peer with.
  ///
  /// Every rejection of a `Bearer` credential is `401` with `error="invalid_token"`, so the
  /// peer cannot tell which check failed. A `403` is the caller's to send, after its own
  /// authorization decision on a verified token.
  #[must_use]
  pub const fn challenge(self) -> Challenge {
    Challenge {
      status: 401,
      error: "invalid_token",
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
  fn every_bearer_failure_looks_the_same() {
    for error in [
      VerifyError::Malformed,
      VerifyError::TooLarge,
      VerifyError::TypeMismatch,
      VerifyError::Algorithm,
      VerifyError::UnknownKey,
      VerifyError::Signature,
      VerifyError::Subject,
      VerifyError::Audience,
      VerifyError::Time,
      VerifyError::Replay,
      VerifyError::Binding,
      VerifyError::Request,
    ] {
      assert_eq!(
        error.challenge(),
        Challenge {
          status: 401,
          error: "invalid_token"
        }
      );
    }
  }
}
