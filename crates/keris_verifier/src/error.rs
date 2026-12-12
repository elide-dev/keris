//! The one verification error, and the challenge it maps to (sections "Failure handling" and
//! "Transport"; RFC 6750 section 3 and RFC 9449 section 7.1).

/// Why a token was rejected.
///
/// The variants follow the specification's rejection reasons, for logs and metrics. They are
/// **not** for the peer: "Responses MUST NOT reveal which check failed" (section "Failure
/// handling"). Answer the peer with [`VerifyError::challenge`] only, which tells it no more
/// than its scheme's registered error codes must. No variant carries token content.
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
  /// `iss` is not exactly the expected issuer.
  #[error("issuer does not match")]
  Issuer,
  /// `aud` is not exactly this service's identifier.
  #[error("audience does not match")]
  Audience,
  /// `iat` or `exp` is outside the clock-skew window, or the lifetime is too long.
  #[error("token is expired, not yet valid, or too long-lived")]
  Time,
  /// The `jti` was seen before.
  #[error("token was already used")]
  Replay,
  /// The token's binding (`cnf`) does not hold: no client certificate or another one, a key
  /// other than the pinned one, a DPoP proof by another key, a DPoP-bound token under `Bearer`,
  /// or an unbound token under `DPoP`.
  #[error("binding does not hold")]
  Binding,
  /// The token does not match the request: method, URI, query string or body digest.
  #[error("token does not match the request")]
  Request,
  /// The request's HTTP message signature (RFC 9421) is missing or not valid: no single
  /// signature with this specification's `tag`, malformed `Signature-Input` or `Signature`
  /// fields, missing covered components or parameters, a `created` outside the window, an `alg`
  /// parameter, a missing nonce, or a signature that does not verify.
  #[error("HTTP message signature is not valid")]
  HttpSignature,
  /// The DPoP proof is not valid (RFC 9449 section 4.3): not exactly one `DPoP` field, malformed,
  /// a bad signature, another method or URI, an `iat` outside the window, an `ath` for another
  /// token, or a proof `jti` the caller found already used.
  #[error("DPoP proof is not valid")]
  DpopProof,
  /// The DPoP proof carries no nonce, or not one the server currently accepts (RFC 9449
  /// section 9). Answer with a fresh `DPoP-Nonce` header.
  #[error("DPoP nonce missing or stale")]
  DpopNonce,
}

/// An HTTP authentication scheme this specification uses (section "Transport").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scheme {
  /// `Bearer` (RFC 6750): every token except a DPoP-bound SSH token.
  Bearer,
  /// `DPoP` (RFC 9449): a DPoP-bound SSH token with its proof (section "DPoP binding profile").
  Dpop,
}

impl Scheme {
  /// The scheme an `Authorization` field names, compared without regard to case (RFC 9110
  /// section 11.1). `None` for any other scheme.
  #[must_use]
  pub fn parse(name: &str) -> Option<Self> {
    if name.eq_ignore_ascii_case("Bearer") {
      Some(Self::Bearer)
    } else if name.eq_ignore_ascii_case("DPoP") {
      Some(Self::Dpop)
    } else {
      None
    }
  }

  /// The scheme's registered name.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Bearer => "Bearer",
      Self::Dpop => "DPoP",
    }
  }
}

/// The HTTP answer to a rejected request (RFC 6750 section 3, RFC 9449 section 7.1, RFC 9110
/// section 11.6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge {
  /// The status code.
  pub status: u16,
  /// The scheme of the `WWW-Authenticate` challenge: the one the request used.
  pub scheme: Scheme,
  /// The `error` parameter of the challenge.
  pub error: &'static str,
}

impl Challenge {
  /// The `WWW-Authenticate` field value, such as `Bearer error="invalid_token"`. A `DPoP`
  /// challenge also names the one accepted algorithm, `algs="ES256"`. With
  /// `error="use_dpop_nonce"`, send a fresh nonce in `DPoP-Nonce` beside it.
  #[must_use]
  pub fn www_authenticate(&self) -> String {
    match self.scheme {
      Scheme::Bearer => format!("Bearer error=\"{}\"", self.error),
      Scheme::Dpop => format!("DPoP error=\"{}\", algs=\"ES256\"", self.error),
    }
  }
}

impl VerifyError {
  /// The challenge to answer the peer with, under the `scheme` the request used.
  ///
  /// Every rejection is `401` with `error="invalid_token"`, so the peer cannot tell which
  /// check failed, except the two answers RFC 9449 registers for a proof under `DPoP`:
  /// `invalid_dpop_proof` when the proof fails ([`VerifyError::DpopProof`]), and
  /// `use_dpop_nonce` when it lacks the current nonce ([`VerifyError::DpopNonce`]). A `403` is
  /// the caller's to send, after its own authorization decision on a verified token.
  #[must_use]
  pub const fn challenge(self, scheme: Scheme) -> Challenge {
    let error = match (scheme, self) {
      (Scheme::Dpop, Self::DpopProof) => "invalid_dpop_proof",
      (Scheme::Dpop, Self::DpopNonce) => "use_dpop_nonce",
      _ => "invalid_token",
    };
    Challenge {
      status: 401,
      scheme,
      error,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const ALL: [VerifyError; 16] = [
    VerifyError::Malformed,
    VerifyError::TooLarge,
    VerifyError::TypeMismatch,
    VerifyError::Algorithm,
    VerifyError::UnknownKey,
    VerifyError::Signature,
    VerifyError::Subject,
    VerifyError::Issuer,
    VerifyError::Audience,
    VerifyError::Time,
    VerifyError::Replay,
    VerifyError::Binding,
    VerifyError::Request,
    VerifyError::HttpSignature,
    VerifyError::DpopProof,
    VerifyError::DpopNonce,
  ];

  #[test]
  fn every_bearer_failure_looks_the_same() {
    for error in ALL {
      let challenge = error.challenge(Scheme::Bearer);
      assert_eq!(
        challenge,
        Challenge {
          status: 401,
          scheme: Scheme::Bearer,
          error: "invalid_token"
        }
      );
      assert_eq!(challenge.www_authenticate(), r#"Bearer error="invalid_token""#);
    }
  }

  #[test]
  fn dpop_failures_name_only_the_proof_and_the_nonce() {
    for error in ALL {
      let challenge = error.challenge(Scheme::Dpop);
      let expected = match error {
        VerifyError::DpopProof => "invalid_dpop_proof",
        VerifyError::DpopNonce => "use_dpop_nonce",
        _ => "invalid_token",
      };
      assert_eq!(
        (challenge.status, challenge.scheme, challenge.error),
        (401, Scheme::Dpop, expected)
      );
    }
    assert_eq!(
      VerifyError::DpopNonce.challenge(Scheme::Dpop).www_authenticate(),
      r#"DPoP error="use_dpop_nonce", algs="ES256""#
    );
  }

  #[test]
  fn schemes_are_case_insensitive() {
    for (name, scheme) in [
      ("Bearer", Some(Scheme::Bearer)),
      ("bearer", Some(Scheme::Bearer)),
      ("DPoP", Some(Scheme::Dpop)),
      ("dpop", Some(Scheme::Dpop)),
      ("Basic", None),
      ("", None),
    ] {
      assert_eq!(Scheme::parse(name), scheme, "{name}");
      if let Some(scheme) = scheme {
        assert!(scheme.as_str().eq_ignore_ascii_case(name));
      }
    }
  }
}
