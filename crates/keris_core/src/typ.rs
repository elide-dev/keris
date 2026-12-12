//! The `typ` header values of the token specification, section 3.

use core::fmt;
use core::str::FromStr;

use crate::framing::{MAX_ENROLLMENT_BYTES, MAX_TOKEN_BYTES};

/// The kind of a token or proof, as named by its `typ` header.
///
/// Every token has its own `typ`, so none can be accepted as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TokenType {
  /// SSH token, tier 1, or tier 2 when bound.
  Ssh,
  /// Enrollment statement.
  Enrollment,
  /// Device token, tier 3.
  Device,
  /// Sudo token, tier 4.
  Sudo,
  /// DPoP proof (RFC 9449).
  DpopProof,
  /// Encrypted payload carried in the `epy` claim.
  EncryptedPayload,
  /// Issuer-signed access token (RFC 9068).
  AccessToken,
}

impl TokenType {
  /// Every token type, in specification order.
  pub const ALL: [Self; 7] = [
    Self::Ssh,
    Self::Enrollment,
    Self::Device,
    Self::Sudo,
    Self::DpopProof,
    Self::EncryptedPayload,
    Self::AccessToken,
  ];

  /// The largest token of this type a server may parse, in bytes: [`MAX_ENROLLMENT_BYTES`] for
  /// an enrollment statement, which travels in a request body, and [`MAX_TOKEN_BYTES`] for
  /// every other type (specification section 3, Transport).
  #[must_use]
  pub const fn max_bytes(self) -> usize {
    match self {
      Self::Enrollment => MAX_ENROLLMENT_BYTES,
      _ => MAX_TOKEN_BYTES,
    }
  }

  /// The exact `typ` header value.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Ssh => "vnd.elide.cloud#ssh+jwt",
      Self::Enrollment => "vnd.elide.cloud#enroll+jwt",
      Self::Device => "vnd.elide.cloud+jwt",
      Self::Sudo => "vnd.elide.cloud#sudo+jwt",
      Self::DpopProof => "dpop+jwt",
      Self::EncryptedPayload => "vnd.elide.cloud#epy+jwt",
      Self::AccessToken => "at+jwt",
    }
  }
}

impl fmt::Display for TokenType {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}

/// A `typ` value this specification does not define.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown token type")]
pub struct UnknownTokenType;

impl FromStr for TokenType {
  type Err = UnknownTokenType;

  /// Matches the value exactly: no case folding, no trimming, no media-type parameters.
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    Self::ALL.into_iter().find(|t| t.as_str() == s).ok_or(UnknownTokenType)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn every_type_round_trips() {
    for t in TokenType::ALL {
      assert_eq!(t.as_str().parse::<TokenType>(), Ok(t));
      assert_eq!(t.to_string(), t.as_str());
    }
  }

  #[test]
  fn near_misses_are_rejected() {
    for s in [
      "",
      "JWT",
      "at+JWT",
      " at+jwt",
      "vnd.elide.cloud",
      "vnd.elide.cloud+jwt;v=1",
    ] {
      assert_eq!(s.parse::<TokenType>(), Err(UnknownTokenType));
    }
  }
}
