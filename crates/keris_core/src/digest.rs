//! `Content-Digest` with `sha-512` (RFC 9530), as a privileged request and the sudo token's
//! `content_digest` claim carry it (section "Sudo token, direct form").
//!
//! The one accepted form is a single dictionary member: `sha-512=:<padded base64>:`. A client
//! produces exactly that, and the claim must equal the header byte for byte, so nothing else
//! needs to be understood.

use core::fmt;
use core::str::FromStr;

use crate::base64url;
use crate::hash::sha512;

/// A value that is not exactly `sha-512=:<base64 of 64 bytes>:`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("malformed content digest")]
pub struct ContentDigestError;

/// A SHA-512 content digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContentDigest([u8; 64]);

impl ContentDigest {
  const PREFIX: &'static str = "sha-512=:";

  /// The digest of a request body.
  #[must_use]
  pub fn of(body: &[u8]) -> Self {
    Self(sha512(body))
  }

  /// Wraps a SHA-512 digest.
  #[must_use]
  pub const fn from_digest(digest: [u8; 64]) -> Self {
    Self(digest)
  }

  /// The SHA-512 digest.
  #[must_use]
  pub const fn digest(&self) -> &[u8; 64] {
    &self.0
  }
}

impl fmt::Display for ContentDigest {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(Self::PREFIX)?;
    f.write_str(&base64url::encode_std(&self.0))?;
    f.write_str(":")
  }
}

impl FromStr for ContentDigest {
  type Err = ContentDigestError;

  /// Accepts exactly the form [`ContentDigest`]'s `Display` writes: no whitespace, no
  /// parameters, no other algorithms, canonical padded base64.
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    let encoded = s
      .strip_prefix(Self::PREFIX)
      .and_then(|rest| rest.strip_suffix(':'))
      .ok_or(ContentDigestError)?;
    let bytes = base64url::decode_std(encoded).map_err(|_| ContentDigestError)?;
    bytes.try_into().map(Self).map_err(|_| ContentDigestError)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const BODY: &[u8] = br#"{"project":"elide-dev/elide","prefix":"ci/"}"#;
  const VALUE: &str =
    "sha-512=:fcSxdCGgB90A9t9CxcF5+qzjV1+/NppAd+xVFgRE921Pu9IBZhBreN6FLjoG5UrCbbzW3V//b+c9zJyVkqHrsA==:";

  #[test]
  fn specification_example() {
    let digest = ContentDigest::of(BODY);
    assert_eq!(digest.to_string(), VALUE);
    assert_eq!(VALUE.parse(), Ok(digest));
  }

  #[test]
  fn rfc9530_empty_body_example() {
    // RFC 9530 appendix: SHA-512 of the empty string.
    assert_eq!(
      ContentDigest::of(b"").to_string(),
      "sha-512=:z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==:"
    );
  }

  #[test]
  fn other_forms_are_rejected() {
    for bad in [
      "",
      "sha-512=::",
      "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
      &VALUE.replace("==:", ":"),
      &VALUE.replace("sha-512", "SHA-512"),
      &format!("{VALUE}, sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"),
      &format!(" {VALUE}"),
      &format!("{VALUE};x=1"),
      &VALUE.replace('+', "-"),
    ] {
      assert_eq!(bad.parse::<ContentDigest>(), Err(ContentDigestError), "{bad:?}");
    }
  }
}
