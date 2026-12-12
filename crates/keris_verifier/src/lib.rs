//! Verification of Elide Cloud tokens.
//!
//! This crate is the server side of the
//! [token specification](https://elide-dev.github.io/keris/).
//! It never signs and never depends on `keris_minter`, so a gateway can link it without
//! carrying any minting code.
//!
//! Verification is not implemented yet. [`frame`] is the first step every verification path
//! shares. With the `epy` feature (off by default), the crate opens the encrypted `epy` claim of
//! an already-verified device token: see `SealedPayload`.

#[cfg(feature = "epy")]
mod epy;
#[cfg(feature = "epy")]
mod hpke1;

#[cfg(feature = "epy")]
pub use epy::{EpyOpenError, OuterToken, PskEntry, SealedPayload, ServerDecryptionKey};
pub use keris_core::{Compact, DeviceSecret, FramingError, MAX_TOKEN_BYTES, TokenType};

/// Checks a presented token's size and framing, before any parsing or cryptography.
///
/// A token that passes is **not** verified: nothing about its signature or claims has been
/// checked.
///
/// # Errors
///
/// Returns a [`FramingError`] when the token is too large or is not a compact JWS.
pub fn frame(token: &str) -> Result<Compact<'_>, FramingError> {
  Compact::split(token)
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
  }
}
