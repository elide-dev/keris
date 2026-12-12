//! The issuer's signing keys, as traits a KMS, an HSM or [`crate::software`] implements.
//!
//! Every signing operation also has a two-step form ([`crate::UnsignedKeySet`]): take the bytes
//! to sign, sign them however the backend can, then finish. The traits are a synchronous
//! convenience on top of it.

use core::fmt;

use keris_core::{CompositePublicKey, RootKey, ServerKeyId};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{IssueError, SignerError};

/// The length of [`SigningRandomness`], in bytes: the `rnd` input of hedged ML-DSA signing
/// (FIPS 204, Algorithm 2).
pub const SIGNING_RANDOMNESS_LEN: usize = 32;

/// 32 bytes from the caller's CSPRNG for one ML-DSA signature, which makes it hedged: the
/// specification says ML-DSA signing SHOULD be hedged (section "Cryptographic profile"). This
/// crate draws no randomness of its own.
///
/// Draw fresh bytes for every signature. Signing consumes the value, so one cannot sign twice;
/// its bytes never appear in `Debug` output and are overwritten with zeros on drop. A backend
/// with its own random source, such as an HSM, may ignore it.
pub struct SigningRandomness([u8; SIGNING_RANDOMNESS_LEN]);

impl SigningRandomness {
  /// Wraps CSPRNG bytes.
  #[must_use]
  pub const fn new(bytes: [u8; SIGNING_RANDOMNESS_LEN]) -> Self {
    Self(bytes)
  }

  /// Wraps CSPRNG bytes from a slice.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::Randomness`] unless there are exactly [`SIGNING_RANDOMNESS_LEN`]
  /// bytes.
  pub fn from_random_bytes(bytes: &[u8]) -> Result<Self, IssueError> {
    bytes.try_into().map(Self).map_err(|_| IssueError::Randomness)
  }

  /// The bytes, for a backend that implements hedged signing itself.
  #[must_use]
  pub const fn expose(&self) -> &[u8; SIGNING_RANDOMNESS_LEN] {
    &self.0
  }
}

impl Zeroize for SigningRandomness {
  fn zeroize(&mut self) {
    self.0.zeroize();
  }
}

impl Drop for SigningRandomness {
  fn drop(&mut self) {
    self.0.zeroize();
  }
}

impl ZeroizeOnDrop for SigningRandomness {}

impl fmt::Debug for SigningRandomness {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("SigningRandomness(..)")
  }
}

/// An issuer signing key: the `ES384+ML-DSA-87` composite key that signs access tokens (section
/// "Access token"), published in the key set under [`IssuerSigner::kid`].
pub trait IssuerSigner {
  /// The key's `kid`, as published in the key set.
  fn kid(&self) -> ServerKeyId;

  /// The composite public key, `ES384+ML-DSA-87`.
  fn public_key(&self) -> CompositePublicKey;

  /// Signs `message` with both halves and returns the fixed-width ECDSA P-384 R || S signature
  /// (SHA-384) followed by the pure ML-DSA-87 signature made with `context` as its context
  /// string, hedged with `randomness`.
  ///
  /// # Errors
  ///
  /// Returns a [`SignerError`] when either half cannot sign.
  fn sign(&self, message: &[u8], context: &[u8], randomness: SigningRandomness) -> Result<Vec<u8>, SignerError>;
}

/// An offline root key that signs the key set (section "Root of trust").
pub trait RootSigner {
  /// The root public key, as it ships in client and server binaries.
  fn root(&self) -> RootKey;

  /// Signs a key set signing input: `ES384` (fixed-width R || S, SHA-384), or pure `ML-DSA-87`
  /// with the empty context string ([`keris_core::ROOT_ML_DSA_CONTEXT`]), hedged with
  /// `randomness`. An `ES384` root ignores `randomness`.
  ///
  /// # Errors
  ///
  /// Returns a [`SignerError`] when the key cannot sign.
  fn sign(&self, signing_input: &[u8], randomness: SigningRandomness) -> Result<Vec<u8>, SignerError>;
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn randomness_is_exactly_32_bytes_and_never_shown() {
    let randomness = SigningRandomness::from_random_bytes(&[7; 32]).unwrap();
    assert_eq!(randomness.expose(), &[7; 32]);
    assert_eq!(format!("{randomness:?}"), "SigningRandomness(..)");
    for len in [0, 31, 33, 64] {
      assert!(matches!(
        SigningRandomness::from_random_bytes(&vec![7; len]),
        Err(IssueError::Randomness)
      ));
    }
    let mut randomness = SigningRandomness::new([9; 32]);
    randomness.zeroize();
    assert_eq!(randomness.expose(), &[0; 32]);
  }
}
