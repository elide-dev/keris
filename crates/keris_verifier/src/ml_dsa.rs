//! ML-DSA-87 verification (FIPS 204, pure ML-DSA with a context string), the post-quantum half
//! of every composite signature (section "Algorithms").
//!
//! The only module that calls an ML-DSA implementation. There are two: the pure-Rust `ml-dsa`
//! crate, always present, and AWS-LC through `aws-lc-rs` with the `aws-lc` feature on targets
//! that can build it. Both verify the same thing; the tests run every case through both.

use keris_core::ML_DSA_87_PUBLIC_KEY_LEN;

/// Which ML-DSA-87 implementation verifies the post-quantum half of a composite signature.
///
/// [`MlDsaBackend::DEFAULT`] is AWS-LC when this build has it, and `ml-dsa` otherwise. Both
/// accept exactly the same signatures; choosing one explicitly is for testing and for
/// deployments with a policy on which implementation runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MlDsaBackend {
  /// The pure-Rust `ml-dsa` crate (RustCrypto). Available on every target, including WASM.
  RustCrypto,
  /// AWS-LC, through `aws-lc-rs`. Present only with the `aws-lc` feature, on targets other
  /// than WASM, and outside Miri.
  #[cfg(all(feature = "aws-lc", not(any(target_family = "wasm", miri))))]
  AwsLc,
}

impl MlDsaBackend {
  /// AWS-LC when this build has it, `ml-dsa` otherwise.
  #[cfg(all(feature = "aws-lc", not(any(target_family = "wasm", miri))))]
  pub const DEFAULT: Self = Self::AwsLc;
  /// AWS-LC when this build has it, `ml-dsa` otherwise.
  #[cfg(not(all(feature = "aws-lc", not(any(target_family = "wasm", miri)))))]
  pub const DEFAULT: Self = Self::RustCrypto;

  /// Every backend in this build.
  pub const ALL: &'static [Self] = &[
    Self::RustCrypto,
    #[cfg(all(feature = "aws-lc", not(any(target_family = "wasm", miri))))]
    Self::AwsLc,
  ];

  /// Whether `signature` is a valid ML-DSA-87 signature by `public_key` over `message` with the
  /// context string `context`.
  pub(crate) fn verify(self, public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != ML_DSA_87_PUBLIC_KEY_LEN {
      return false;
    }
    match self {
      Self::RustCrypto => rustcrypto::verify(public_key, message, context, signature),
      #[cfg(all(feature = "aws-lc", not(any(target_family = "wasm", miri))))]
      Self::AwsLc => awslc::verify(public_key, message, context, signature),
    }
  }
}

impl Default for MlDsaBackend {
  fn default() -> Self {
    Self::DEFAULT
  }
}

mod rustcrypto {
  use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};

  pub(super) fn verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    let Ok(public_key) = EncodedVerifyingKey::<MlDsa87>::try_from(public_key) else {
      return false;
    };
    let Ok(signature) = EncodedSignature::<MlDsa87>::try_from(signature) else {
      return false;
    };
    let Some(signature) = Signature::<MlDsa87>::decode(&signature) else {
      return false;
    };
    VerifyingKey::<MlDsa87>::decode(&public_key).verify_with_context(message, context, &signature)
  }
}

#[cfg(all(feature = "aws-lc", not(any(target_family = "wasm", miri))))]
mod awslc {
  use aws_lc_rs::signature::{ML_DSA_87, ParsedPublicKey, PqdsaVerifier};

  pub(super) fn verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    let Ok(public_key) = ParsedPublicKey::new(&ML_DSA_87, public_key) else {
      return false;
    };
    let Ok(verifier) = PqdsaVerifier::new(&public_key) else {
      return false;
    };
    verifier.verify_with_context(message, context, signature).is_ok()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn the_default_is_in_this_build() {
    assert!(MlDsaBackend::ALL.contains(&MlDsaBackend::DEFAULT));
    assert_eq!(MlDsaBackend::default(), MlDsaBackend::DEFAULT);
    #[cfg(all(feature = "aws-lc", not(any(target_family = "wasm", miri))))]
    assert_eq!(MlDsaBackend::ALL.len(), 2);
  }

  #[test]
  fn wrong_lengths_never_verify() {
    for backend in MlDsaBackend::ALL {
      assert!(!backend.verify(&[0; 10], b"m", b"c", &[0; 4627]));
      assert!(!backend.verify(&[0; ML_DSA_87_PUBLIC_KEY_LEN], b"m", b"c", &[0; 4626]));
      assert!(!backend.verify(&[0; ML_DSA_87_PUBLIC_KEY_LEN], b"m", b"c", &[]));
    }
  }
}
