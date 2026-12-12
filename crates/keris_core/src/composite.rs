//! Composite signatures: the ECDSA signature followed by the ML-DSA-87 signature, both
//! fixed-width, concatenated with no separator (section "Device token", Signature).

use crate::alg::Algorithm;
use crate::typ::TokenType;

/// The ML-DSA context string of an HTTP message signature made with the device key
/// (section "Using the access token").
pub const HTTPSIG_CONTEXT: &str = "vnd.elide.cloud#httpsig";

/// A composite signature whose length does not match its algorithm, or an algorithm that is
/// not a composite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("composite signature has the wrong length")]
pub struct CompositeError;

/// The two parts of a composite signature, borrowed from the signature bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompositeSignature<'a> {
  ecdsa: &'a [u8],
  ml_dsa: &'a [u8],
}

impl<'a> CompositeSignature<'a> {
  /// Splits a signature into its ECDSA and ML-DSA parts by the lengths `alg` fixes:
  /// 64 + 4,627 bytes for `ES256+ML-DSA-87`, 96 + 4,627 for `ES384+ML-DSA-87`.
  ///
  /// # Errors
  ///
  /// Returns [`CompositeError`] when `alg` is not a composite or the total length is wrong.
  pub fn split(alg: Algorithm, signature: &'a [u8]) -> Result<Self, CompositeError> {
    let (ecdsa_len, ml_dsa_len) = alg.composite_lengths().ok_or(CompositeError)?;
    let (ecdsa, ml_dsa) = signature.split_at_checked(ecdsa_len).ok_or(CompositeError)?;
    if ml_dsa.len() != ml_dsa_len {
      return Err(CompositeError);
    }
    Ok(Self { ecdsa, ml_dsa })
  }

  /// Pairs two parts, checking their lengths against `alg`.
  ///
  /// # Errors
  ///
  /// Returns [`CompositeError`] when `alg` is not a composite or either part has the wrong
  /// length.
  pub fn new(alg: Algorithm, ecdsa: &'a [u8], ml_dsa: &'a [u8]) -> Result<Self, CompositeError> {
    let (ecdsa_len, ml_dsa_len) = alg.composite_lengths().ok_or(CompositeError)?;
    if ecdsa.len() != ecdsa_len || ml_dsa.len() != ml_dsa_len {
      return Err(CompositeError);
    }
    Ok(Self { ecdsa, ml_dsa })
  }

  /// The fixed-width R || S ECDSA signature (RFC 7518 section 3.4).
  #[must_use]
  pub const fn ecdsa(&self) -> &'a [u8] {
    self.ecdsa
  }

  /// The ML-DSA-87 signature.
  #[must_use]
  pub const fn ml_dsa(&self) -> &'a [u8] {
    self.ml_dsa
  }

  /// The concatenated signature, ECDSA part first.
  #[must_use]
  pub fn to_bytes(&self) -> Vec<u8> {
    [self.ecdsa, self.ml_dsa].concat()
  }
}

impl TokenType {
  /// The ML-DSA context string for this token's composite signature: the ASCII `typ` value
  /// (section "Device token", Signature).
  #[must_use]
  pub const fn ml_dsa_context(self) -> &'static [u8] {
    self.as_str().as_bytes()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn splits_and_joins() {
    let mut bytes = vec![1u8; 64];
    bytes.extend([2u8; 4627]);
    let sig = CompositeSignature::split(Algorithm::Es256MlDsa87, &bytes).unwrap();
    assert_eq!(sig.ecdsa(), &[1u8; 64][..]);
    assert_eq!(sig.ml_dsa().len(), 4627);
    assert_eq!(sig.to_bytes(), bytes);
    assert_eq!(
      CompositeSignature::new(Algorithm::Es256MlDsa87, sig.ecdsa(), sig.ml_dsa()),
      Ok(sig)
    );
  }

  #[test]
  fn wrong_lengths_and_algorithms_are_rejected() {
    let bytes = vec![0u8; 4724];
    for len in [0, 63, 64, 4690, 4691, 4692, 4722, 4723, 4724] {
      for alg in [Algorithm::Es256MlDsa87, Algorithm::Es384MlDsa87] {
        let accepted = CompositeSignature::split(alg, &bytes[..len]).is_ok();
        assert_eq!(accepted, alg.composite_signature_len() == Some(len), "{alg} {len}");
      }
    }
    assert_eq!(
      CompositeSignature::split(Algorithm::Es256, &bytes[..64]),
      Err(CompositeError)
    );
    assert_eq!(
      CompositeSignature::new(Algorithm::Es256MlDsa87, &[0; 96], &[0; 4627]),
      Err(CompositeError)
    );
  }

  #[test]
  fn context_is_the_typ_value() {
    assert_eq!(TokenType::Device.ml_dsa_context(), b"vnd.elide.cloud+jwt");
    assert_eq!(TokenType::Sudo.ml_dsa_context(), b"vnd.elide.cloud#sudo+jwt");
    assert_eq!(HTTPSIG_CONTEXT.as_bytes(), b"vnd.elide.cloud#httpsig");
  }
}
