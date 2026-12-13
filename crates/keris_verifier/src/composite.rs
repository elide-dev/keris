//! Composite signature verification: ECDSA followed by ML-DSA-87, both over the same message
//! (sections "Signature" and "Algorithms").

use keris_core::{Algorithm, CompositePublicKey, CompositeSignature, Curve, EcPublicJwk};

use crate::{MlDsaBackend, VerifyError};

/// Verifies a composite `signature` by `key` over `message`, with the ML-DSA context string
/// `context`.
///
/// `alg` is the token's; it must be the algorithm pinned for the key. Both halves are always
/// checked, and the signature is valid only if both verify.
pub(crate) fn verify(
  key: &CompositePublicKey,
  alg: Algorithm,
  message: &[u8],
  signature: &[u8],
  context: &[u8],
  backend: MlDsaBackend,
) -> Result<(), VerifyError> {
  if key.alg() != alg {
    return Err(VerifyError::Algorithm);
  }
  let signature = CompositeSignature::split(alg, signature).map_err(|_| VerifyError::Signature)?;
  let classical = match alg {
    Algorithm::Es256MlDsa87 => es256(key.ec(), message, signature.ecdsa()),
    Algorithm::Es384MlDsa87 => es384(key.ec(), message, signature.ecdsa())?,
    _ => return Err(VerifyError::Algorithm),
  };
  let post_quantum = backend.verify(key.pq().public_key(), message, context, signature.ml_dsa());
  if classical && post_quantum {
    Ok(())
  } else {
    Err(VerifyError::Signature)
  }
}

/// The uncompressed SEC1 encoding of a public JWK.
fn sec1(jwk: &EcPublicJwk) -> Vec<u8> {
  [&[0x04][..], jwk.x(), jwk.y()].concat()
}

/// ES256: ECDSA P-256 with SHA-256, signature fixed-width R || S (RFC 7518 section 3.4).
///
/// R and S must lie in [1, n - 1]; high S is accepted, since the specification requires only
/// the range check.
pub(crate) fn es256(jwk: &EcPublicJwk, message: &[u8], signature: &[u8]) -> bool {
  use p256::ecdsa::signature::Verifier as _;
  use p256::ecdsa::{Signature, VerifyingKey};
  if jwk.crv() != Curve::P256 {
    return false;
  }
  let (Ok(key), Ok(signature)) = (
    VerifyingKey::from_sec1_bytes(&sec1(jwk)),
    Signature::from_slice(signature),
  ) else {
    return false;
  };
  key.verify(message, &signature).is_ok()
}

/// ES384: ECDSA P-384 with SHA-384, as [`es256`]. Without the `es384` feature, the algorithm is
/// not implemented and the token is refused.
#[cfg(feature = "es384")]
pub(crate) fn es384(jwk: &EcPublicJwk, message: &[u8], signature: &[u8]) -> Result<bool, VerifyError> {
  use p384::ecdsa::signature::Verifier as _;
  use p384::ecdsa::{Signature, VerifyingKey};
  if jwk.crv() != Curve::P384 {
    return Ok(false);
  }
  let (Ok(key), Ok(signature)) = (
    VerifyingKey::from_sec1_bytes(&sec1(jwk)),
    Signature::from_slice(signature),
  ) else {
    return Ok(false);
  };
  Ok(key.verify(message, &signature).is_ok())
}

#[cfg(not(feature = "es384"))]
const fn es384(_: &EcPublicJwk, _: &[u8], _: &[u8]) -> Result<bool, VerifyError> {
  Err(VerifyError::Algorithm)
}
