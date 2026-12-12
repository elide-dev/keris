//! Software signing keys. **A test facility only.**
//!
//! The specification forbids enrolling software keys (section "Key rules": "Software-only keys
//! MUST NOT be enrolled"). These keys exist so that tests can mint real, verifiable tokens and
//! rebuild the keys of the committed test vectors. They are compiled only with the
//! `software-keys` feature, which is off by default. **Never enable it in a release build.**
//!
//! Every key is built from a 32-byte seed, exactly as `vectors/gen_vectors.py` builds its
//! keys, so [`vector_seed`] and the vector labels give back the vector keys. Signing is
//! deterministic: ECDSA uses RFC 6979 nonces, and ML-DSA uses the deterministic variant of
//! FIPS 204 (the specification prefers hedged signing, which would need a random source; a test
//! key does not need it, and this way no randomness is drawn at all).

use ed25519_dalek::Signer as _;
use keris_core::{
  Algorithm, CompositeKeyId, CompositePublicKey, Curve, EcPublicJwk, KeyRole, MlDsa87PublicJwk, SshPublicKey,
  SshSignature,
};
use ml_dsa::{ExpandedSigningKey, MlDsa87};
use sha2::{Digest, Sha256};

use crate::{CompositeSigner, Es256Signer, SignerError, SshSigner};

/// A software key could not be built from its seed, or could not sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("software key failure")]
pub struct SoftwareKeyError;

/// The seed `gen_vectors.py` derives for a label: SHA-256 of `"elide.cloud test vector: "`
/// followed by the label. The vector keys use the labels `ssh key`, `device key ec`,
/// `device key pq`, `sudo key ec`, `sudo key pq` and `delegated key`.
#[must_use]
pub fn vector_seed(label: &str) -> [u8; 32] {
  Sha256::new()
    .chain_update(b"elide.cloud test vector: ")
    .chain_update(label.as_bytes())
    .finalize()
    .into()
}

fn ssh_string(out: &mut Vec<u8>, value: &[u8]) {
  // Only short constants and fixed-size keys and signatures are written here.
  out.extend(u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
  out.extend(value);
}

/// An Ed25519 SSH key in software.
#[derive(Debug)]
pub struct SoftwareSshKey {
  key: ed25519_dalek::SigningKey,
  public: SshPublicKey,
}

impl SoftwareSshKey {
  /// The key whose private scalar seed is `seed` (RFC 8032).
  ///
  /// # Errors
  ///
  /// Returns [`SoftwareKeyError`] if the public key blob does not parse, which cannot happen
  /// for a well-formed Ed25519 key.
  pub fn from_seed(seed: &[u8; 32]) -> Result<Self, SoftwareKeyError> {
    let key = ed25519_dalek::SigningKey::from_bytes(seed);
    let mut blob = Vec::new();
    ssh_string(&mut blob, b"ssh-ed25519");
    ssh_string(&mut blob, key.verifying_key().as_bytes());
    let public = SshPublicKey::from_blob(&blob).map_err(|_| SoftwareKeyError)?;
    Ok(Self { key, public })
  }

  /// The public key.
  #[must_use]
  pub const fn public_key(&self) -> &SshPublicKey {
    &self.public
  }
}

impl SshSigner for SoftwareSshKey {
  fn public_key(&self) -> SshPublicKey {
    self.public.clone()
  }

  fn sign(&self, data: &[u8]) -> Result<SshSignature, SignerError> {
    let signature = self.key.sign(data);
    let mut blob = Vec::new();
    ssh_string(&mut blob, b"ssh-ed25519");
    ssh_string(&mut blob, &signature.to_bytes());
    SshSignature::from_blob(&blob).map_err(SignerError::new)
  }
}

/// A P-256 ECDSA key in software: a DPoP delegated key, or the classical half of a composite.
#[derive(Debug)]
pub struct SoftwareP256Key {
  key: p256::ecdsa::SigningKey,
  jwk: EcPublicJwk,
}

/// The P-256 group order minus one, big-endian.
const P256_ORDER_MINUS_ONE: [u8; 32] = [
  0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa,
  0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x50,
];

/// `seed mod (n - 1) + 1`, as `gen_vectors.py` reduces a seed to a scalar in `[1, n - 1]`.
///
/// A 256-bit seed is below `2 (n - 1)`, so one conditional subtraction reduces it.
fn p256_scalar(seed: &[u8; 32]) -> [u8; 32] {
  let mut value = *seed;
  if value >= P256_ORDER_MINUS_ONE {
    let mut borrow = 0u16;
    for (byte, sub) in value.iter_mut().rev().zip(P256_ORDER_MINUS_ONE.iter().rev()) {
      let diff = u16::from(*byte).wrapping_sub(u16::from(*sub)).wrapping_sub(borrow);
      borrow = diff >> 15;
      *byte = diff.to_be_bytes()[1];
    }
  }
  let mut carry = 1u16;
  for byte in value.iter_mut().rev() {
    let sum = u16::from(*byte).wrapping_add(carry);
    carry = sum >> 8;
    *byte = sum.to_be_bytes()[1];
  }
  value
}

impl SoftwareP256Key {
  /// The key whose scalar is derived from `seed` as `gen_vectors.py` derives it.
  ///
  /// # Errors
  ///
  /// Returns [`SoftwareKeyError`] if the scalar is rejected, which the reduction rules out.
  pub fn from_seed(seed: &[u8; 32]) -> Result<Self, SoftwareKeyError> {
    let key = p256::ecdsa::SigningKey::from_slice(&p256_scalar(seed)).map_err(|_| SoftwareKeyError)?;
    let point = key.verifying_key().to_sec1_point(false);
    let (Some(x), Some(y)) = (point.x(), point.y()) else {
      return Err(SoftwareKeyError);
    };
    let jwk = EcPublicJwk::new(Curve::P256, x, y).map_err(|_| SoftwareKeyError)?;
    Ok(Self { key, jwk })
  }

  /// The public key.
  #[must_use]
  pub const fn public_jwk(&self) -> &EcPublicJwk {
    &self.jwk
  }

  fn sign_es256(&self, message: &[u8]) -> Result<[u8; 64], SignerError> {
    let signature: p256::ecdsa::Signature = self.key.try_sign(message).map_err(SignerError::new)?;
    signature.to_bytes().as_slice().try_into().map_err(SignerError::new)
  }
}

impl Es256Signer for SoftwareP256Key {
  fn public_jwk(&self) -> EcPublicJwk {
    self.jwk.clone()
  }

  fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignerError> {
    self.sign_es256(message)
  }
}

/// A composite P-256 and ML-DSA-87 key in software, as a device or sudo key.
#[derive(Debug)]
pub struct SoftwareCompositeKey {
  ec: SoftwareP256Key,
  pq: Box<ExpandedSigningKey<MlDsa87>>,
  public: CompositePublicKey,
  role: KeyRole,
}

impl SoftwareCompositeKey {
  /// The key with role `role` whose ECDSA half comes from `ec_seed` (reduced as
  /// [`SoftwareP256Key::from_seed`]) and whose ML-DSA-87 half is `ML-DSA.KeyGen_internal` of
  /// `pq_seed`.
  ///
  /// # Errors
  ///
  /// Returns [`SoftwareKeyError`] if either half cannot be built.
  pub fn from_seeds(role: KeyRole, ec_seed: &[u8; 32], pq_seed: &[u8; 32]) -> Result<Self, SoftwareKeyError> {
    let ec = SoftwareP256Key::from_seed(ec_seed)?;
    let pq = Box::new(ExpandedSigningKey::<MlDsa87>::from_seed(&(*pq_seed).into()));
    let pq_public = MlDsa87PublicJwk::new(pq.verifying_key().encode().as_slice()).map_err(|_| SoftwareKeyError)?;
    let public =
      CompositePublicKey::new(Algorithm::Es256MlDsa87, ec.jwk.clone(), pq_public).map_err(|_| SoftwareKeyError)?;
    Ok(Self { ec, pq, public, role })
  }

  /// The vector key for `role`: seeds from the labels `device key ec` and `device key pq`, or
  /// `sudo key ec` and `sudo key pq`.
  ///
  /// # Errors
  ///
  /// As [`Self::from_seeds`].
  pub fn vector_key(role: KeyRole) -> Result<Self, SoftwareKeyError> {
    let name = match role {
      KeyRole::Device => "device key",
      KeyRole::Sudo => "sudo key",
    };
    Self::from_seeds(
      role,
      &vector_seed(&format!("{name} ec")),
      &vector_seed(&format!("{name} pq")),
    )
  }

  /// The public key, as the enrollment statement carries it.
  #[must_use]
  pub const fn public_key(&self) -> &CompositePublicKey {
    &self.public
  }

  /// The key identifier for this key's role.
  #[must_use]
  pub fn key_id(&self) -> CompositeKeyId {
    self.public.kid(self.role)
  }
}

impl CompositeSigner for SoftwareCompositeKey {
  fn alg(&self) -> Algorithm {
    self.public.alg()
  }

  fn kid(&self) -> CompositeKeyId {
    self.key_id()
  }

  fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, SignerError> {
    let ecdsa = self.ec.sign_es256(message)?;
    let ml_dsa = self.pq.sign_deterministic(message, context).map_err(SignerError::new)?;
    Ok([ecdsa.as_slice(), ml_dsa.encode().as_slice()].concat())
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn scalar_reduction_matches_python() {
    // Below n - 1: plus one.
    let mut low = [0u8; 32];
    low[31] = 5;
    let mut expect = [0u8; 32];
    expect[31] = 6;
    assert_eq!(p256_scalar(&low), expect);
    // Exactly n - 1: wraps to 0, plus one.
    let mut one = [0u8; 32];
    one[31] = 1;
    assert_eq!(p256_scalar(&P256_ORDER_MINUS_ONE), one);
    // All ones: 2^256 - 1 - (n - 1) + 1 = 2^256 - n + 1.
    let reduced = p256_scalar(&[0xff; 32]);
    assert_eq!(&reduced[..4], &[0, 0, 0, 0]);
    assert_eq!(&reduced[28..], &[0x03, 0x9c, 0xda, 0xb0]);
  }
}
