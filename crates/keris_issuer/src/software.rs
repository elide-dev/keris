//! Issuer and root keys held in process memory (the `software-signer` feature).
//!
//! Unlike the client's device keys, which the specification requires to be hardware-held, server
//! keys may be software keys: an access token signing key that a server unwraps from its KMS at
//! startup, or a root key on an offline signing machine. Keep root keys offline all the same
//! (section "Root of trust").
//!
//! ECDSA signing is deterministic (RFC 6979). ML-DSA signing is hedged with the caller's
//! [`SigningRandomness`] (FIPS 204, Algorithm 2), as the specification recommends; this module
//! draws no randomness itself. Private key material is overwritten with zeros when a key is
//! dropped.

use core::fmt;

use keris_core::{
  Algorithm, CompositePublicKey, Curve, EcPublicJwk, IssuerKey, MlDsa87PublicJwk, ROOT_ML_DSA_CONTEXT, RootKey,
  ServerKeyId,
};
use ml_dsa::{B32, ExpandedSigningKey, MlDsa87};
use p384::ecdsa::signature::Signer as _;
use zeroize::Zeroize;

use crate::{IssuerSigner, RootSigner, SignerError, SigningRandomness};

/// The length of a P-384 private scalar, in bytes.
pub const P384_PRIVATE_KEY_LEN: usize = 48;

/// The length of an ML-DSA-87 seed, in bytes: the `xi` of FIPS 204 `ML-DSA.KeyGen_internal`.
pub const ML_DSA_SEED_LEN: usize = 32;

/// A software key could not be built from its secret, or could not sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("software key failure")]
pub struct SoftwareKeyError;

fn p384_key(private: &[u8; P384_PRIVATE_KEY_LEN]) -> Result<(p384::ecdsa::SigningKey, EcPublicJwk), SoftwareKeyError> {
  let key = p384::ecdsa::SigningKey::from_slice(private).map_err(|_| SoftwareKeyError)?;
  let point = key.verifying_key().to_sec1_point(false);
  let (Some(x), Some(y)) = (point.x(), point.y()) else {
    return Err(SoftwareKeyError);
  };
  let jwk = EcPublicJwk::new(Curve::P384, x, y).map_err(|_| SoftwareKeyError)?;
  Ok((key, jwk))
}

fn ml_dsa_key(
  seed: &[u8; ML_DSA_SEED_LEN],
) -> Result<(Box<ExpandedSigningKey<MlDsa87>>, MlDsa87PublicJwk), SoftwareKeyError> {
  let mut xi = B32::from(*seed);
  let key = Box::new(ExpandedSigningKey::<MlDsa87>::from_seed(&xi));
  xi.zeroize();
  let public = MlDsa87PublicJwk::new(key.verifying_key().encode().as_slice()).map_err(|_| SoftwareKeyError)?;
  Ok((key, public))
}

fn sign_es384(key: &p384::ecdsa::SigningKey, message: &[u8]) -> Result<Vec<u8>, SignerError> {
  let signature: p384::ecdsa::Signature = key.try_sign(message).map_err(SignerError::new)?;
  Ok(signature.to_bytes().to_vec())
}

/// Pure ML-DSA-87 with a context string, hedged: `ML-DSA.Sign_internal` over
/// `M' = 0 || len(ctx) || ctx || M` with `rnd` from the caller (FIPS 204, Algorithm 2).
fn sign_ml_dsa(
  key: &ExpandedSigningKey<MlDsa87>,
  message: &[u8],
  context: &[u8],
  randomness: &SigningRandomness,
) -> Result<Vec<u8>, SignerError> {
  let len = u8::try_from(context.len()).map_err(|_| SignerError::new(SoftwareKeyError))?;
  let mut rnd = B32::from(*randomness.expose());
  let signature = key.sign_internal(&[&[0, len], context, message], &rnd);
  rnd.zeroize();
  Ok(signature.encode().to_vec())
}

/// An access token signing key in software: the `ES384+ML-DSA-87` composite under one `kid`.
pub struct SoftwareIssuerKey {
  ec: p384::ecdsa::SigningKey,
  pq: Box<ExpandedSigningKey<MlDsa87>>,
  public: IssuerKey,
}

impl SoftwareIssuerKey {
  /// The key `kid` whose ECDSA half has the P-384 private scalar `ec_private` (big-endian) and
  /// whose ML-DSA-87 half is `ML-DSA.KeyGen_internal` of `pq_seed`.
  ///
  /// To make a new key, draw both from a CSPRNG; a scalar of zero or not below the group order is
  /// rejected, which happens to random bytes with negligible probability.
  ///
  /// # Errors
  ///
  /// Returns [`SoftwareKeyError`] when the scalar is not a valid P-384 private key.
  pub fn from_secrets(
    kid: ServerKeyId,
    ec_private: &[u8; P384_PRIVATE_KEY_LEN],
    pq_seed: &[u8; ML_DSA_SEED_LEN],
  ) -> Result<Self, SoftwareKeyError> {
    let (ec, ec_public) = p384_key(ec_private)?;
    let (pq, pq_public) = ml_dsa_key(pq_seed)?;
    let composite =
      CompositePublicKey::new(Algorithm::Es384MlDsa87, ec_public, pq_public).map_err(|_| SoftwareKeyError)?;
    let public = IssuerKey::new(kid, composite).map_err(|_| SoftwareKeyError)?;
    Ok(Self { ec, pq, public })
  }

  /// The key as the key set publishes it.
  #[must_use]
  pub const fn issuer_key(&self) -> &IssuerKey {
    &self.public
  }
}

impl IssuerSigner for SoftwareIssuerKey {
  fn kid(&self) -> ServerKeyId {
    self.public.kid().clone()
  }

  fn public_key(&self) -> CompositePublicKey {
    self.public.key().clone()
  }

  fn sign(&self, message: &[u8], context: &[u8], randomness: SigningRandomness) -> Result<Vec<u8>, SignerError> {
    let mut signature = sign_es384(&self.ec, message)?;
    signature.extend(sign_ml_dsa(&self.pq, message, context, &randomness)?);
    Ok(signature)
  }
}

impl fmt::Debug for SoftwareIssuerKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SoftwareIssuerKey")
      .field("kid", self.public.kid())
      .finish_non_exhaustive()
  }
}

enum RootSecret {
  Es384(p384::ecdsa::SigningKey),
  MlDsa87(Box<ExpandedSigningKey<MlDsa87>>),
}

/// A root key in software, `ES384` or `ML-DSA-87`.
///
/// **Root keys belong offline.** Load one only on the offline signing machine that signs the key
/// set, never in the issuer that serves the token endpoint: whoever holds the roots can publish
/// any issuer key, and clients trust nothing above them (section "Root of trust"). The online
/// issuer needs only its [`SoftwareIssuerKey`] and the published [`crate::PublishedKeySet`].
pub struct SoftwareRootKey {
  secret: RootSecret,
  root: RootKey,
}

impl SoftwareRootKey {
  /// The `ES384` root with the P-384 private scalar `private` (big-endian).
  ///
  /// # Errors
  ///
  /// Returns [`SoftwareKeyError`] when the scalar is not a valid P-384 private key.
  pub fn es384(private: &[u8; P384_PRIVATE_KEY_LEN]) -> Result<Self, SoftwareKeyError> {
    let (key, public) = p384_key(private)?;
    let root = RootKey::es384(public).map_err(|_| SoftwareKeyError)?;
    Ok(Self {
      secret: RootSecret::Es384(key),
      root,
    })
  }

  /// The `ML-DSA-87` root whose key is `ML-DSA.KeyGen_internal` of `seed`.
  ///
  /// # Errors
  ///
  /// Returns [`SoftwareKeyError`] if the public key cannot be encoded, which does not happen.
  pub fn ml_dsa_87(seed: &[u8; ML_DSA_SEED_LEN]) -> Result<Self, SoftwareKeyError> {
    let (key, public) = ml_dsa_key(seed)?;
    Ok(Self {
      secret: RootSecret::MlDsa87(key),
      root: RootKey::MlDsa87(public),
    })
  }
}

impl RootSigner for SoftwareRootKey {
  fn root(&self) -> RootKey {
    self.root.clone()
  }

  fn sign(&self, signing_input: &[u8], randomness: SigningRandomness) -> Result<Vec<u8>, SignerError> {
    match &self.secret {
      RootSecret::Es384(key) => sign_es384(key, signing_input),
      RootSecret::MlDsa87(key) => sign_ml_dsa(key, signing_input, ROOT_ML_DSA_CONTEXT, &randomness),
    }
  }
}

impl fmt::Debug for SoftwareRootKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SoftwareRootKey")
      .field("alg", &self.root.alg())
      .field("kid", &self.root.kid())
      .finish_non_exhaustive()
  }
}
