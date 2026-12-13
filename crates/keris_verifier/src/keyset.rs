//! Verifying the signed server key set against the root keys shipped in the binary (section
//! "Server key publication profile", "Root of trust").

use core::fmt;

use keris_core::claims::MAX_CLOCK_SKEW;
use keris_core::{
  CompositePublicKey, Curve, EcPublicJwk, EncryptionKey, IssuerKey, KeySet, ROOT_ML_DSA_CONTEXT, RootAlgorithm,
  RootKey, ServerKeyId, SignedKeySet,
};

use crate::MlDsaBackend;
use crate::composite::es384;

/// Why a signed key set was refused. Coarse on purpose: log it, and keep using the last set
/// that verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeySetError {
  /// Over [`keris_core::MAX_KEY_SET_BYTES`], checked before parsing.
  #[error("key set too large")]
  TooLarge,
  /// Not a signed key set the specification allows, or a key in it is not acceptable.
  #[error("malformed key set")]
  Malformed,
  /// A signature by a configured root does not verify, or the set lacks a verified signature by
  /// an `ES384` root and one by an `ML-DSA-87` root.
  #[error("key set signature")]
  Signature,
  /// Past its `exp`, or issued in the future, beyond the allowed clock skew.
  #[error("key set expired or not yet valid")]
  Time,
  /// Issued before the last set this verifier accepted (section "CERT: the key set in DNS").
  #[error("key set older than the last accepted one")]
  Stale,
}

/// The root keys this binary trusts: at least one `ES384` and one `ML-DSA-87` key. During a root
/// rotation it holds the current roots and the new ones.
#[derive(Clone, PartialEq, Eq)]
pub struct RootKeys {
  keys: Vec<(String, RootKey)>,
}

impl RootKeys {
  /// The trusted roots. Each is named by its thumbprint `kid` ([`RootKey::kid`]).
  ///
  /// # Errors
  ///
  /// Returns [`KeySetError::Malformed`] without at least one root of each algorithm, with the
  /// same root twice, or with an `ES384` root that is not a point on P-384.
  pub fn new(roots: impl IntoIterator<Item = RootKey>) -> Result<Self, KeySetError> {
    // Cheapest first: the algorithms, a repeated key (the same key has the same thumbprint, so
    // comparing keys finds what comparing `kid`s would), the curve, and the thumbprints last.
    let roots: Vec<RootKey> = roots.into_iter().collect();
    let has = |alg| roots.iter().any(|key| key.alg() == alg);
    if !has(RootAlgorithm::Es384) || !has(RootAlgorithm::MlDsa87) {
      return Err(KeySetError::Malformed);
    }
    for (index, root) in roots.iter().enumerate() {
      if roots.iter().skip(index.saturating_add(1)).any(|other| other == root) {
        return Err(KeySetError::Malformed);
      }
    }
    if roots
      .iter()
      .any(|root| matches!(root, RootKey::Es384(key) if !on_p384(key)))
    {
      return Err(KeySetError::Malformed);
    }
    let keys = roots.into_iter().map(|root| (root.kid(), root)).collect();
    Ok(Self { keys })
  }

  fn get(&self, kid: &str, alg: RootAlgorithm) -> Option<&RootKey> {
    self
      .keys
      .iter()
      .find(|(id, key)| id == kid && key.alg() == alg)
      .map(|(_, key)| key)
  }
}

impl fmt::Debug for RootKeys {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_list().entries(self.keys.iter().map(|(kid, _)| kid)).finish()
  }
}

/// A signed key set as fetched, parsed and **not verified**. Its keys cannot be read until
/// [`KeySetDocument::verify`] has checked the root signatures.
pub struct KeySetDocument {
  signed: SignedKeySet,
  ml_dsa: MlDsaBackend,
}

impl KeySetDocument {
  /// Parses the document served at `signed_jwks_uri`, or carried by the DNS CERT record (see
  /// [`keris_core::key_set_from_cert_rdata`]): size first, then strict JSON, the serialization,
  /// the root signature headers and the key set itself.
  ///
  /// # Errors
  ///
  /// Returns [`KeySetError::TooLarge`] or [`KeySetError::Malformed`].
  pub fn parse(bytes: &[u8]) -> Result<Self, KeySetError> {
    let signed = SignedKeySet::parse(bytes).map_err(|error| match error {
      keris_core::KeySetError::TooLarge => KeySetError::TooLarge,
      _ => KeySetError::Malformed,
    })?;
    Ok(Self {
      signed,
      ml_dsa: MlDsaBackend::DEFAULT,
    })
  }

  /// The same document, verified with an explicit ML-DSA backend.
  #[must_use]
  pub const fn with_ml_dsa(mut self, backend: MlDsaBackend) -> Self {
    self.ml_dsa = backend;
    self
  }

  /// Verifies the set at `now`, in seconds since the epoch (section "Root of trust"):
  ///
  /// 1. Every signature whose `kid` names one of `roots` must verify; signatures by other keys
  ///    are ignored, so a set can carry a new root's signature before every binary trusts it.
  /// 2. At least one `ES384` and one `ML-DSA-87` signature must have verified.
  /// 3. `exp` must not have passed and `iat` must not be in the future, with at most 60 seconds
  ///    of clock skew.
  /// 4. `iat` must not be earlier than `last_accepted_iat`, the `iat` of the last set this
  ///    verifier accepted from either channel, if any.
  /// 5. Every EC key must be a point on P-384.
  ///
  /// # Errors
  ///
  /// Returns the [`KeySetError`] of the first check that fails.
  pub fn verify(
    self,
    roots: &RootKeys,
    now: u64,
    last_accepted_iat: Option<u64>,
  ) -> Result<VerifiedKeySet, KeySetError> {
    let (mut es384_verified, mut ml_dsa_verified) = (false, false);
    for signature in self.signed.signatures() {
      let Some(root) = roots.get(signature.kid(), signature.alg()) else {
        continue;
      };
      let input = self.signed.signing_input(signature);
      let valid = match root {
        RootKey::Es384(key) => es384(key, &input, signature.signature()).unwrap_or(false),
        RootKey::MlDsa87(key) => {
          self
            .ml_dsa
            .verify(key.public_key(), &input, ROOT_ML_DSA_CONTEXT, signature.signature())
        }
      };
      if !valid {
        return Err(KeySetError::Signature);
      }
      match root.alg() {
        RootAlgorithm::Es384 => es384_verified = true,
        _ => ml_dsa_verified = true,
      }
    }
    if !(es384_verified && ml_dsa_verified) {
      return Err(KeySetError::Signature);
    }
    let set = self.signed.into_key_set_unverified();
    if now > set.exp().saturating_add(MAX_CLOCK_SKEW) || set.iat() > now.saturating_add(MAX_CLOCK_SKEW) {
      return Err(KeySetError::Time);
    }
    if last_accepted_iat.is_some_and(|last| set.iat() < last) {
      return Err(KeySetError::Stale);
    }
    let points_valid = set
      .signing_keys()
      .iter()
      .map(|key| key.key().ec())
      .chain(set.encryption_keys().iter().map(EncryptionKey::key))
      .all(on_p384);
    if !points_valid {
      return Err(KeySetError::Malformed);
    }
    Ok(VerifiedKeySet { set })
  }
}

impl fmt::Debug for KeySetDocument {
  /// Shows only the signatures: nothing is verified.
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("KeySetDocument")
      .field("signed", &self.signed)
      .finish_non_exhaustive()
  }
}

/// A key set whose root signatures verified: the issuer signing keys and the server encryption
/// keys, by `kid`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedKeySet {
  set: KeySet,
}

impl VerifiedKeySet {
  /// When the set was issued. Keep it, and pass it as `last_accepted_iat` next time.
  #[must_use]
  pub const fn iat(&self) -> u64 {
    self.set.iat()
  }

  /// When the set expires. Fetch a new one before then.
  #[must_use]
  pub const fn exp(&self) -> u64 {
    self.set.exp()
  }

  /// The access token signing key with this `kid`.
  #[must_use]
  pub fn issuer_key(&self, kid: &ServerKeyId) -> Option<&CompositePublicKey> {
    self.set.signing_key(kid).map(IssuerKey::key)
  }

  /// The `epy` encryption key with this `kid`, for sealing to the server.
  #[must_use]
  pub fn encryption_key(&self, kid: &ServerKeyId) -> Option<&EcPublicJwk> {
    self.set.encryption_key(kid).map(EncryptionKey::key)
  }

  /// Every access token signing key.
  #[must_use]
  pub fn issuer_keys(&self) -> &[IssuerKey] {
    self.set.signing_keys()
  }

  /// Every `epy` encryption key.
  #[must_use]
  pub fn encryption_keys(&self) -> &[EncryptionKey] {
    self.set.encryption_keys()
  }
}

/// Whether `key` is a P-384 key whose coordinates are a point on the curve.
fn on_p384(key: &EcPublicJwk) -> bool {
  key.crv() == Curve::P384 && p384::PublicKey::from_sec1_bytes(&[&[0x04][..], key.x(), key.y()].concat()).is_ok()
}
