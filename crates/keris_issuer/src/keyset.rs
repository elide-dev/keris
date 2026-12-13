//! Publishing the server key set (section "Server key publication profile"): the signed
//! document for `signed_jwks_uri`, the plain JWK Set for `jwks_uri`, and the DNS CERT record.
//!
//! The root keys are offline, so signing is two-step: [`UnsignedKeySet`] gives each root its
//! signing input, the signatures come back from wherever the roots are kept, and
//! [`UnsignedKeySet::finish`] assembles the document and checks every signature before handing it
//! out. [`UnsignedKeySet::sign_with`] does both steps with [`RootSigner`]s at hand.

use core::fmt;

use keris_core::{
  KeySet, MAX_ROOT_SIGNATURES, ROOT_ML_DSA_CONTEXT, RootAlgorithm, RootKey, SignedKeySet, base64url, cert_rdata,
};
use keris_verifier::{KeySetDocument, KeySetError, RootKeys};

use crate::{IssueError, RootSigner, SigningRandomness};

/// What one root signs: the signature's protected header and the JWS signing input over it and
/// the payload (RFC 7515 section 5.1).
#[derive(Clone, PartialEq, Eq)]
pub struct RootSigningRequest {
  root: RootKey,
  kid: String,
  protected: String,
  signing_input: Vec<u8>,
}

impl RootSigningRequest {
  /// The root that must sign.
  #[must_use]
  pub const fn root(&self) -> &RootKey {
    &self.root
  }

  /// The algorithm: `ES384`, or pure `ML-DSA-87` with [`RootSigningRequest::ml_dsa_context`].
  #[must_use]
  pub const fn alg(&self) -> RootAlgorithm {
    self.root.alg()
  }

  /// The root's `kid`, its RFC 7638 thumbprint.
  #[must_use]
  pub fn kid(&self) -> &str {
    &self.kid
  }

  /// The bytes to sign: `protected || '.' || payload`.
  #[must_use]
  pub fn signing_input(&self) -> &[u8] {
    &self.signing_input
  }

  /// The ML-DSA context string: empty, as RFC 9964 section 5 requires of the JOSE algorithm
  /// `ML-DSA-87`. Unused by an `ES384` root.
  #[must_use]
  pub const fn ml_dsa_context(&self) -> &'static [u8] {
    ROOT_ML_DSA_CONTEXT
  }
}

impl fmt::Debug for RootSigningRequest {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RootSigningRequest")
      .field("alg", &self.alg())
      .field("kid", &self.kid())
      .finish_non_exhaustive()
  }
}

/// A key set waiting for its root signatures.
#[derive(Clone)]
pub struct UnsignedKeySet {
  key_set: KeySet,
  payload: String,
  requests: Vec<RootSigningRequest>,
}

impl UnsignedKeySet {
  /// The key set to be signed by `roots`: one `ES384` and one `ML-DSA-87` root, or up to
  /// [`MAX_ROOT_SIGNATURES`] during a root rotation, when the set carries the signatures of the
  /// current and the new roots (section "Root of trust"). The signatures appear in the order of
  /// `roots`.
  ///
  /// Publish a new signing or encryption key at least 24 hours before its first use, keep a
  /// retired one published for at least an hour after its last use, and rotate each at least
  /// every 90 days (section "Rotation and caching"); `key_set` is the caller's to compose so.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::KeySet`] with [`KeySetError::Malformed`] for more than
  /// [`MAX_ROOT_SIGNATURES`] roots, a root given twice, an `ES384` root that is not on P-384, or
  /// roots that do not include both algorithms.
  pub fn new(key_set: KeySet, roots: &[RootKey]) -> Result<Self, IssueError> {
    if roots.len() > MAX_ROOT_SIGNATURES {
      return Err(KeySetError::Malformed.into());
    }
    RootKeys::new(roots.iter().cloned())?;
    let payload = base64url::encode(key_set.to_json().as_bytes());
    let requests = roots
      .iter()
      .map(|root| {
        let protected = base64url::encode(root.protected_header().as_bytes());
        let signing_input = [protected.as_bytes(), b".", payload.as_bytes()].concat();
        RootSigningRequest {
          root: root.clone(),
          kid: root.kid(),
          protected,
          signing_input,
        }
      })
      .collect();
    Ok(Self {
      key_set,
      payload,
      requests,
    })
  }

  /// The key set being signed.
  #[must_use]
  pub const fn key_set(&self) -> &KeySet {
    &self.key_set
  }

  /// One request per root, in the order the roots were given.
  #[must_use]
  pub fn signing_requests(&self) -> &[RootSigningRequest] {
    &self.requests
  }

  /// Assembles the signed key set from one signature per [`UnsignedKeySet::signing_requests`],
  /// in the same order, then verifies the document as a client would, at its own `iat`, against
  /// exactly these roots: every signature must verify, and the document must be within the size
  /// limit.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::KeySet`]: [`KeySetError::Malformed`] for the wrong number of
  /// signatures or one of the wrong length, [`KeySetError::TooLarge`] for a document over
  /// [`keris_core::MAX_KEY_SET_BYTES`], and [`KeySetError::Signature`] when a signature does not
  /// verify.
  pub fn finish(self, signatures: &[Vec<u8>]) -> Result<PublishedKeySet, IssueError> {
    if signatures.len() != self.requests.len() {
      return Err(KeySetError::Malformed.into());
    }
    let mut encoded = Vec::with_capacity(signatures.len());
    for (request, signature) in self.requests.iter().zip(signatures) {
      if signature.len() != request.alg().signature_len() {
        return Err(KeySetError::Malformed.into());
      }
      encoded.push((request.protected.as_str(), base64url::encode(signature)));
    }
    let pairs: Vec<(&str, &str)> = encoded
      .iter()
      .map(|(protected, signature)| (*protected, signature.as_str()))
      .collect();
    let document = SignedKeySet::serialize(&self.payload, &pairs);
    let roots = RootKeys::new(self.requests.iter().map(|request| request.root.clone()))?;
    KeySetDocument::parse(document.as_bytes())?.verify(&roots, self.key_set.iat(), None)?;
    let cert_rdata = cert_rdata(document.as_bytes()).map_err(|_| KeySetError::TooLarge)?;
    Ok(PublishedKeySet {
      jwks: self.key_set.to_jwks_json(),
      key_set: self.key_set,
      document,
      cert_rdata,
    })
  }

  /// Signs with `signers`, one for each root, and finishes. `randomness` is called once for each
  /// signature, and must return fresh CSPRNG bytes each time.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::KeySet`] with [`KeySetError::Malformed`] when no signer is given for a
  /// root, [`IssueError::Signer`] when a signer fails, and the errors of
  /// [`UnsignedKeySet::finish`].
  pub fn sign_with(
    self,
    signers: &[&dyn RootSigner],
    mut randomness: impl FnMut() -> SigningRandomness,
  ) -> Result<PublishedKeySet, IssueError> {
    let mut signatures = Vec::with_capacity(self.requests.len());
    for request in &self.requests {
      let signer = signers
        .iter()
        .find(|signer| signer.root() == request.root)
        .ok_or(KeySetError::Malformed)?;
      signatures.push(signer.sign(request.signing_input(), randomness())?);
    }
    self.finish(&signatures)
  }
}

impl fmt::Debug for UnsignedKeySet {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("UnsignedKeySet")
      .field("key_set", &self.key_set)
      .field("signing_requests", &self.requests)
      .finish_non_exhaustive()
  }
}

/// A signed key set whose root signatures verified, in each form it is published in. Serve every
/// form with `Cache-Control: max-age` of at most 3,600 seconds (section "Rotation and caching").
#[derive(Clone, PartialEq, Eq)]
pub struct PublishedKeySet {
  key_set: KeySet,
  document: String,
  jwks: String,
  cert_rdata: Vec<u8>,
}

impl PublishedKeySet {
  /// The key set.
  #[must_use]
  pub const fn key_set(&self) -> &KeySet {
    &self.key_set
  }

  /// The signed key set, for `signed_jwks_uri`: a JWS in General JSON Serialization.
  #[must_use]
  pub fn signed_document(&self) -> &str {
    &self.document
  }

  /// The plain JWK Set, for `jwks_uri`: for tooling only, never trusted alone.
  #[must_use]
  pub fn jwks(&self) -> &str {
    &self.jwks
  }

  /// The RDATA of the CERT record at `_keys.<issuer host>`: type 253, the URI, and the exact
  /// bytes of [`PublishedKeySet::signed_document`] (section "CERT: the key set in DNS").
  #[must_use]
  pub fn cert_rdata(&self) -> &[u8] {
    &self.cert_rdata
  }
}

impl fmt::Debug for PublishedKeySet {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PublishedKeySet")
      .field("key_set", &self.key_set)
      .field("document_len", &self.document.len())
      .finish_non_exhaustive()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use keris_core::{
    Algorithm, CompositePublicKey, Curve, EcPublicJwk, EncryptionKey, IssuerKey, ML_DSA_87_PUBLIC_KEY_LEN,
    MlDsa87PublicJwk,
  };
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const IAT: u64 = 1_797_016_140;

  /// The P-384 generator: a point on the curve, which the root checks require.
  fn p384() -> EcPublicJwk {
    let x = base64url::decode("qofKIr6LBTeOscce8yCtdG4dO2KLp5uYWfdB4IJUKjhVAvJdv1UpbDpUXjhydgq3").unwrap();
    let y = base64url::decode("NhfeSpYmLG9dnpi_kpLcKfj0Hb0omhR86doxE7XwuMAKYLHOHX6BnXpDHXyQ6g5f").unwrap();
    EcPublicJwk::new(Curve::P384, &x, &y).unwrap()
  }

  fn pq(seed: u8) -> MlDsa87PublicJwk {
    MlDsa87PublicJwk::new(&[seed; ML_DSA_87_PUBLIC_KEY_LEN]).unwrap()
  }

  fn key_set() -> KeySet {
    let signing = CompositePublicKey::new(Algorithm::Es384MlDsa87, p384(), pq(1)).unwrap();
    KeySet::new(
      IAT,
      IAT + 86_400,
      vec![IssuerKey::new("srv-sig-1".parse().unwrap(), signing).unwrap()],
      vec![EncryptionKey::new("srv-enc-1".parse().unwrap(), p384()).unwrap()],
    )
    .unwrap()
  }

  fn roots() -> Vec<RootKey> {
    vec![RootKey::es384(p384()).unwrap(), RootKey::MlDsa87(pq(2))]
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "computes five ML-DSA-87 key thumbprints, about 20 s each under Miri on CI; keris_core's thumbprint and header tests cover the same bytes under Miri"
  )]
  fn each_root_signs_its_header_over_the_payload() {
    let unsigned = UnsignedKeySet::new(key_set(), &roots()).unwrap();
    let payload = base64url::encode(key_set().to_json().as_bytes());
    let requests = unsigned.signing_requests();
    assert_eq!(requests.len(), 2);
    for (request, root) in requests.iter().zip(roots()) {
      let header = base64url::encode(root.protected_header().as_bytes());
      assert_eq!(request.signing_input(), format!("{header}.{payload}").as_bytes());
      assert_eq!((request.alg(), request.kid()), (root.alg(), root.kid().as_str()));
      assert_eq!(request.ml_dsa_context(), b"");
      assert_eq!(request.root(), &root);
    }
    assert_eq!(unsigned.key_set(), &key_set());
    assert!(format!("{unsigned:?}").contains("RootSigningRequest { alg: Es384"));
  }

  #[test]
  fn roots_must_cover_both_algorithms_and_fit_the_document() {
    let malformed = |roots: &[RootKey]| {
      matches!(
        UnsignedKeySet::new(key_set(), roots),
        Err(IssueError::KeySet(KeySetError::Malformed))
      )
    };
    let [es, ml] = <[RootKey; 2]>::try_from(roots()).unwrap();
    let more = |seed| RootKey::MlDsa87(pq(seed));
    // Each of these is refused before any key is hashed.
    assert!(malformed(&[]));
    assert!(malformed(core::slice::from_ref(&es)));
    assert!(malformed(core::slice::from_ref(&ml)));
    assert!(malformed(&[es.clone(), ml.clone(), es.clone()]));
    assert!(malformed(&[es.clone(), ml.clone(), more(3), more(4), more(5)]));
    // Accepting four roots hashes three ML-DSA keys: about a minute under Miri on CI.
    if !cfg!(miri) {
      assert!(UnsignedKeySet::new(key_set(), &[es, ml, more(3), more(4)]).is_ok());
    }
  }

  #[test]
  fn finishing_needs_one_signature_of_the_right_length_per_root() {
    // Every case is refused before the document is assembled, so the requests are built by hand:
    // `UnsignedKeySet::new` would hash the ML-DSA root, which takes tens of seconds under Miri.
    let unsigned = UnsignedKeySet {
      key_set: key_set(),
      payload: String::new(),
      requests: roots()
        .into_iter()
        .map(|root| RootSigningRequest {
          root,
          kid: String::new(),
          protected: String::new(),
          signing_input: Vec::new(),
        })
        .collect(),
    };
    let malformed = |signatures: &[Vec<u8>]| {
      matches!(
        unsigned.clone().finish(signatures),
        Err(IssueError::KeySet(KeySetError::Malformed))
      )
    };
    let es = vec![0; RootAlgorithm::Es384.signature_len()];
    let ml = vec![0; RootAlgorithm::MlDsa87.signature_len()];
    assert!(malformed(&[]));
    assert!(malformed(core::slice::from_ref(&es)));
    assert!(malformed(&[ml.clone(), es.clone()]));
    assert!(malformed(&[es.clone(), ml.clone(), ml.clone()]));
    assert!(malformed(&[es[1..].to_vec(), ml]));
  }
}
