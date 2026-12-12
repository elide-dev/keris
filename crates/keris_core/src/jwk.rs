//! Public keys as JSON Web Keys, their RFC 7638 thumbprints, and the composite `kid`.
//!
//! - EC keys (`kty` `EC`) on P-256 or P-384: the classical half of a composite key, a DPoP
//!   delegated key, or a TLS client key (section "Key rules", section "DPoP proof").
//! - AKP keys (`kty` `AKP`, `alg` `ML-DSA-87`): the post-quantum half of a composite key.
//! - The composite public key `{alg, ec, pq}` of the enrollment statement.
//!
//! Lengths are checked here. Whether an EC point lies on its curve is not: that needs a curve
//! implementation, and is the verifier's job before the key is used or pinned.

use crate::alg::{Algorithm, ML_DSA_87_PUBLIC_KEY_LEN};
use crate::base64url;
use crate::hash::{sha256, sha256_concat};
use crate::json::{self, Object, ObjectWriter};
use crate::kid::{CompositeKeyId, KeyRole};

/// Why a JSON Web Key is not acceptable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyError {
  /// Not JSON, a required member is missing or has the wrong type, or a value is not base64url.
  #[error("malformed key")]
  Malformed,
  /// The key type, curve or algorithm is not one this specification allows, or the halves of a
  /// composite key do not match its `alg`.
  #[error("unsupported key")]
  Unsupported,
  /// A coordinate or key has the wrong length for its type.
  #[error("key has the wrong length")]
  Length,
  /// The key carries private key material.
  #[error("key holds private material")]
  PrivateKey,
}

/// An elliptic curve that an EC key in this specification may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Curve {
  /// NIST P-256, for ES256.
  P256,
  /// NIST P-384, for ES384.
  P384,
}

impl Curve {
  /// The JWK `crv` value.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::P256 => "P-256",
      Self::P384 => "P-384",
    }
  }

  /// The length of one affine coordinate, in bytes.
  #[must_use]
  pub const fn coordinate_len(self) -> usize {
    match self {
      Self::P256 => 32,
      Self::P384 => 48,
    }
  }

  fn parse(s: &str) -> Result<Self, KeyError> {
    [Self::P256, Self::P384]
      .into_iter()
      .find(|c| c.as_str() == s)
      .ok_or(KeyError::Unsupported)
  }
}

/// An EC public key: a curve and the affine coordinates of a point on it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EcPublicJwk {
  crv: Curve,
  x: Vec<u8>,
  y: Vec<u8>,
}

impl EcPublicJwk {
  /// Builds a key from big-endian, fixed-width coordinates.
  ///
  /// # Errors
  ///
  /// Returns [`KeyError::Length`] when a coordinate is not exactly the curve's width.
  pub fn new(crv: Curve, x: &[u8], y: &[u8]) -> Result<Self, KeyError> {
    if x.len() != crv.coordinate_len() || y.len() != crv.coordinate_len() {
      return Err(KeyError::Length);
    }
    Ok(Self {
      crv,
      x: x.to_vec(),
      y: y.to_vec(),
    })
  }

  /// Parses a JWK from JSON.
  ///
  /// Members other than `kty`, `crv`, `x` and `y` are ignored, as RFC 7517 requires, except
  /// that a private key (`d`) is rejected.
  ///
  /// # Errors
  ///
  /// Returns a [`KeyError`] when the JSON is malformed or holds duplicate members, the key is not
  /// an EC key on an allowed curve, a coordinate has the wrong length, or `d` is present.
  pub fn from_json(json: &[u8]) -> Result<Self, KeyError> {
    Self::from_object(&json::parse_object(json).map_err(|_| KeyError::Malformed)?)
  }

  pub(crate) fn from_object(object: &Object) -> Result<Self, KeyError> {
    if object.str("kty").map_err(|_| KeyError::Malformed)? != "EC" {
      return Err(KeyError::Unsupported);
    }
    if object.contains("d") {
      return Err(KeyError::PrivateKey);
    }
    let crv = Curve::parse(object.str("crv").map_err(|_| KeyError::Malformed)?)?;
    let x = decode_member(object, "x")?;
    let y = decode_member(object, "y")?;
    Self::new(crv, &x, &y)
  }

  /// The curve.
  #[must_use]
  pub const fn crv(&self) -> Curve {
    self.crv
  }

  /// The big-endian x coordinate.
  #[must_use]
  pub fn x(&self) -> &[u8] {
    &self.x
  }

  /// The big-endian y coordinate.
  #[must_use]
  pub fn y(&self) -> &[u8] {
    &self.y
  }

  /// The RFC 7638 SHA-256 thumbprint, over `{"crv","kty","x","y"}` in that order.
  #[must_use]
  pub fn thumbprint(&self) -> [u8; 32] {
    let canonical = ObjectWriter::new()
      .str("crv", self.crv.as_str())
      .str("kty", "EC")
      .str("x", &base64url::encode(&self.x))
      .str("y", &base64url::encode(&self.y))
      .finish();
    sha256(canonical.as_bytes())
  }

  /// The thumbprint in base64url: the `cnf.jkt` value that binds a token to this key (RFC 9449
  /// section 6.1).
  #[must_use]
  pub fn jkt(&self) -> String {
    base64url::encode(&self.thumbprint())
  }

  /// The JWK as compact JSON, members in the order `kty`, `crv`, `x`, `y`.
  #[must_use]
  pub fn to_json(&self) -> String {
    self.writer().finish()
  }

  pub(crate) fn writer(&self) -> ObjectWriter {
    ObjectWriter::new()
      .str("kty", "EC")
      .str("crv", self.crv.as_str())
      .str("x", &base64url::encode(&self.x))
      .str("y", &base64url::encode(&self.y))
  }
}

/// An ML-DSA-87 public key as an AKP JWK (`kty` `AKP`, `alg` `ML-DSA-87`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MlDsa87PublicJwk {
  public: Vec<u8>,
}

impl MlDsa87PublicJwk {
  /// The JWK `alg` of every AKP key in this specification.
  pub const ALG: &'static str = "ML-DSA-87";

  /// Wraps an encoded ML-DSA-87 public key.
  ///
  /// # Errors
  ///
  /// Returns [`KeyError::Length`] unless the key is exactly 2,592 bytes.
  pub fn new(public: &[u8]) -> Result<Self, KeyError> {
    if public.len() != ML_DSA_87_PUBLIC_KEY_LEN {
      return Err(KeyError::Length);
    }
    Ok(Self {
      public: public.to_vec(),
    })
  }

  /// Parses an AKP JWK from JSON.
  ///
  /// Members other than `kty`, `alg` and `pub` are ignored, except that a private key (`priv`)
  /// is rejected.
  ///
  /// # Errors
  ///
  /// Returns a [`KeyError`] when the JSON is malformed or holds duplicate members, the key is not
  /// an ML-DSA-87 AKP key, the public key is not 2,592 bytes, or `priv` is present.
  pub fn from_json(json: &[u8]) -> Result<Self, KeyError> {
    Self::from_object(&json::parse_object(json).map_err(|_| KeyError::Malformed)?)
  }

  pub(crate) fn from_object(object: &Object) -> Result<Self, KeyError> {
    if object.str("kty").map_err(|_| KeyError::Malformed)? != "AKP"
      || object.str("alg").map_err(|_| KeyError::Malformed)? != Self::ALG
    {
      return Err(KeyError::Unsupported);
    }
    if object.contains("priv") {
      return Err(KeyError::PrivateKey);
    }
    Self::new(&decode_member(object, "pub")?)
  }

  /// The encoded public key.
  #[must_use]
  pub fn public_key(&self) -> &[u8] {
    &self.public
  }

  /// The RFC 7638 SHA-256 thumbprint, over `{"alg","kty","pub"}` in that order.
  #[must_use]
  pub fn thumbprint(&self) -> [u8; 32] {
    let canonical = ObjectWriter::new()
      .str("alg", Self::ALG)
      .str("kty", "AKP")
      .str("pub", &base64url::encode(&self.public))
      .finish();
    sha256(canonical.as_bytes())
  }

  /// The JWK as compact JSON, members in the order `kty`, `alg`, `pub`.
  #[must_use]
  pub fn to_json(&self) -> String {
    self.writer().finish()
  }

  pub(crate) fn writer(&self) -> ObjectWriter {
    ObjectWriter::new()
      .str("kty", "AKP")
      .str("alg", Self::ALG)
      .str("pub", &base64url::encode(&self.public))
  }
}

/// A composite public key as the enrollment statement carries it: `{alg, ec, pq}`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CompositePublicKey {
  alg: Algorithm,
  ec: EcPublicJwk,
  pq: MlDsa87PublicJwk,
}

impl CompositePublicKey {
  /// Pairs the two halves under a composite algorithm.
  ///
  /// # Errors
  ///
  /// Returns [`KeyError::Unsupported`] when `alg` is not a composite, or the EC key's curve is
  /// not the one `alg` names (P-256 for `ES256+ML-DSA-87`, P-384 for `ES384+ML-DSA-87`).
  pub fn new(alg: Algorithm, ec: EcPublicJwk, pq: MlDsa87PublicJwk) -> Result<Self, KeyError> {
    let curve = match alg {
      Algorithm::Es256MlDsa87 => Curve::P256,
      Algorithm::Es384MlDsa87 => Curve::P384,
      _ => return Err(KeyError::Unsupported),
    };
    if ec.crv() != curve {
      return Err(KeyError::Unsupported);
    }
    Ok(Self { alg, ec, pq })
  }

  /// Parses a composite key from JSON.
  ///
  /// # Errors
  ///
  /// Returns a [`KeyError`] when the JSON is malformed, either half is not acceptable, or the
  /// halves do not match `alg`.
  pub fn from_json(json: &[u8]) -> Result<Self, KeyError> {
    Self::from_object(&json::parse_object(json).map_err(|_| KeyError::Malformed)?)
  }

  pub(crate) fn from_object(object: &Object) -> Result<Self, KeyError> {
    let alg = object
      .str("alg")
      .map_err(|_| KeyError::Malformed)?
      .parse()
      .map_err(|_| KeyError::Unsupported)?;
    let ec = EcPublicJwk::from_object(object.object("ec").map_err(|_| KeyError::Malformed)?)?;
    let pq = MlDsa87PublicJwk::from_object(object.object("pq").map_err(|_| KeyError::Malformed)?)?;
    Self::new(alg, ec, pq)
  }

  /// The composite algorithm.
  #[must_use]
  pub const fn alg(&self) -> Algorithm {
    self.alg
  }

  /// The ECDSA half.
  #[must_use]
  pub const fn ec(&self) -> &EcPublicJwk {
    &self.ec
  }

  /// The ML-DSA-87 half.
  #[must_use]
  pub const fn pq(&self) -> &MlDsa87PublicJwk {
    &self.pq
  }

  /// The key identifier: the role prefix and base64url(SHA-256(T1 || T2)), where T1 and T2 are
  /// the thumbprints of the ECDSA and ML-DSA public keys (section "Key rules").
  #[must_use]
  pub fn kid(&self, role: KeyRole) -> CompositeKeyId {
    CompositeKeyId::new(role, sha256_concat(&self.ec.thumbprint(), &self.pq.thumbprint()))
  }

  /// The key as compact JSON, members in the order `alg`, `ec`, `pq`.
  #[must_use]
  pub fn to_json(&self) -> String {
    self.writer().finish()
  }

  pub(crate) fn writer(&self) -> ObjectWriter {
    ObjectWriter::new()
      .str("alg", self.alg.as_str())
      .object("ec", self.ec.writer())
      .object("pq", self.pq.writer())
  }
}

fn decode_member(object: &Object, name: &str) -> Result<Vec<u8>, KeyError> {
  let text = object.str(name).map_err(|_| KeyError::Malformed)?;
  base64url::decode(text).map_err(|_| KeyError::Malformed)
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  // The delegated key of the DPoP example (section "DPoP proof").
  const DPOP_JWK: &str = r#"{"kty":"EC","crv":"P-256","x":"hepf5jh-DT3pYvxbwMdsBypAY86EA3Drvkbf414cw90","y":"fhxa2onOlLWlXSy1yHBBsY17-0yvig0AQgn1Gd-EgOA"}"#;

  #[test]
  fn ec_thumbprint_matches_the_specification() {
    let key = EcPublicJwk::from_json(DPOP_JWK.as_bytes()).unwrap();
    assert_eq!(key.jkt(), "s4EHiPy3sorcUBc8KQqDLgKEGjNWWcaHNguntrRUBq8");
    assert_eq!(key.to_json(), DPOP_JWK);
  }

  #[test]
  fn rfc7638_example_thumbprint() {
    // RFC 7638 section 3.1 uses an RSA key; RFC 9449's EC example is the closest EC analogue.
    // Here: the order and member set are fixed whatever the input order and extra members.
    let shuffled = r#"{"y":"fhxa2onOlLWlXSy1yHBBsY17-0yvig0AQgn1Gd-EgOA","use":"sig","x":"hepf5jh-DT3pYvxbwMdsBypAY86EA3Drvkbf414cw90","crv":"P-256","kty":"EC","kid":"k"}"#;
    let key = EcPublicJwk::from_json(shuffled.as_bytes()).unwrap();
    assert_eq!(key.jkt(), "s4EHiPy3sorcUBc8KQqDLgKEGjNWWcaHNguntrRUBq8");
  }

  #[test]
  fn ec_rejections() {
    let with = |extra: &str| {
      format!(
        r#"{{"kty":"EC","crv":"P-256","x":"hepf5jh-DT3pYvxbwMdsBypAY86EA3Drvkbf414cw90","y":"fhxa2onOlLWlXSy1yHBBsY17-0yvig0AQgn1Gd-EgOA"{extra}}}"#
      )
    };
    assert_eq!(
      EcPublicJwk::from_json(with(r#","d":"AA""#).as_bytes()),
      Err(KeyError::PrivateKey)
    );
    assert_eq!(
      EcPublicJwk::from_json(with(r#","x":"AA""#).as_bytes()),
      Err(KeyError::Malformed)
    );
    let p384 = DPOP_JWK.replace("P-256", "P-384");
    assert_eq!(EcPublicJwk::from_json(p384.as_bytes()), Err(KeyError::Length));
    let p521 = DPOP_JWK.replace("P-256", "P-521");
    assert_eq!(EcPublicJwk::from_json(p521.as_bytes()), Err(KeyError::Unsupported));
    let okp = DPOP_JWK.replace(r#""EC""#, r#""OKP""#);
    assert_eq!(EcPublicJwk::from_json(okp.as_bytes()), Err(KeyError::Unsupported));
    let short = DPOP_JWK.replace(
      "hepf5jh-DT3pYvxbwMdsBypAY86EA3Drvkbf414cw90",
      "hepf5jh-DT3pYvxbwMdsBypAY86EA3Drvkbf414cw9",
    );
    assert_eq!(EcPublicJwk::from_json(short.as_bytes()), Err(KeyError::Malformed));
    let padded = DPOP_JWK.replace("cw90", "cw90=");
    assert_eq!(EcPublicJwk::from_json(padded.as_bytes()), Err(KeyError::Malformed));
    assert_eq!(EcPublicJwk::from_json(b"{}"), Err(KeyError::Malformed));
    assert_eq!(EcPublicJwk::new(Curve::P256, &[0; 33], &[0; 32]), Err(KeyError::Length));
    assert!(EcPublicJwk::new(Curve::P384, &[0; 48], &[0; 48]).is_ok());
  }

  #[test]
  fn akp_and_composite() {
    let pq = MlDsa87PublicJwk::new(&[7; ML_DSA_87_PUBLIC_KEY_LEN]).unwrap();
    // Encoded once: a 2592-byte key's base64url takes seconds under Miri.
    let json = pq.to_json();
    let parsed = MlDsa87PublicJwk::from_json(json.as_bytes()).unwrap();
    assert_eq!(parsed, pq);
    assert!(json.starts_with(r#"{"kty":"AKP","alg":"ML-DSA-87","pub":""#));
    assert_eq!(MlDsa87PublicJwk::new(&[7; 2591]), Err(KeyError::Length));
    let with_priv = json.replace(r#"{"kty""#, r#"{"priv":"AA","kty""#);
    assert_eq!(
      MlDsa87PublicJwk::from_json(with_priv.as_bytes()),
      Err(KeyError::PrivateKey)
    );
    let ml65 = json.replace("ML-DSA-87", "ML-DSA-65");
    assert_eq!(MlDsa87PublicJwk::from_json(ml65.as_bytes()), Err(KeyError::Unsupported));

    let ec = EcPublicJwk::from_json(DPOP_JWK.as_bytes()).unwrap();
    let composite = CompositePublicKey::new(Algorithm::Es256MlDsa87, ec.clone(), pq.clone()).unwrap();
    assert_eq!(
      CompositePublicKey::from_json(composite.to_json().as_bytes()),
      Ok(composite.clone())
    );
    assert_eq!(
      CompositePublicKey::new(Algorithm::Es384MlDsa87, ec.clone(), pq.clone()),
      Err(KeyError::Unsupported)
    );
    assert_eq!(
      CompositePublicKey::new(Algorithm::Es256, ec, pq),
      Err(KeyError::Unsupported)
    );
    let dk = composite.kid(KeyRole::Device).to_string();
    let sk = composite.kid(KeyRole::Sudo).to_string();
    assert_eq!(dk.strip_prefix("dk:"), sk.strip_prefix("sk:"));
  }
}
