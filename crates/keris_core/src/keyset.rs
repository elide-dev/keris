//! The signed server key set (section "Server key publication profile"): the issuer's access
//! token signing keys and `epy` encryption keys, published as a JWS in General JSON
//! Serialization (RFC 7515 section 7.2.1) and signed by two offline root keys.
//!
//! This module parses and serializes; it verifies nothing. A [`SignedKeySet`] holds the parsed
//! key set beside the root signatures over it, which the verifier checks before any key is used.

use core::fmt;

use crate::Algorithm;
use crate::alg::{ES384_SIGNATURE_LEN, ML_DSA_87_SIGNATURE_LEN};
use crate::base64url;
use crate::claims::check_lifetime;
use crate::json::{self, Json, Object, ObjectWriter};
use crate::jwk::{CompositePublicKey, Curve, EcPublicJwk, KeyError, MlDsa87PublicJwk};
use crate::kid::ServerKeyId;

/// The largest signed key set accepted, in bytes, checked before parsing.
///
/// One signing key, one encryption key and two root signatures come to about 11 KB; the limit
/// leaves room for the overlap of a rotation.
pub const MAX_KEY_SET_BYTES: usize = 32 * 1024;

/// The most JWKs a key set may hold. The two halves of a signing key count as two.
pub const MAX_KEY_SET_KEYS: usize = 8;

/// The most root signatures a signed key set may carry: the current roots and, during a root
/// rotation, the new ones.
pub const MAX_ROOT_SIGNATURES: usize = 4;

/// The longest a key set may be valid: `exp` no more than 7 days after `iat` (section "Root of
/// trust").
pub const KEY_SET_MAX_LIFETIME: u64 = 7 * 24 * 60 * 60;

/// The `typ` of every root signature's protected header, which separates root signatures from
/// every other signature: the ML-DSA-87 root signature has the empty context string, as the
/// registered JOSE algorithm requires (RFC 9964 section 5).
pub const KEY_SET_TYPE: &str = "vnd.elide.cloud#jwks+json";

/// The ML-DSA context string of the `ML-DSA-87` root signature: empty, as RFC 9964 section 5
/// requires of the JOSE algorithm, so standard JWS tooling or an HSM can make it. It is the one
/// ML-DSA signature of the specification with an empty context; [`KEY_SET_TYPE`], in the signed
/// protected header, separates it from every other signature (section "Root of trust").
pub const ROOT_ML_DSA_CONTEXT: &[u8] = b"";

/// The URI that precedes the signed key set in its DNS CERT record (section "CERT: the key set
/// in DNS").
pub const CERT_URI: &str = "https://elide.cloud/spec/signed-jwks/v1";

/// The CERT certificate type of the record: 253, URI private (RFC 4398 section 2.1).
pub const CERT_TYPE_URI_PRIVATE: u16 = 253;

/// The `use` and `alg` of a published key, which together say what it is for (table
/// "Published server keys").
const SIGNING_USE: &str = "sig";
const ENCRYPTION_USE: &str = "enc";

/// Why a key set, or its signed form, is not acceptable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeySetError {
  /// Over [`MAX_KEY_SET_BYTES`].
  #[error("key set too large")]
  TooLarge,
  /// Not the serialization the specification requires: bad JSON, a missing, extra or mistyped
  /// member, a bad header, a signature of the wrong length, or too many keys or signatures.
  #[error("malformed key set")]
  Malformed,
  /// A key that is not one of the published kinds, holds private material, or whose halves or
  /// `kid` values do not pair up as the specification requires.
  #[error("unacceptable key in key set")]
  Key,
  /// `exp` is not after `iat`, or more than [`KEY_SET_MAX_LIFETIME`] after it.
  #[error("key set lifetime out of range")]
  Lifetime,
}

/// The algorithm of a root signature: one is `ES384`, the other `ML-DSA-87` (section "Root of
/// trust").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RootAlgorithm {
  /// ECDSA P-384 with SHA-384, fixed-width R || S.
  Es384,
  /// Pure ML-DSA-87 with the empty context string: the JOSE `ML-DSA-87` algorithm (RFC 9964
  /// section 5).
  MlDsa87,
}

impl RootAlgorithm {
  /// The JWS `alg` value.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Es384 => "ES384",
      Self::MlDsa87 => "ML-DSA-87",
    }
  }

  /// The length of a signature, in bytes.
  #[must_use]
  pub const fn signature_len(self) -> usize {
    match self {
      Self::Es384 => ES384_SIGNATURE_LEN,
      Self::MlDsa87 => ML_DSA_87_SIGNATURE_LEN,
    }
  }

  fn parse(s: &str) -> Option<Self> {
    [Self::Es384, Self::MlDsa87].into_iter().find(|alg| alg.as_str() == s)
  }
}

/// An offline root public key, as it ships inside the client and server binaries.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RootKey {
  /// The ES384 root: an EC P-384 key.
  Es384(EcPublicJwk),
  /// The ML-DSA-87 root.
  MlDsa87(MlDsa87PublicJwk),
}

impl RootKey {
  /// The ES384 root key.
  ///
  /// # Errors
  ///
  /// Returns [`KeyError::Unsupported`] unless the key is on P-384.
  pub fn es384(key: EcPublicJwk) -> Result<Self, KeyError> {
    if key.crv() != Curve::P384 {
      return Err(KeyError::Unsupported);
    }
    Ok(Self::Es384(key))
  }

  /// The algorithm this root signs with.
  #[must_use]
  pub const fn alg(&self) -> RootAlgorithm {
    match self {
      Self::Es384(_) => RootAlgorithm::Es384,
      Self::MlDsa87(_) => RootAlgorithm::MlDsa87,
    }
  }

  /// The key's `kid`: its RFC 7638 SHA-256 thumbprint in base64url.
  #[must_use]
  pub fn kid(&self) -> String {
    base64url::encode(&match self {
      Self::Es384(key) => key.thumbprint(),
      Self::MlDsa87(key) => key.thumbprint(),
    })
  }

  /// The protected header of a signature by this root, as JSON: `typ`, `alg`, `kid`.
  #[must_use]
  pub fn protected_header(&self) -> String {
    ObjectWriter::new()
      .str("typ", KEY_SET_TYPE)
      .str("alg", self.alg().as_str())
      .str("kid", &self.kid())
      .finish()
  }
}

/// An issuer signing key: the `ES384+ML-DSA-87` composite key that signs access tokens, under
/// one `kid` shared by its two halves.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IssuerKey {
  kid: ServerKeyId,
  key: CompositePublicKey,
}

impl IssuerKey {
  /// Pairs a `kid` with its key.
  ///
  /// # Errors
  ///
  /// Returns [`KeySetError::Key`] unless the key is `ES384+ML-DSA-87`.
  pub fn new(kid: ServerKeyId, key: CompositePublicKey) -> Result<Self, KeySetError> {
    if key.alg() != Algorithm::Es384MlDsa87 {
      return Err(KeySetError::Key);
    }
    Ok(Self { kid, key })
  }

  /// The key's `kid`.
  #[must_use]
  pub const fn kid(&self) -> &ServerKeyId {
    &self.kid
  }

  /// The composite public key.
  #[must_use]
  pub const fn key(&self) -> &CompositePublicKey {
    &self.key
  }
}

/// A server encryption key: the EC P-384 key that `epy` is sealed to, with `alg` `HPKE-1`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EncryptionKey {
  kid: ServerKeyId,
  key: EcPublicJwk,
}

impl EncryptionKey {
  /// Pairs a `kid` with its key.
  ///
  /// # Errors
  ///
  /// Returns [`KeySetError::Key`] unless the key is on P-384.
  pub fn new(kid: ServerKeyId, key: EcPublicJwk) -> Result<Self, KeySetError> {
    if key.crv() != Curve::P384 {
      return Err(KeySetError::Key);
    }
    Ok(Self { kid, key })
  }

  /// The key's `kid`.
  #[must_use]
  pub const fn kid(&self) -> &ServerKeyId {
    &self.kid
  }

  /// The public key.
  #[must_use]
  pub const fn key(&self) -> &EcPublicJwk {
    &self.key
  }
}

/// The payload of a signed key set: a JWK Set (RFC 7517 section 5) with `iat` and `exp`
/// (section "Root of trust").
///
/// Serialized as `{"keys":[...],"iat":...,"exp":...}`, each signing key as its EC half then its
/// AKP half, then the encryption keys (table "Published server keys"). Every JWK carries `kid`
/// and `use`. The EC half of a signing key is `sig` with no `alg`, as a device key's EC half is;
/// the AKP half is `sig` with `alg` `ML-DSA-87` (RFC 9964 section 3); an encryption key is `enc`
/// with `alg` `HPKE-1`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeySet {
  iat: u64,
  exp: u64,
  signing: Vec<IssuerKey>,
  encryption: Vec<EncryptionKey>,
}

impl KeySet {
  /// A key set valid from `iat` to `exp`.
  ///
  /// # Errors
  ///
  /// Returns [`KeySetError::Lifetime`] for an out-of-range lifetime, [`KeySetError::Key`] when a
  /// `kid` is used twice, and [`KeySetError::Malformed`] for an empty set or one with more than
  /// [`MAX_KEY_SET_KEYS`] JWKs.
  pub fn new(iat: u64, exp: u64, signing: Vec<IssuerKey>, encryption: Vec<EncryptionKey>) -> Result<Self, KeySetError> {
    let set = Self {
      iat,
      exp,
      signing,
      encryption,
    };
    set.validate()?;
    Ok(set)
  }

  /// Parses the payload of a signed key set.
  ///
  /// Members other than `keys`, `iat` and `exp` are ignored, and so are JWK members other than
  /// those the key kind defines, except private key members, which are rejected.
  ///
  /// # Errors
  ///
  /// Returns a [`KeySetError`] for anything the specification does not allow.
  pub fn from_json(json: &[u8]) -> Result<Self, KeySetError> {
    let object = json::parse_object(json).map_err(|_| KeySetError::Malformed)?;
    let elements = object.array("keys").map_err(|_| KeySetError::Malformed)?;
    if elements.is_empty() || elements.len() > MAX_KEY_SET_KEYS {
      return Err(KeySetError::Malformed);
    }
    let mut halves: Vec<(ServerKeyId, Option<EcPublicJwk>, Option<MlDsa87PublicJwk>)> = Vec::new();
    let mut encryption = Vec::new();
    for element in elements {
      let Json::Object(jwk) = element else {
        return Err(KeySetError::Malformed);
      };
      match published_key(jwk)? {
        Published::Encryption(key) => encryption.push(key),
        Published::SigningEc(kid, ec) => match halves.iter_mut().find(|(k, _, _)| *k == kid) {
          Some((_, slot @ None, _)) => *slot = Some(ec),
          Some(_) => return Err(KeySetError::Key),
          None => halves.push((kid, Some(ec), None)),
        },
        Published::SigningPq(kid, pq) => match halves.iter_mut().find(|(k, _, _)| *k == kid) {
          Some((_, _, slot @ None)) => *slot = Some(pq),
          Some(_) => return Err(KeySetError::Key),
          None => halves.push((kid, None, Some(pq))),
        },
      }
    }
    let signing = halves
      .into_iter()
      .map(|(kid, ec, pq)| {
        let (Some(ec), Some(pq)) = (ec, pq) else {
          return Err(KeySetError::Key);
        };
        let key = CompositePublicKey::new(Algorithm::Es384MlDsa87, ec, pq).map_err(|_| KeySetError::Key)?;
        IssuerKey::new(kid, key)
      })
      .collect::<Result<Vec<_>, _>>()?;
    Self::new(
      object.uint("iat").map_err(|_| KeySetError::Malformed)?,
      object.uint("exp").map_err(|_| KeySetError::Malformed)?,
      signing,
      encryption,
    )
  }

  fn validate(&self) -> Result<(), KeySetError> {
    check_lifetime(self.iat, self.exp, KEY_SET_MAX_LIFETIME).map_err(|_| KeySetError::Lifetime)?;
    let jwks = self
      .signing
      .len()
      .saturating_mul(2)
      .saturating_add(self.encryption.len());
    if jwks == 0 || jwks > MAX_KEY_SET_KEYS {
      return Err(KeySetError::Malformed);
    }
    let kids: Vec<&ServerKeyId> = self
      .signing
      .iter()
      .map(IssuerKey::kid)
      .chain(self.encryption.iter().map(EncryptionKey::kid))
      .collect();
    for (index, kid) in kids.iter().enumerate() {
      if kids.iter().skip(index.saturating_add(1)).any(|other| other == kid) {
        return Err(KeySetError::Key);
      }
    }
    Ok(())
  }

  /// When the set was issued, in seconds since the epoch.
  #[must_use]
  pub const fn iat(&self) -> u64 {
    self.iat
  }

  /// When the set expires, in seconds since the epoch.
  #[must_use]
  pub const fn exp(&self) -> u64 {
    self.exp
  }

  /// The access token signing keys.
  #[must_use]
  pub fn signing_keys(&self) -> &[IssuerKey] {
    &self.signing
  }

  /// The `epy` encryption keys.
  #[must_use]
  pub fn encryption_keys(&self) -> &[EncryptionKey] {
    &self.encryption
  }

  /// The signing key with this `kid`.
  #[must_use]
  pub fn signing_key(&self, kid: &ServerKeyId) -> Option<&IssuerKey> {
    self.signing.iter().find(|key| key.kid() == kid)
  }

  /// The encryption key with this `kid`.
  #[must_use]
  pub fn encryption_key(&self, kid: &ServerKeyId) -> Option<&EncryptionKey> {
    self.encryption.iter().find(|key| key.kid() == kid)
  }

  /// The payload as compact JSON, in the member order described on [`KeySet`].
  #[must_use]
  pub fn to_json(&self) -> String {
    ObjectWriter::new()
      .objects("keys", self.jwks())
      .uint("iat", self.iat)
      .uint("exp", self.exp)
      .finish()
  }

  /// The plain JWK Set served at `jwks_uri` (section "Root of trust"): the same keys as
  /// [`Self::to_json`], in the same order, under `keys` alone, without `iat` and `exp`.
  ///
  /// It is for tooling and debugging. Nothing signs it, and Elide clients and servers never trust
  /// it alone.
  #[must_use]
  pub fn to_jwks_json(&self) -> String {
    ObjectWriter::new().objects("keys", self.jwks()).finish()
  }

  /// Every published JWK, in document order.
  fn jwks(&self) -> impl Iterator<Item = ObjectWriter> + '_ {
    let signing = self.signing.iter().flat_map(|key| {
      let ec = key.key.ec();
      let pq = key.key.pq();
      [
        ObjectWriter::new()
          .str("kty", "EC")
          .str("crv", ec.crv().as_str())
          .str("x", &base64url::encode(ec.x()))
          .str("y", &base64url::encode(ec.y()))
          .str("kid", key.kid.as_str())
          .str("use", SIGNING_USE),
        ObjectWriter::new()
          .str("kty", "AKP")
          .str("alg", RootAlgorithm::MlDsa87.as_str())
          .str("pub", &base64url::encode(pq.public_key()))
          .str("kid", key.kid.as_str())
          .str("use", SIGNING_USE),
      ]
    });
    let encryption = self.encryption.iter().map(|key| {
      ObjectWriter::new()
        .str("kty", "EC")
        .str("crv", key.key.crv().as_str())
        .str("x", &base64url::encode(key.key.x()))
        .str("y", &base64url::encode(key.key.y()))
        .str("kid", key.kid.as_str())
        .str("use", ENCRYPTION_USE)
        .str("alg", Algorithm::Hpke1.as_str())
    });
    signing.chain(encryption)
  }
}

/// One JWK of a key set, classified by `kty`, `use` and `alg`. The EC half of a signing key
/// carries no `alg`, so a JOSE library cannot take it for a stand-alone `ES384` key.
enum Published {
  SigningEc(ServerKeyId, EcPublicJwk),
  SigningPq(ServerKeyId, MlDsa87PublicJwk),
  Encryption(EncryptionKey),
}

fn published_key(jwk: &Object) -> Result<Published, KeySetError> {
  let member = |name| jwk.str(name).map_err(|_| KeySetError::Malformed);
  let kid: ServerKeyId = member("kid")?.parse().map_err(|_| KeySetError::Malformed)?;
  let key_error = |error| match error {
    KeyError::Malformed => KeySetError::Malformed,
    _ => KeySetError::Key,
  };
  let alg = jwk.opt_str("alg").map_err(|_| KeySetError::Malformed)?;
  match (member("kty")?, member("use")?, alg) {
    ("EC", SIGNING_USE, None) => {
      let ec = EcPublicJwk::from_object(jwk).map_err(key_error)?;
      if ec.crv() != Curve::P384 {
        return Err(KeySetError::Key);
      }
      Ok(Published::SigningEc(kid, ec))
    }
    ("AKP", SIGNING_USE, Some(_)) => Ok(Published::SigningPq(
      kid,
      MlDsa87PublicJwk::from_object(jwk).map_err(key_error)?,
    )),
    ("EC", ENCRYPTION_USE, Some(alg)) if alg == Algorithm::Hpke1.as_str() => Ok(Published::Encryption(
      EncryptionKey::new(kid, EcPublicJwk::from_object(jwk).map_err(key_error)?)?,
    )),
    _ => Err(KeySetError::Key),
  }
}

/// One root signature of a signed key set, parsed and not verified.
#[derive(Clone, PartialEq, Eq)]
pub struct RootSignature {
  alg: RootAlgorithm,
  kid: String,
  protected: String,
  signature: Vec<u8>,
}

impl RootSignature {
  /// The signature's algorithm, from its protected header.
  #[must_use]
  pub const fn alg(&self) -> RootAlgorithm {
    self.alg
  }

  /// The `kid` of the root key that made it: the root's RFC 7638 thumbprint in base64url.
  #[must_use]
  pub fn kid(&self) -> &str {
    &self.kid
  }

  /// The signature bytes, of exactly [`RootAlgorithm::signature_len`].
  #[must_use]
  pub fn signature(&self) -> &[u8] {
    &self.signature
  }
}

impl fmt::Debug for RootSignature {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RootSignature")
      .field("alg", &self.alg)
      .field("kid", &self.kid)
      .finish_non_exhaustive()
  }
}

/// A signed key set, parsed and **not verified**: the key set and the root signatures over it.
///
/// The serialization is exactly `{"payload":...,"signatures":[{"protected":...,"signature":...}]}`
/// with no unprotected `header` and no other member. Each protected header holds exactly `typ`
/// ([`KEY_SET_TYPE`]), `alg` and `kid`.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedKeySet {
  payload: String,
  signatures: Vec<RootSignature>,
  key_set: KeySet,
}

impl SignedKeySet {
  /// Parses a signed key set, checking its size before anything else.
  ///
  /// # Errors
  ///
  /// Returns [`KeySetError::TooLarge`] over [`MAX_KEY_SET_BYTES`], and another [`KeySetError`]
  /// for anything the specification does not allow, in the serialization or in the key set.
  pub fn parse(bytes: &[u8]) -> Result<Self, KeySetError> {
    if bytes.len() > MAX_KEY_SET_BYTES {
      return Err(KeySetError::TooLarge);
    }
    let object = json::parse_object(bytes).map_err(|_| KeySetError::Malformed)?;
    exactly(&object, &["payload", "signatures"])?;
    let payload = object.str("payload").map_err(|_| KeySetError::Malformed)?;
    let key_set = KeySet::from_json(&base64url::decode(payload).map_err(|_| KeySetError::Malformed)?)?;
    let elements = object.array("signatures").map_err(|_| KeySetError::Malformed)?;
    if elements.is_empty() || elements.len() > MAX_ROOT_SIGNATURES {
      return Err(KeySetError::Malformed);
    }
    let signatures = elements.iter().map(root_signature).collect::<Result<Vec<_>, _>>()?;
    for (index, signature) in signatures.iter().enumerate() {
      if signatures
        .iter()
        .skip(index.saturating_add(1))
        .any(|other| other.kid == signature.kid)
      {
        return Err(KeySetError::Malformed);
      }
    }
    Ok(Self {
      payload: payload.to_owned(),
      signatures,
      key_set,
    })
  }

  /// Serializes a signed key set from its payload text (base64url of [`KeySet::to_json`]) and
  /// `(protected, signature)` pairs, both base64url, as the issuer assembles it.
  #[must_use]
  pub fn serialize(payload: &str, signatures: &[(&str, &str)]) -> String {
    ObjectWriter::new()
      .str("payload", payload)
      .objects(
        "signatures",
        signatures.iter().map(|(protected, signature)| {
          ObjectWriter::new()
            .str("protected", protected)
            .str("signature", signature)
        }),
      )
      .finish()
  }

  /// The root signatures, in document order.
  #[must_use]
  pub fn signatures(&self) -> &[RootSignature] {
    &self.signatures
  }

  /// What `signature` signs: `protected || '.' || payload`, as they appear in the document
  /// (RFC 7515 section 5.1).
  #[must_use]
  pub fn signing_input(&self, signature: &RootSignature) -> Vec<u8> {
    [signature.protected.as_bytes(), b".", self.payload.as_bytes()].concat()
  }

  /// The key set, **not verified**: for the verifier, after it has checked the signatures.
  #[must_use]
  pub const fn key_set_unverified(&self) -> &KeySet {
    &self.key_set
  }

  /// The key set by value, **not verified**.
  #[must_use]
  pub fn into_key_set_unverified(self) -> KeySet {
    self.key_set
  }
}

impl fmt::Debug for SignedKeySet {
  /// Shows only the signatures: nothing is verified.
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SignedKeySet")
      .field("signatures", &self.signatures)
      .finish_non_exhaustive()
  }
}

/// The object's members must be exactly `names`.
fn exactly(object: &Object, names: &[&str]) -> Result<(), KeySetError> {
  if object.names().count() == names.len() && names.iter().all(|name| object.contains(name)) {
    Ok(())
  } else {
    Err(KeySetError::Malformed)
  }
}

fn root_signature(element: &Json) -> Result<RootSignature, KeySetError> {
  let Json::Object(object) = element else {
    return Err(KeySetError::Malformed);
  };
  exactly(object, &["protected", "signature"])?;
  let member = |object: &Object, name| object.str(name).map(str::to_owned).map_err(|_| KeySetError::Malformed);
  let protected = member(object, "protected")?;
  let header = json::parse_object(&base64url::decode(&protected).map_err(|_| KeySetError::Malformed)?)
    .map_err(|_| KeySetError::Malformed)?;
  exactly(&header, &["typ", "alg", "kid"])?;
  if member(&header, "typ")? != KEY_SET_TYPE {
    return Err(KeySetError::Malformed);
  }
  let alg = RootAlgorithm::parse(&member(&header, "alg")?).ok_or(KeySetError::Malformed)?;
  let kid = member(&header, "kid")?;
  if base64url::decode(&kid).map_or(true, |thumbprint| thumbprint.len() != 32) {
    return Err(KeySetError::Malformed);
  }
  let signature = base64url::decode(&member(object, "signature")?).map_err(|_| KeySetError::Malformed)?;
  if signature.len() != alg.signature_len() {
    return Err(KeySetError::Malformed);
  }
  Ok(RootSignature {
    alg,
    kid,
    protected,
    signature,
  })
}

/// The RDATA of the DNS CERT record that carries `document`, the exact bytes served at
/// `signed_jwks_uri` (section "CERT: the key set in DNS"): certificate type 253, key tag 0,
/// algorithm 0, then [`CERT_URI`], a NUL byte, and the document. The inverse of
/// [`key_set_from_cert_rdata`].
///
/// # Errors
///
/// Returns [`KeySetError::Malformed`] for an empty document and [`KeySetError::TooLarge`] for one
/// over [`MAX_KEY_SET_BYTES`].
pub fn cert_rdata(document: &[u8]) -> Result<Vec<u8>, KeySetError> {
  if document.is_empty() {
    return Err(KeySetError::Malformed);
  }
  if document.len() > MAX_KEY_SET_BYTES {
    return Err(KeySetError::TooLarge);
  }
  let [high, low] = CERT_TYPE_URI_PRIVATE.to_be_bytes();
  Ok([&[high, low, 0, 0, 0][..], CERT_URI.as_bytes(), &[0], document].concat())
}

/// The signed key set bytes from the RDATA of its DNS CERT record (section "CERT: the key set in
/// DNS"): certificate type 253, key tag 0, algorithm 0, then [`CERT_URI`], a NUL byte, and the
/// exact bytes served at `signed_jwks_uri`. Verify them as the HTTPS copy.
///
/// # Errors
///
/// Returns [`KeySetError::Malformed`] when the record is not in that form or holds nothing
/// after the URI, and [`KeySetError::TooLarge`] when what follows is over
/// [`MAX_KEY_SET_BYTES`].
pub fn key_set_from_cert_rdata(rdata: &[u8]) -> Result<&[u8], KeySetError> {
  let [high, low] = CERT_TYPE_URI_PRIVATE.to_be_bytes();
  let bytes = rdata
    .strip_prefix(&[high, low, 0, 0, 0][..])
    .and_then(|rest| rest.strip_prefix(CERT_URI.as_bytes()))
    .and_then(|rest| rest.strip_prefix(&[0][..]))
    .ok_or(KeySetError::Malformed)?;
  if bytes.is_empty() {
    return Err(KeySetError::Malformed);
  }
  if bytes.len() > MAX_KEY_SET_BYTES {
    return Err(KeySetError::TooLarge);
  }
  Ok(bytes)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::alg::ML_DSA_87_PUBLIC_KEY_LEN;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const IAT: u64 = 1_797_019_740;

  fn p384(byte: u8) -> EcPublicJwk {
    EcPublicJwk::new(Curve::P384, &[byte; 48], &[byte; 48]).unwrap()
  }

  fn pq(byte: u8) -> MlDsa87PublicJwk {
    MlDsa87PublicJwk::new(&[byte; ML_DSA_87_PUBLIC_KEY_LEN]).unwrap()
  }

  fn kid(text: &str) -> ServerKeyId {
    text.parse().unwrap()
  }

  fn set() -> KeySet {
    let signing = CompositePublicKey::new(Algorithm::Es384MlDsa87, p384(1), pq(2)).unwrap();
    KeySet::new(
      IAT,
      IAT + 86_400,
      vec![IssuerKey::new(kid("srv-sig-2026-12"), signing).unwrap()],
      vec![EncryptionKey::new(kid("srv-enc-2026-12"), p384(3)).unwrap()],
    )
    .unwrap()
  }

  /// A set of one encryption key: no ML-DSA key to encode or parse, for the cases that are not
  /// about the keys.
  fn small_set() -> KeySet {
    KeySet::new(
      IAT,
      IAT + 86_400,
      Vec::new(),
      vec![EncryptionKey::new(kid("srv-enc-2026-12"), p384(3)).unwrap()],
    )
    .unwrap()
  }

  fn roots() -> [RootKey; 2] {
    [RootKey::es384(p384(9)).unwrap(), RootKey::MlDsa87(pq(8))]
  }

  /// A signed key set with fake signature bytes of the right lengths.
  fn signed(payload_json: &str, headers: &[String]) -> String {
    let payload = base64url::encode(payload_json.as_bytes());
    let pairs: Vec<(String, String)> = headers
      .iter()
      .map(|header| {
        let len = if header.contains(r#""alg":"ML-DSA-87""#) {
          4627
        } else {
          96
        };
        (base64url::encode(header.as_bytes()), base64url::encode(&vec![5; len]))
      })
      .collect();
    let refs: Vec<(&str, &str)> = pairs.iter().map(|(p, s)| (p.as_str(), s.as_str())).collect();
    SignedKeySet::serialize(&payload, &refs)
  }

  #[test]
  fn round_trips_in_the_published_member_order() {
    let set = set();
    let json = set.to_json();
    assert!(
      json.starts_with(r#"{"keys":[{"kty":"EC","crv":"P-384","x":""#),
      "{json}"
    );
    assert!(json.contains(r#""kid":"srv-sig-2026-12","use":"sig"},{"kty":"AKP","alg":"ML-DSA-87","pub":""#));
    assert!(
      json.ends_with(r#""kid":"srv-enc-2026-12","use":"enc","alg":"HPKE-1"}],"iat":1797019740,"exp":1797106140}"#)
    );
    assert_eq!(KeySet::from_json(json.as_bytes()), Ok(set.clone()));
    assert_eq!(set.signing_key(&kid("srv-sig-2026-12")).unwrap().key().pq(), &pq(2));
    assert_eq!(set.encryption_key(&kid("srv-enc-2026-12")).unwrap().key(), &p384(3));
    assert_eq!(set.signing_key(&kid("srv-enc-2026-12")), None);
    assert_eq!(set.encryption_key(&kid("srv-sig-2026-12")), None);
    assert_eq!((set.iat(), set.exp()), (IAT, IAT + 86_400));
  }

  #[test]
  fn the_plain_jwks_has_the_same_keys_without_iat_and_exp() {
    let set = set();
    let json = set.to_json();
    let plain = set.to_jwks_json();
    let suffix = format!(r#","iat":{IAT},"exp":{}}}"#, IAT + 86_400);
    assert_eq!(json.strip_suffix(&suffix).map(|keys| format!("{keys}}}")), Some(plain));
  }

  #[test]
  fn root_keys_name_themselves_by_thumbprint() {
    let [es, ml] = roots();
    assert_eq!(es.alg(), RootAlgorithm::Es384);
    assert_eq!(ml.alg(), RootAlgorithm::MlDsa87);
    assert_eq!(es.kid(), base64url::encode(&p384(9).thumbprint()));
    assert_eq!(ml.kid(), base64url::encode(&pq(8).thumbprint()));
    assert_eq!(
      es.protected_header(),
      format!(
        r#"{{"typ":"vnd.elide.cloud#jwks+json","alg":"ES384","kid":"{}"}}"#,
        es.kid()
      )
    );
    let p256 = EcPublicJwk::new(Curve::P256, &[1; 32], &[1; 32]).unwrap();
    assert_eq!(RootKey::es384(p256), Err(KeyError::Unsupported));
  }

  #[test]
  fn parses_a_signed_set() {
    // Under Miri, base64 and SHA-256 cost about 5 ms a byte, and an ML-DSA key or signature is
    // several kilobytes: there the set is the one-key set and only the ES384 root signs, and
    // `round_trips_in_the_published_member_order` parses the ML-DSA key instead.
    let set = if cfg!(miri) { small_set() } else { set() };
    let json = set.to_json();
    let [es, ml] = roots();
    let es_header = es.protected_header();
    let headers = if cfg!(miri) {
      vec![es_header]
    } else {
      vec![es_header, ml.protected_header()]
    };
    let text = signed(&json, &headers);
    let parsed = SignedKeySet::parse(text.as_bytes()).unwrap();
    assert_eq!(parsed.key_set_unverified(), &set);
    let signatures = parsed.signatures();
    assert_eq!(signatures.len(), headers.len());
    assert_eq!(
      (signatures[0].alg(), signatures[0].kid()),
      (RootAlgorithm::Es384, es.kid().as_str())
    );
    assert_eq!(signatures[0].signature().len(), 96);
    if !cfg!(miri) {
      assert_eq!(
        (signatures[1].alg(), signatures[1].kid()),
        (RootAlgorithm::MlDsa87, ml.kid().as_str())
      );
      assert_eq!(signatures[1].signature().len(), 4627);
    }
    let input = parsed.signing_input(&signatures[0]);
    let expected = format!(
      "{}.{}",
      base64url::encode(es.protected_header().as_bytes()),
      base64url::encode(json.as_bytes())
    );
    assert_eq!(input, expected.as_bytes());
    assert!(format!("{parsed:?}").starts_with("SignedKeySet"));
    assert_eq!(parsed.into_key_set_unverified(), set);
  }

  #[test]
  fn key_set_rejections() {
    let json = set().to_json();
    let cases = [
      // The halves of a signing key must pair up under one kid.
      (
        r#""kid":"srv-sig-2026-12","use":"sig"},{"kty":"AKP""#,
        r#""kid":"srv-sig-2026-11","use":"sig"},{"kty":"AKP""#,
        KeySetError::Key,
      ),
      (r#""use":"enc""#, r#""use":"sig""#, KeySetError::Key),
      (
        r#""kid":"srv-enc-2026-12""#,
        r#""kid":"srv-sig-2026-12""#,
        KeySetError::Key,
      ),
      (r#""alg":"HPKE-1""#, r#""alg":"ECDH-ES""#, KeySetError::Key),
      (r#""crv":"P-384""#, r#""crv":"P-256""#, KeySetError::Key),
      (r#"{"kty":"AKP","#, r#"{"kty":"AKP","priv":"AA","#, KeySetError::Key),
      (r#""kty":"EC","crv""#, r#""kty":"EC","d":"AA","crv""#, KeySetError::Key),
      (r#""kty":"AKP""#, r#""kty":"OKP""#, KeySetError::Key),
      // The EC half carries no `alg`, and the AKP half exactly `ML-DSA-87`.
      (
        r#""use":"sig"},{"kty":"AKP""#,
        r#""use":"sig","alg":"ES384"},{"kty":"AKP""#,
        KeySetError::Key,
      ),
      (
        r#""use":"sig"},{"kty":"AKP""#,
        r#""use":"sig","alg":"ES384+ML-DSA-87"},{"kty":"AKP""#,
        KeySetError::Key,
      ),
      (r#""alg":"ML-DSA-87""#, r#""alg":"ES384+ML-DSA-87""#, KeySetError::Key),
      (r#""alg":"ML-DSA-87""#, r#""alg":"ML-DSA-65""#, KeySetError::Key),
      (r#""kty":"AKP","alg":"ML-DSA-87","#, r#""kty":"AKP","#, KeySetError::Key),
      (r#","use":"enc""#, "", KeySetError::Malformed),
      (r#""kid":"srv-enc-2026-12""#, r#""kid":"dk:x""#, KeySetError::Malformed),
      (r#""iat":1797019740"#, r#""iat":"1797019740""#, KeySetError::Malformed),
      (r#""exp":1797106140"#, r#""exp":1797019740"#, KeySetError::Lifetime),
      (r#""exp":1797106140"#, r#""exp":1797624541"#, KeySetError::Lifetime),
      (r#"{"keys":["#, r#"{"keys":[1,"#, KeySetError::Malformed),
      (r#"{"keys":["#, r#"{"x":1,"x":2,"keys":["#, KeySetError::Malformed),
    ];
    // Each case parses about 4 KB of JSON with an ML-DSA key, which takes tens of seconds under
    // Miri.
    let run = if cfg!(miri) { 2 } else { cases.len() };
    for (from, to, error) in cases.into_iter().take(run) {
      let bad = json.replacen(from, to, 1);
      assert_ne!(bad, json, "{from}");
      assert_eq!(KeySet::from_json(bad.as_bytes()), Err(error), "{to}");
    }
    // Unknown members are ignored, at both levels.
    let extra = json.replacen(r#""use":"enc""#, r#""use":"enc","key_ops":["encrypt"]"#, 1);
    assert_eq!(
      KeySet::from_json(extra.replacen("{\"keys\"", "{\"note\":1,\"keys\"", 1).as_bytes()),
      Ok(set())
    );
    assert_eq!(
      KeySet::from_json(br#"{"keys":[],"iat":1,"exp":2}"#),
      Err(KeySetError::Malformed)
    );
  }

  #[test]
  fn sets_are_bounded() {
    let encryption: Vec<EncryptionKey> = (0..9)
      .map(|i| EncryptionKey::new(kid(&format!("srv-enc-{i}")), p384(3)).unwrap())
      .collect();
    assert_eq!(
      KeySet::new(IAT, IAT + 1, Vec::new(), encryption.clone()).err(),
      Some(KeySetError::Malformed)
    );
    let eight = encryption.into_iter().take(8).collect();
    assert!(KeySet::new(IAT, IAT + 1, Vec::new(), eight).is_ok());
    assert_eq!(
      KeySet::new(IAT, IAT + 1, Vec::new(), Vec::new()).err(),
      Some(KeySetError::Malformed)
    );
    let es256 = CompositePublicKey::new(
      Algorithm::Es256MlDsa87,
      EcPublicJwk::new(Curve::P256, &[1; 32], &[1; 32]).unwrap(),
      pq(2),
    )
    .unwrap();
    assert_eq!(IssuerKey::new(kid("s"), es256).err(), Some(KeySetError::Key));
    let p256 = EcPublicJwk::new(Curve::P256, &[1; 32], &[1; 32]).unwrap();
    assert_eq!(EncryptionKey::new(kid("e"), p256).err(), Some(KeySetError::Key));
  }

  #[test]
  fn signed_set_rejections() {
    // The payload is parsed before the signatures, so every case here carries the one-key set:
    // the full set's ML-DSA key would cost tens of seconds per case under Miri. The one case
    // that needs an ML-DSA root, and its 4627-byte signature, runs natively only.
    let json = small_set().to_json();
    let [es, ml] = roots();
    let es_header = es.protected_header();
    let good = signed(&json, core::slice::from_ref(&es_header));
    assert!(SignedKeySet::parse(good.as_bytes()).is_ok());
    assert_eq!(
      SignedKeySet::parse(&vec![b' '; MAX_KEY_SET_BYTES + 1]).err(),
      Some(KeySetError::TooLarge)
    );
    let mut header_cases: Vec<Vec<String>> = vec![
      Vec::new(),
      vec![es_header.clone(); 2],
      vec![es_header.clone(), es_header.replace("ES384", "ES256")],
      vec![es_header.replace(r#""typ":"vnd.elide.cloud#jwks+json""#, r#""typ":"JWT""#)],
      vec![es_header.replace(r#","kid""#, r#","crit":["b64"],"kid""#)],
      vec![es_header.replace(&es.kid(), "srv-root")],
      vec![es_header.replace(r#""alg":"ES384""#, r#""alg":"ES384+ML-DSA-87""#)],
      vec![es_header.replace(r#""typ":"vnd.elide.cloud#jwks+json","#, "")],
    ];
    if !cfg!(miri) {
      // Four signatures are allowed, but not one with an unknown `alg` among them.
      let ml_header = ml.protected_header();
      header_cases.push(vec![
        es_header.clone(),
        ml_header.clone(),
        es_header.replace("ES384", "ES256"),
        ml_header,
      ]);
    }
    // Under Miri each case still takes about a second: there a sample runs, one of each kind.
    let sample = |all: usize| if cfg!(miri) { 3 } else { all };
    let run = sample(header_cases.len());
    for headers in header_cases.into_iter().take(run) {
      assert_eq!(
        SignedKeySet::parse(signed(&json, &headers).as_bytes()).err(),
        Some(KeySetError::Malformed),
        "{headers:?}"
      );
    }
    let five: Vec<String> = (0..5).map(|_| es_header.clone()).collect();
    assert_eq!(
      SignedKeySet::parse(signed(&json, &five).as_bytes()).err(),
      Some(KeySetError::Malformed)
    );
    let edits = [
      (r#"{"payload""#, r#"{"header":{},"payload""#),
      (r#""protected""#, r#""header":{"alg":"ES384"},"protected""#),
      (r#""signatures":["#, r#""signatures":[1,"#),
      (r#"{"payload":""#, r#"{"payload":"!"#),
      (r#"{"payload":""#, r#"{"payload":"eyJ9"#),
      // An ES384 signature of the ML-DSA length.
      (r#""signature":"BQUF"#, r#""signature":"BQUFBQUF"#),
    ];
    for (from, to) in edits.into_iter().take(sample(edits.len())) {
      let bad = good.replacen(from, to, 1);
      assert_ne!(bad, good, "{from}");
      assert_eq!(
        SignedKeySet::parse(bad.as_bytes()).err(),
        Some(KeySetError::Malformed),
        "{to}"
      );
    }
    let bad_set = json.replacen(r#""use":"enc""#, r#""use":"sig""#, 1);
    assert_ne!(bad_set, json);
    assert_eq!(
      SignedKeySet::parse(signed(&bad_set, core::slice::from_ref(&es_header)).as_bytes()).err(),
      Some(KeySetError::Key)
    );
  }

  #[test]
  fn the_cert_record_wraps_the_exact_bytes() {
    let set = b"{\"payload\":\"\"}";
    let rdata = [&[0, 253, 0, 0, 0][..], CERT_URI.as_bytes(), &[0], set].concat();
    assert_eq!(key_set_from_cert_rdata(&rdata), Ok(&set[..]));
    assert_eq!(cert_rdata(set), Ok(rdata));
    assert_eq!(cert_rdata(b""), Err(KeySetError::Malformed));
    assert_eq!(
      cert_rdata(&vec![b' '; MAX_KEY_SET_BYTES]).map(|rdata| rdata.len()),
      Ok(MAX_KEY_SET_BYTES + 45)
    );
    assert_eq!(
      cert_rdata(&vec![b' '; MAX_KEY_SET_BYTES + 1]),
      Err(KeySetError::TooLarge)
    );
    for bad in [
      [&[0, 254, 0, 0, 0][..], CERT_URI.as_bytes(), &[0], set].concat(),
      [&[0, 253, 0, 1, 0][..], CERT_URI.as_bytes(), &[0], set].concat(),
      [&[0, 253, 0, 0, 8][..], CERT_URI.as_bytes(), &[0], set].concat(),
      [
        &[0, 253, 0, 0, 0][..],
        b"https://elide.cloud/spec/signed-jwks/v2",
        &[0],
        set,
      ]
      .concat(),
      [&[0, 253, 0, 0, 0][..], CERT_URI.as_bytes(), set].concat(),
      [&[0, 253, 0, 0, 0][..], CERT_URI.as_bytes(), &[0]].concat(),
      Vec::new(),
    ] {
      assert_eq!(key_set_from_cert_rdata(&bad), Err(KeySetError::Malformed));
    }
    let huge = [
      &[0, 253, 0, 0, 0][..],
      CERT_URI.as_bytes(),
      &[0],
      &vec![b' '; MAX_KEY_SET_BYTES + 1],
    ]
    .concat();
    assert_eq!(key_set_from_cert_rdata(&huge), Err(KeySetError::TooLarge));
  }
}
