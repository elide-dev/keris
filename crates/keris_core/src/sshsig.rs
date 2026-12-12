//! SSHSIG, the signature format of `ssh-keygen -Y sign` (OpenSSH `PROTOCOL.sshsig`), as SSH
//! tokens and enrollment statements carry it in their JWS signature (section "SSH token",
//! section "Enrollment rules").
//!
//! ```text
//! byte[6]  "SSHSIG"
//! uint32   1
//! string   public key blob
//! string   namespace        ("jwt@elide.cloud" or "enroll@elide.cloud")
//! string   reserved         (empty)
//! string   hash algorithm   ("sha512")
//! string   signature blob
//! ```
//!
//! The SSH key does not sign the message itself but [`signed_data`]: the magic, namespace,
//! reserved field, hash algorithm and SHA-512 of the message. This module only encodes and
//! parses; signature verification belongs to the verifier.

use core::fmt;
use core::str::FromStr;

use crate::alg::Algorithm;
use crate::base64url;
use crate::hash::sha512;
use crate::kid::SshFingerprint;
use crate::typ::TokenType;

const MAGIC: &[u8; 6] = b"SSHSIG";
const VERSION: u32 = 1;
/// The SSHSIG namespace of SSH tokens.
pub const JWT_NAMESPACE: &str = "jwt@elide.cloud";
/// The SSHSIG namespace of enrollment statements.
pub const ENROLL_NAMESPACE: &str = "enroll@elide.cloud";
/// The only hash algorithm this specification allows inside an SSHSIG.
pub const HASH_ALGORITHM: &str = "sha512";
/// The largest field accepted inside an SSHSIG, in bytes. Every real field is far smaller, and
/// a whole token is at most 12 KiB.
const MAX_FIELD_LEN: usize = 16 * 1024;
/// The smallest RSA modulus the specification accepts, in bits.
pub const MIN_RSA_BITS: usize = 3072;
/// The largest RSA modulus the specification accepts, in bits (section "Enrollment rules"):
/// verification cost grows with the modulus, and no real SSH key is larger.
pub const MAX_RSA_BITS: usize = 8192;

/// Why bytes are not an acceptable SSHSIG, SSH public key or SSH signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SshsigError {
  /// Truncated, trailing bytes, wrong magic or version, a non-empty reserved field, or a
  /// malformed key or signature blob.
  #[error("malformed SSH signature")]
  Malformed,
  /// The namespace is not one of this specification's.
  #[error("SSH signature has the wrong namespace")]
  Namespace,
  /// The hash algorithm is not `sha512`.
  #[error("SSH signature has the wrong hash algorithm")]
  HashAlgorithm,
  /// The key type is not allowed, or an RSA key is outside 3072 to 8192 bits.
  #[error("SSH key type is not allowed")]
  KeyType,
  /// The signature algorithm does not belong to the key type, such as `ssh-rsa` (SHA-1) for an
  /// RSA key.
  #[error("SSH signature algorithm does not match the key")]
  SignatureAlgorithm,
}

/// An SSHSIG namespace of this specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Namespace {
  /// `jwt@elide.cloud`, for SSH tokens.
  Jwt,
  /// `enroll@elide.cloud`, for enrollment statements.
  Enroll,
}

impl Namespace {
  /// The namespace string.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Jwt => JWT_NAMESPACE,
      Self::Enroll => ENROLL_NAMESPACE,
    }
  }

  /// The namespace an SSH-signed token of type `typ` must use, or `None` for a type the SSH key
  /// never signs.
  #[must_use]
  pub const fn for_token_type(typ: TokenType) -> Option<Self> {
    match typ {
      TokenType::Ssh => Some(Self::Jwt),
      TokenType::Enrollment => Some(Self::Enroll),
      _ => None,
    }
  }

  fn parse(bytes: &[u8]) -> Result<Self, SshsigError> {
    [Self::Jwt, Self::Enroll]
      .into_iter()
      .find(|ns| ns.as_str().as_bytes() == bytes)
      .ok_or(SshsigError::Namespace)
  }
}

impl fmt::Display for Namespace {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}

/// The bytes an SSH key signs for an SSHSIG over `message`:
/// `"SSHSIG" || string(namespace) || string("") || string("sha512") || string(SHA-512(message))`.
#[must_use]
pub fn signed_data(namespace: Namespace, message: &[u8]) -> Vec<u8> {
  let mut out = MAGIC.to_vec();
  write_string(&mut out, namespace.as_str().as_bytes());
  write_string(&mut out, b"");
  write_string(&mut out, HASH_ALGORITHM.as_bytes());
  write_string(&mut out, &sha512(message));
  out
}

/// An SSH public key of a type this specification allows, as its wire-format blob.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SshPublicKey {
  blob: Vec<u8>,
  alg: Algorithm,
}

impl SshPublicKey {
  /// Parses a public key blob (RFC 4253 section 6.6 and its successors).
  ///
  /// The blob must be one of the key types of the table "SSH key types and their alg values",
  /// well formed for that type, with no trailing bytes. RSA keys must be 3072 to 8192 bits.
  /// Certificates are not accepted.
  ///
  /// # Errors
  ///
  /// Returns [`SshsigError::KeyType`] for a key type that is not allowed or an RSA key outside
  /// 3072 to 8192 bits,
  /// and [`SshsigError::Malformed`] for a blob that is not well formed.
  pub fn from_blob(blob: &[u8]) -> Result<Self, SshsigError> {
    if blob.len() > MAX_FIELD_LEN {
      return Err(SshsigError::Malformed);
    }
    let mut r = Reader(blob);
    let key_type = r.string()?;
    let alg = core::str::from_utf8(key_type)
      .ok()
      .and_then(Algorithm::for_ssh_key_type)
      .ok_or(SshsigError::KeyType)?;
    match alg {
      Algorithm::SshsigEd25519 => {
        r.fixed_string(32)?;
      }
      Algorithm::SshsigSkEd25519 => {
        r.fixed_string(32)?;
        r.string()?;
      }
      Algorithm::SshsigEcdsaP256 => ecdsa_point(&mut r, b"nistp256", 65)?,
      Algorithm::SshsigEcdsaP384 => ecdsa_point(&mut r, b"nistp384", 97)?,
      Algorithm::SshsigEcdsaP521 => ecdsa_point(&mut r, b"nistp521", 133)?,
      Algorithm::SshsigSkEcdsaP256 => {
        ecdsa_point(&mut r, b"nistp256", 65)?;
        r.string()?;
      }
      Algorithm::SshsigRsaSha512 => {
        r.string()?;
        if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&mpint_bits(r.string()?)) {
          return Err(SshsigError::KeyType);
        }
      }
      _ => return Err(SshsigError::KeyType),
    }
    r.finish()?;
    Ok(Self {
      blob: blob.to_vec(),
      alg,
    })
  }

  /// Parses a public key in the OpenSSH one-line format, `<type> <base64 blob> [comment]`, as
  /// `.pub` files and GitHub's key listings hold it.
  ///
  /// # Errors
  ///
  /// As [`SshPublicKey::from_blob`], and [`SshsigError::Malformed`] when the line is not in
  /// that format or its type name differs from the blob's.
  pub fn from_openssh(line: &str) -> Result<Self, SshsigError> {
    let mut fields = line.trim_end_matches(['\r', '\n']).splitn(3, ' ');
    let key_type = fields.next().ok_or(SshsigError::Malformed)?;
    let encoded = fields.next().ok_or(SshsigError::Malformed)?;
    let blob = base64url::decode_std(encoded).map_err(|_| SshsigError::Malformed)?;
    let key = Self::from_blob(&blob)?;
    if key.key_type() != key_type {
      return Err(SshsigError::Malformed);
    }
    Ok(key)
  }

  /// The wire-format blob.
  #[must_use]
  pub fn blob(&self) -> &[u8] {
    &self.blob
  }

  /// The key type name, such as `ssh-ed25519`.
  #[must_use]
  pub fn key_type(&self) -> &'static str {
    self.alg.ssh_key_type().unwrap_or_default()
  }

  /// The `alg` header value of tokens this key signs.
  #[must_use]
  pub const fn algorithm(&self) -> Algorithm {
    self.alg
  }

  /// The OpenSSH SHA-256 fingerprint, which is the token's `kid`.
  #[must_use]
  pub fn fingerprint(&self) -> SshFingerprint {
    SshFingerprint::of_public_key_blob(&self.blob)
  }
}

impl FromStr for SshPublicKey {
  type Err = SshsigError;

  fn from_str(s: &str) -> Result<Self, Self::Err> {
    Self::from_openssh(s)
  }
}

/// An SSH signature blob: `string algorithm || string signature`, followed for FIDO keys by
/// `byte flags || uint32 counter`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SshSignature {
  blob: Vec<u8>,
}

impl SshSignature {
  /// Parses a signature blob, as an SSH agent returns it.
  ///
  /// # Errors
  ///
  /// Returns [`SshsigError::Malformed`] when the blob is not `string || string`, followed by
  /// exactly five bytes when the algorithm is a FIDO (`sk-`) one and nothing otherwise.
  pub fn from_blob(blob: &[u8]) -> Result<Self, SshsigError> {
    if blob.len() > MAX_FIELD_LEN {
      return Err(SshsigError::Malformed);
    }
    let mut r = Reader(blob);
    let algorithm = r.string()?;
    r.string()?;
    if algorithm.starts_with(b"sk-") {
      r.fixed(5)?;
    }
    r.finish()?;
    Ok(Self { blob: blob.to_vec() })
  }

  /// The whole blob.
  #[must_use]
  pub fn blob(&self) -> &[u8] {
    &self.blob
  }

  /// The signature algorithm name, such as `ssh-ed25519` or `rsa-sha2-512`.
  #[must_use]
  pub fn algorithm(&self) -> &[u8] {
    Reader(&self.blob).string().unwrap_or_default()
  }

  /// The raw signature bytes inside the blob.
  #[must_use]
  pub fn signature(&self) -> &[u8] {
    let mut r = Reader(&self.blob);
    r.string().and_then(|_| r.string()).unwrap_or_default()
  }

  /// For a FIDO key, the authenticator flags and signature counter.
  #[must_use]
  pub fn sk_flags_and_counter(&self) -> Option<(u8, u32)> {
    let mut r = Reader(&self.blob);
    r.string().ok()?;
    r.string().ok()?;
    let flags = *r.fixed(1).ok()?.first()?;
    let counter = r.u32().ok()?;
    Some((flags, counter))
  }

  /// The signature algorithm a key of type `alg` must use: `rsa-sha2-512` for RSA, and the key
  /// type name for every other key.
  fn expected_algorithm(alg: Algorithm) -> &'static [u8] {
    match alg {
      Algorithm::SshsigRsaSha512 => b"rsa-sha2-512",
      other => other.ssh_key_type().unwrap_or_default().as_bytes(),
    }
  }
}

/// A parsed SSHSIG.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SshSig {
  public_key: SshPublicKey,
  namespace: Namespace,
  signature: SshSignature,
}

impl SshSig {
  /// Assembles an SSHSIG.
  ///
  /// # Errors
  ///
  /// Returns [`SshsigError::SignatureAlgorithm`] when the signature's algorithm does not belong
  /// to the key type.
  pub fn new(public_key: SshPublicKey, namespace: Namespace, signature: SshSignature) -> Result<Self, SshsigError> {
    if signature.algorithm() != SshSignature::expected_algorithm(public_key.algorithm()) {
      return Err(SshsigError::SignatureAlgorithm);
    }
    Ok(Self {
      public_key,
      namespace,
      signature,
    })
  }

  /// Parses an SSHSIG strictly: magic, version 1, an allowed key, one of this specification's
  /// namespaces, an empty reserved field, `sha512`, a signature whose algorithm belongs to the
  /// key, and no trailing bytes.
  ///
  /// # Errors
  ///
  /// Returns an [`SshsigError`] naming the first rule the bytes break.
  pub fn parse(bytes: &[u8]) -> Result<Self, SshsigError> {
    let mut r = Reader(bytes);
    if r.fixed(MAGIC.len())? != MAGIC || r.u32()? != VERSION {
      return Err(SshsigError::Malformed);
    }
    let public_key = SshPublicKey::from_blob(r.string()?)?;
    let namespace = Namespace::parse(r.string()?)?;
    if !r.string()?.is_empty() {
      return Err(SshsigError::Malformed);
    }
    if r.string()? != HASH_ALGORITHM.as_bytes() {
      return Err(SshsigError::HashAlgorithm);
    }
    let signature = SshSignature::from_blob(r.string()?)?;
    r.finish()?;
    Self::new(public_key, namespace, signature)
  }

  /// The signer's public key.
  #[must_use]
  pub const fn public_key(&self) -> &SshPublicKey {
    &self.public_key
  }

  /// The namespace.
  #[must_use]
  pub const fn namespace(&self) -> Namespace {
    self.namespace
  }

  /// The hash algorithm, always `sha512`.
  #[must_use]
  pub const fn hash_algorithm(&self) -> &'static str {
    HASH_ALGORITHM
  }

  /// The signature blob.
  #[must_use]
  pub const fn signature(&self) -> &SshSignature {
    &self.signature
  }

  /// The bytes the key signed for `message` under this SSHSIG's namespace.
  #[must_use]
  pub fn signed_data(&self, message: &[u8]) -> Vec<u8> {
    signed_data(self.namespace, message)
  }

  /// The binary SSHSIG.
  #[must_use]
  pub fn to_bytes(&self) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend(VERSION.to_be_bytes());
    write_string(&mut out, self.public_key.blob());
    write_string(&mut out, self.namespace.as_str().as_bytes());
    write_string(&mut out, b"");
    write_string(&mut out, HASH_ALGORITHM.as_bytes());
    write_string(&mut out, self.signature.blob());
    out
  }
}

/// A cursor over SSH wire-format data. Every read is bounds-checked.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
  fn fixed(&mut self, len: usize) -> Result<&'a [u8], SshsigError> {
    let (head, rest) = self.0.split_at_checked(len).ok_or(SshsigError::Malformed)?;
    self.0 = rest;
    Ok(head)
  }

  fn u32(&mut self) -> Result<u32, SshsigError> {
    let bytes: [u8; 4] = self.fixed(4)?.try_into().map_err(|_| SshsigError::Malformed)?;
    Ok(u32::from_be_bytes(bytes))
  }

  fn string(&mut self) -> Result<&'a [u8], SshsigError> {
    let len = usize::try_from(self.u32()?).map_err(|_| SshsigError::Malformed)?;
    self.fixed(len)
  }

  fn fixed_string(&mut self, len: usize) -> Result<&'a [u8], SshsigError> {
    let value = self.string()?;
    if value.len() != len {
      return Err(SshsigError::Malformed);
    }
    Ok(value)
  }

  fn finish(&self) -> Result<(), SshsigError> {
    if self.0.is_empty() {
      Ok(())
    } else {
      Err(SshsigError::Malformed)
    }
  }
}

fn ecdsa_point(r: &mut Reader<'_>, curve: &[u8], point_len: usize) -> Result<(), SshsigError> {
  if r.string()? != curve {
    return Err(SshsigError::Malformed);
  }
  let point = r.fixed_string(point_len)?;
  // Only the uncompressed form, which is what OpenSSH writes.
  if point.first() != Some(&0x04) {
    return Err(SshsigError::Malformed);
  }
  Ok(())
}

/// The bit length of a non-negative SSH `mpint`.
fn mpint_bits(value: &[u8]) -> usize {
  let significant = value
    .iter()
    .position(|&b| b != 0)
    .and_then(|i| value.get(i..))
    .unwrap_or_default();
  let Some(&first) = significant.first() else { return 0 };
  // `significant.len() <= MAX_FIELD_LEN`, so neither operation can overflow.
  let full = significant.len().saturating_sub(1).saturating_mul(8);
  full.saturating_add(usize::try_from(u8::BITS.saturating_sub(first.leading_zeros())).unwrap_or(0))
}

fn write_string(out: &mut Vec<u8>, value: &[u8]) {
  // Every value written is bounded by MAX_FIELD_LEN or is a constant, far below `u32::MAX`.
  out.extend(u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
  out.extend(value);
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const LINE: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKxXuvaqi20rW9HmwEmb6urdOMxSPURBR3CEMdYGchYq test-vector@elide.cloud";

  fn string(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_string(&mut out, value);
    out
  }

  fn ed25519_signature() -> SshSignature {
    SshSignature::from_blob(&[string(b"ssh-ed25519"), string(&[9; 64])].concat()).unwrap()
  }

  #[test]
  fn fingerprint_of_the_vector_key() {
    let key = SshPublicKey::from_openssh(LINE).unwrap();
    assert_eq!(key.key_type(), "ssh-ed25519");
    assert_eq!(key.algorithm(), Algorithm::SshsigEd25519);
    assert_eq!(
      key.fingerprint().to_string(),
      "SHA256:cShdLmbyg+RldEVZza6N0dw+Qub2aaTy0eoS4QK/rc4"
    );
    assert_eq!(LINE.parse::<SshPublicKey>(), Ok(key));
  }

  #[test]
  fn round_trips_and_signed_data_layout() {
    let key = SshPublicKey::from_openssh(LINE).unwrap();
    let sig = SshSig::new(key, Namespace::Jwt, ed25519_signature()).unwrap();
    let bytes = sig.to_bytes();
    assert!(bytes.starts_with(b"SSHSIG\0\0\0\x01"));
    let parsed = SshSig::parse(&bytes).unwrap();
    assert_eq!(parsed, sig);
    assert_eq!(parsed.signature().algorithm(), b"ssh-ed25519");
    assert_eq!(parsed.signature().signature(), &[9; 64]);
    assert_eq!(parsed.signature().sk_flags_and_counter(), None);

    let data = signed_data(Namespace::Enroll, b"msg");
    let expected = [
      &b"SSHSIG"[..],
      &string(b"enroll@elide.cloud"),
      &string(b""),
      &string(b"sha512"),
      &string(&sha512(b"msg")),
    ]
    .concat();
    assert_eq!(data, expected);
  }

  #[test]
  fn strict_rejections() {
    let key = SshPublicKey::from_openssh(LINE).unwrap();
    let good = SshSig::new(key.clone(), Namespace::Jwt, ed25519_signature())
      .unwrap()
      .to_bytes();
    let assemble = |magic: &[u8], version: u32, ns: &[u8], reserved: &[u8], hash: &[u8], sig: &[u8]| {
      [
        magic,
        &version.to_be_bytes(),
        &string(key.blob()),
        &string(ns),
        &string(reserved),
        &string(hash),
        &string(sig),
      ]
      .concat()
    };
    let sig = ed25519_signature().blob().to_vec();
    assert_eq!(
      SshSig::parse(&assemble(b"SSHSIG", 1, b"jwt@elide.cloud", b"", b"sha512", &sig)).map(|s| s.to_bytes()),
      Ok(good.clone())
    );
    assert_eq!(
      SshSig::parse(&assemble(b"SSHSIH", 1, b"jwt@elide.cloud", b"", b"sha512", &sig)),
      Err(SshsigError::Malformed)
    );
    assert_eq!(
      SshSig::parse(&assemble(b"SSHSIG", 2, b"jwt@elide.cloud", b"", b"sha512", &sig)),
      Err(SshsigError::Malformed)
    );
    assert_eq!(
      SshSig::parse(&assemble(b"SSHSIG", 1, b"git", b"", b"sha512", &sig)),
      Err(SshsigError::Namespace)
    );
    assert_eq!(
      SshSig::parse(&assemble(b"SSHSIG", 1, b"jwt@elide.cloud", b"x", b"sha512", &sig)),
      Err(SshsigError::Malformed)
    );
    assert_eq!(
      SshSig::parse(&assemble(b"SSHSIG", 1, b"jwt@elide.cloud", b"", b"sha256", &sig)),
      Err(SshsigError::HashAlgorithm)
    );
    let rsa_sig = [string(b"rsa-sha2-512"), string(&[1; 64])].concat();
    assert_eq!(
      SshSig::parse(&assemble(b"SSHSIG", 1, b"jwt@elide.cloud", b"", b"sha512", &rsa_sig)),
      Err(SshsigError::SignatureAlgorithm)
    );
    // Truncation anywhere, and a trailing byte, are malformed.
    for len in 0..good.len() {
      assert!(SshSig::parse(&good[..len]).is_err(), "{len}");
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(SshSig::parse(&trailing), Err(SshsigError::Malformed));
    // A length prefix that points past the end.
    let mut huge = good[..10].to_vec();
    huge.extend(u32::MAX.to_be_bytes());
    assert_eq!(SshSig::parse(&huge), Err(SshsigError::Malformed));
  }

  #[test]
  fn key_type_rules() {
    let dss = [string(b"ssh-dss"), string(&[1; 128])].concat();
    assert_eq!(SshPublicKey::from_blob(&dss), Err(SshsigError::KeyType));
    let cert = [string(b"ssh-ed25519-cert-v01@openssh.com"), string(&[1; 32])].concat();
    assert_eq!(SshPublicKey::from_blob(&cert), Err(SshsigError::KeyType));
    let rsa = |bits: usize| {
      let mut n = vec![0u8];
      n.push(0x80);
      n.extend(vec![0u8; bits / 8 - 1]);
      [string(b"ssh-rsa"), string(&[1, 0, 1]), string(&n)].concat()
    };
    assert_eq!(SshPublicKey::from_blob(&rsa(2048)), Err(SshsigError::KeyType));
    assert_eq!(SshPublicKey::from_blob(&rsa(3064)), Err(SshsigError::KeyType));
    assert!(SshPublicKey::from_blob(&rsa(8192)).is_ok());
    assert_eq!(SshPublicKey::from_blob(&rsa(8200)), Err(SshsigError::KeyType));
    assert_eq!(SshPublicKey::from_blob(&rsa(16384)), Err(SshsigError::KeyType));
    let key = SshPublicKey::from_blob(&rsa(3072)).unwrap();
    assert_eq!(key.algorithm(), Algorithm::SshsigRsaSha512);
    // RSA needs rsa-sha2-512; SHA-1 `ssh-rsa` and SHA-256 are refused.
    for (alg, ok) in [
      (&b"rsa-sha2-512"[..], true),
      (b"ssh-rsa", false),
      (b"rsa-sha2-256", false),
    ] {
      let sig = SshSignature::from_blob(&[string(alg), string(&[1; 384])].concat()).unwrap();
      assert_eq!(SshSig::new(key.clone(), Namespace::Jwt, sig).is_ok(), ok);
    }
    let p256 = [
      string(b"ecdsa-sha2-nistp256"),
      string(b"nistp256"),
      string(&[[4u8].as_slice(), &[1; 64]].concat()),
    ]
    .concat();
    assert_eq!(
      SshPublicKey::from_blob(&p256).map(|k| k.algorithm()),
      Ok(Algorithm::SshsigEcdsaP256)
    );
    let wrong_curve = [
      string(b"ecdsa-sha2-nistp256"),
      string(b"nistp384"),
      string(&[[4u8].as_slice(), &[1; 64]].concat()),
    ]
    .concat();
    assert_eq!(SshPublicKey::from_blob(&wrong_curve), Err(SshsigError::Malformed));
    let sk = [string(b"sk-ssh-ed25519@openssh.com"), string(&[1; 32]), string(b"ssh:")].concat();
    assert_eq!(
      SshPublicKey::from_blob(&sk).map(|k| k.algorithm()),
      Ok(Algorithm::SshsigSkEd25519)
    );
    let sk_sig = [
      string(b"sk-ssh-ed25519@openssh.com"),
      string(&[2; 64]),
      vec![1, 0, 0, 0, 7],
    ]
    .concat();
    let sk_sig = SshSignature::from_blob(&sk_sig).unwrap();
    assert_eq!(sk_sig.sk_flags_and_counter(), Some((1, 7)));
    assert!(SshSig::new(SshPublicKey::from_blob(&sk).unwrap(), Namespace::Jwt, sk_sig).is_ok());
    let short_sk_sig = [
      string(b"sk-ssh-ed25519@openssh.com"),
      string(&[2; 64]),
      vec![1, 0, 0, 0],
    ]
    .concat();
    assert_eq!(SshSignature::from_blob(&short_sk_sig), Err(SshsigError::Malformed));
  }

  #[test]
  fn openssh_line_rules() {
    assert!(SshPublicKey::from_openssh(LINE.split(' ').take(2).collect::<Vec<_>>().join(" ").as_str()).is_ok());
    assert_eq!(
      SshPublicKey::from_openssh(&LINE.replacen("ssh-ed25519", "ssh-rsa", 1)),
      Err(SshsigError::Malformed)
    );
    assert_eq!(SshPublicKey::from_openssh("ssh-ed25519"), Err(SshsigError::Malformed));
    assert_eq!(SshPublicKey::from_openssh(""), Err(SshsigError::Malformed));
    assert_eq!(
      SshPublicKey::from_openssh(&LINE.replacen("AAAA", "AAA", 1)),
      Err(SshsigError::Malformed)
    );
  }

  #[test]
  fn mpint_bit_lengths() {
    assert_eq!(mpint_bits(&[]), 0);
    assert_eq!(mpint_bits(&[0, 0]), 0);
    assert_eq!(mpint_bits(&[1]), 1);
    assert_eq!(mpint_bits(&[0, 0x80]), 8);
    assert_eq!(mpint_bits(&[0x01, 0x00]), 9);
  }
}
