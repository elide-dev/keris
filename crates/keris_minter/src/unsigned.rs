//! Unsigned tokens: the first half of the two-step signing path.
//!
//! A builder produces one of three types, one per kind of signature, so a token cannot be
//! finished with the wrong kind:
//!
//! - [`UnsignedSshToken`]: SSH tokens and enrollment statements, signed with SSHSIG.
//! - [`UnsignedCompositeToken`]: device tokens, sudo tokens and enrollment renewals, signed with
//!   a composite ECDSA and ML-DSA-87 signature.
//! - [`UnsignedDpopProof`]: DPoP proofs, signed with ES256.
//!
//! Each exposes exactly what its signer needs, and `finish` checks the signature's shape
//! before assembling the compact token.

use keris_core::{
  Algorithm, Compact, CompositeKeyId, CompositeSignature, EcPublicJwk, Namespace, SshFingerprint, SshPublicKey, SshSig,
  SshSignature, TokenType, base64url, signed_data,
};

use crate::{CompositeSigner, Es256Signer, MintError, SshSigner};

/// Length of an ES256 signature, fixed-width R || S.
const ES256_LEN: usize = keris_core::ES256_SIGNATURE_LEN;

/// Joins encoded header and payload.
pub(crate) fn signing_input(header: &str, payload: &str) -> String {
  format!("{header}.{payload}")
}

/// Appends the signature and checks size, against the limit for `typ`, and framing.
fn assemble(typ: TokenType, signing_input: &str, signature: &[u8]) -> Result<String, MintError> {
  // The length is known before encoding: unpadded base64url is four characters per three bytes,
  // rounded up. Refusing here skips encoding a 4,627-byte ML-DSA-87 signature for nothing.
  let encoded_len = signature.len().saturating_mul(4).div_ceil(3);
  if signing_input.len().saturating_add(1).saturating_add(encoded_len) > typ.max_bytes() {
    return Err(MintError::TooLarge);
  }
  let token = format!("{signing_input}.{}", base64url::encode(signature));
  if token.len() > typ.max_bytes() {
    return Err(MintError::TooLarge);
  }
  // Every part was produced by this crate, so this cannot fail; it is checked all the same.
  Compact::split_enrollment(&token).map_err(|_| MintError::Signature)?;
  Ok(token)
}

/// A token for an SSH key to sign: an SSH token or an enrollment statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedSshToken {
  typ: TokenType,
  alg: Algorithm,
  kid: SshFingerprint,
  namespace: Namespace,
  signing_input: String,
}

impl UnsignedSshToken {
  pub(crate) fn new(typ: TokenType, key: &SshPublicKey, signing_input: String) -> Result<Self, MintError> {
    let namespace = Namespace::for_token_type(typ).ok_or(MintError::KeyRole)?;
    Ok(Self {
      typ,
      alg: key.algorithm(),
      kid: key.fingerprint(),
      namespace,
      signing_input,
    })
  }

  /// The token type.
  #[must_use]
  pub const fn typ(&self) -> TokenType {
    self.typ
  }

  /// The `alg` in the header.
  #[must_use]
  pub const fn alg(&self) -> Algorithm {
    self.alg
  }

  /// The SSH key fingerprint in the header's `kid`.
  #[must_use]
  pub const fn kid(&self) -> &SshFingerprint {
    &self.kid
  }

  /// The JWS signing input, which the SSHSIG covers.
  #[must_use]
  pub fn signing_input(&self) -> &[u8] {
    self.signing_input.as_bytes()
  }

  /// The SSHSIG namespace: `jwt@elide.cloud` or `enroll@elide.cloud`.
  #[must_use]
  pub const fn namespace(&self) -> Namespace {
    self.namespace
  }

  /// The blob the SSH key must sign: the SSHSIG signed data over the signing input, with this
  /// token's namespace and SHA-512. Hand this to an ssh-agent.
  #[must_use]
  pub fn signed_data(&self) -> Vec<u8> {
    signed_data(self.namespace, self.signing_input.as_bytes())
  }

  /// Finishes the token with the signature an SSH key made over [`Self::signed_data`].
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Signature`] when the key is not the one in `kid`, its type does not
  /// match `alg`, or the signature algorithm does not belong to the key; and
  /// [`MintError::TooLarge`] when the token is over the size limit.
  pub fn finish(self, public_key: &SshPublicKey, signature: SshSignature) -> Result<String, MintError> {
    let sig = SshSig::new(public_key.clone(), self.namespace, signature).map_err(|_| MintError::Signature)?;
    self.finish_sshsig_checked(&sig)
  }

  /// Finishes the token with a complete binary SSHSIG, such as `ssh-keygen -Y sign` makes once
  /// its armor is removed.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Signature`] when the SSHSIG does not parse strictly, has the wrong
  /// namespace, or names a key other than `kid`; and [`MintError::TooLarge`].
  pub fn finish_sshsig(self, sshsig: &[u8]) -> Result<String, MintError> {
    let sig = SshSig::parse(sshsig).map_err(|_| MintError::Signature)?;
    self.finish_sshsig_checked(&sig)
  }

  /// Signs with an SSH key and finishes the token.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Signer`] when the signer fails, and the errors of [`Self::finish`].
  pub fn sign_with<S: SshSigner + ?Sized>(self, signer: &S) -> Result<String, MintError> {
    let public_key = signer.public_key();
    if public_key.fingerprint() != self.kid {
      return Err(MintError::Signature);
    }
    let signature = signer.sign(&self.signed_data())?;
    self.finish(&public_key, signature)
  }

  fn finish_sshsig_checked(self, sig: &SshSig) -> Result<String, MintError> {
    let key = sig.public_key();
    if sig.namespace() != self.namespace || key.algorithm() != self.alg || key.fingerprint() != self.kid {
      return Err(MintError::Signature);
    }
    assemble(self.typ, &self.signing_input, &sig.to_bytes())
  }
}

/// A token for a composite key to sign: a device token, a sudo token, or an enrollment renewal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedCompositeToken {
  typ: TokenType,
  alg: Algorithm,
  kid: CompositeKeyId,
  signing_input: String,
}

impl UnsignedCompositeToken {
  pub(crate) const fn new(typ: TokenType, alg: Algorithm, kid: CompositeKeyId, signing_input: String) -> Self {
    Self {
      typ,
      alg,
      kid,
      signing_input,
    }
  }

  /// The token type.
  #[must_use]
  pub const fn typ(&self) -> TokenType {
    self.typ
  }

  /// The composite `alg`, which fixes the length of each signature part.
  #[must_use]
  pub const fn alg(&self) -> Algorithm {
    self.alg
  }

  /// The key identifier in the header.
  #[must_use]
  pub const fn kid(&self) -> &CompositeKeyId {
    &self.kid
  }

  /// The bytes both halves sign: the JWS signing input.
  #[must_use]
  pub fn signing_input(&self) -> &[u8] {
    self.signing_input.as_bytes()
  }

  /// The ML-DSA context string: the ASCII `typ` value.
  #[must_use]
  pub const fn ml_dsa_context(&self) -> &'static [u8] {
    self.typ.ml_dsa_context()
  }

  /// Finishes the token with the two signature parts.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Signature`] when either part has the wrong length for `alg` (for
  /// `ES256+ML-DSA-87`, 64 and 4,627 bytes), and [`MintError::TooLarge`].
  pub fn finish(self, ecdsa: &[u8], ml_dsa: &[u8]) -> Result<String, MintError> {
    let signature = CompositeSignature::new(self.alg, ecdsa, ml_dsa).map_err(|_| MintError::Signature)?;
    assemble(self.typ, &self.signing_input, &signature.to_bytes())
  }

  /// Finishes the token with the concatenated signature, ECDSA part first.
  ///
  /// # Errors
  ///
  /// As [`Self::finish`].
  pub fn finish_concatenated(self, signature: &[u8]) -> Result<String, MintError> {
    CompositeSignature::split(self.alg, signature).map_err(|_| MintError::Signature)?;
    assemble(self.typ, &self.signing_input, signature)
  }

  /// Signs with a composite key and finishes the token.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Signature`] when the signer's `alg` or `kid` is not the one in the
  /// header, [`MintError::Signer`] when it fails, and the errors of [`Self::finish`].
  pub fn sign_with<S: CompositeSigner + ?Sized>(self, signer: &S) -> Result<String, MintError> {
    if signer.alg() != self.alg || signer.kid() != self.kid {
      return Err(MintError::Signature);
    }
    let signature = signer.sign(self.signing_input(), self.ml_dsa_context())?;
    self.finish_concatenated(&signature)
  }
}

/// A DPoP proof for the delegated key to sign with ES256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedDpopProof {
  jwk: EcPublicJwk,
  signing_input: String,
}

impl UnsignedDpopProof {
  pub(crate) const fn new(jwk: EcPublicJwk, signing_input: String) -> Self {
    Self { jwk, signing_input }
  }

  /// The delegated key in the header's `jwk`.
  #[must_use]
  pub const fn jwk(&self) -> &EcPublicJwk {
    &self.jwk
  }

  /// The `alg`, always `ES256`.
  #[must_use]
  pub const fn alg(&self) -> Algorithm {
    Algorithm::Es256
  }

  /// The bytes to sign with ES256.
  #[must_use]
  pub fn signing_input(&self) -> &[u8] {
    self.signing_input.as_bytes()
  }

  /// Finishes the proof with a fixed-width R || S signature.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Signature`] unless the signature is exactly 64 bytes, and
  /// [`MintError::TooLarge`].
  pub fn finish(self, signature: &[u8]) -> Result<String, MintError> {
    if signature.len() != ES256_LEN {
      return Err(MintError::Signature);
    }
    assemble(TokenType::DpopProof, &self.signing_input, signature)
  }

  /// Signs with the delegated key and finishes the proof.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Signature`] when the signer's key is not the header's `jwk`,
  /// [`MintError::Signer`] when it fails, and [`MintError::TooLarge`].
  pub fn sign_with<S: Es256Signer + ?Sized>(self, signer: &S) -> Result<String, MintError> {
    if signer.public_jwk() != self.jwk {
      return Err(MintError::Signature);
    }
    let signature = signer.sign(self.signing_input())?;
    self.finish(&signature)
  }
}
