//! Sealing the `epy` claim (section "Encrypted payload profile"): private claims encrypted to
//! the server with HPKE-1 in PSK mode, keyed by the device secret.
//!
//! This is production code, compiled with the `epy` feature. The device secret is unsealed by
//! the platform and handed to software, so sealing is ordinary software cryptography.
//!
//! The JOSE layer follows draft-ietf-jose-hpke-encrypt-22 section 5 for integrated encryption:
//! the HPKE `info` is empty, the HPKE `aad` is the ASCII protected header segment, the HPKE
//! `psk_id` is the base64url-decoded `psk_id` header value, the encapsulated key is the second
//! JWE part, and the IV and tag parts are empty.

use core::fmt;

use keris_core::{
  CompositeKeyId, Curve, DeviceSecret, EcPublicJwk, EncryptedPayload, EpyHeader, HPKE_INFO, ServerKeyId, Subject,
  pad_plaintext,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::MintError;
use crate::hpke1::{self, RecipientKey};

/// The length of the HPKE ephemeral key material: `Nsk` of DHKEM(P-384, HKDF-SHA384), the
/// `ikm` that RFC 9180 section 7.1.3 `DeriveKeyPair` turns into the ephemeral key pair.
pub const EPHEMERAL_IKM_LEN: usize = 48;

/// The HPKE ephemeral key material (`ikmE`) for one `epy`.
///
/// **It must be fresh output of the operating system's CSPRNG for every token, and must never
/// be reused.** Two tokens sealed with the same material to the same server key share their
/// ephemeral key, and with it the HPKE shared secret. The minter draws no randomness itself, so
/// that sealing is deterministic and testable and needs no random source on WASM.
///
/// Its bytes never appear in `Debug` output and are overwritten with zeros on drop. Sealing
/// consumes it, so the same value cannot seal twice.
pub struct EphemeralKeyMaterial([u8; EPHEMERAL_IKM_LEN]);

impl EphemeralKeyMaterial {
  /// Wraps CSPRNG bytes.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Epy`] unless there are exactly [`EPHEMERAL_IKM_LEN`] bytes.
  pub fn from_random_bytes(bytes: &[u8]) -> Result<Self, MintError> {
    bytes.try_into().map(Self).map_err(|_| MintError::Epy)
  }
}

impl EphemeralKeyMaterial {
  pub(crate) const fn bytes(&self) -> &[u8; EPHEMERAL_IKM_LEN] {
    &self.0
  }
}

impl Zeroize for EphemeralKeyMaterial {
  fn zeroize(&mut self) {
    self.0.zeroize();
  }
}

impl Drop for EphemeralKeyMaterial {
  fn drop(&mut self) {
    self.0.zeroize();
  }
}

impl ZeroizeOnDrop for EphemeralKeyMaterial {}

impl fmt::Debug for EphemeralKeyMaterial {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("EphemeralKeyMaterial(..)")
  }
}

/// A server encryption key: the P-384 public key and its `kid`, as the server publishes them
/// (section "Server key publication profile").
#[derive(Clone)]
pub struct ServerEncryptionKey {
  kid: ServerKeyId,
  public: RecipientKey,
}

impl ServerEncryptionKey {
  /// The server's key `kid`, with its public JWK.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::KeyRole`] when the key is not a P-384 key or is not a valid point.
  pub fn new(kid: ServerKeyId, jwk: &EcPublicJwk) -> Result<Self, MintError> {
    if jwk.crv() != Curve::P384 {
      return Err(MintError::KeyRole);
    }
    let point = [&[0x04][..], jwk.x(), jwk.y()].concat();
    let public = RecipientKey::from_point(&point).map_err(|_| MintError::KeyRole)?;
    Ok(Self { kid, public })
  }

  /// The key's `kid`.
  #[must_use]
  pub const fn kid(&self) -> &ServerKeyId {
    &self.kid
  }
}

impl fmt::Debug for ServerEncryptionKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServerEncryptionKey")
      .field("kid", &self.kid)
      .finish_non_exhaustive()
  }
}

/// Everything needed to seal private claims, except what the device token supplies: the
/// server key, the device secret and its `psk_id`, and the padded plaintext.
///
/// Pass it to [`crate::DeviceTokenBuilder::build_sealed`], which takes `sub`, `jti` and the
/// device `kid` from the token itself, so the `epy` header and the outer token cannot disagree.
pub struct EpySealer<'a> {
  server: &'a ServerEncryptionKey,
  psk_id: String,
  secret: &'a DeviceSecret,
  plaintext: Vec<u8>,
}

impl<'a> EpySealer<'a> {
  /// Prepares to seal `private_claims`, a JSON object, to `server` with the device secret
  /// `secret`, whose identifier from the enrollment response is `psk_id`.
  ///
  /// The claims are checked and padded with spaces to a multiple of 64 bytes.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Epy`] when the claims are not a JSON object, hold a reserved claim
  /// (`sub`, `aud`, `iat`, `exp`, `jti`), or exceed 1,024 bytes padded, or when `psk_id` is not
  /// non-empty canonical base64url of at most 128 characters.
  pub fn new(
    server: &'a ServerEncryptionKey,
    psk_id: impl Into<String>,
    secret: &'a DeviceSecret,
    private_claims: &str,
  ) -> Result<Self, MintError> {
    let plaintext = pad_plaintext(private_claims).map_err(|_| MintError::Epy)?;
    let psk_id = psk_id.into();
    let bytes_ok = psk_id.len() <= keris_core::MAX_PSK_ID_LEN
      && keris_core::base64url::decode(&psk_id).is_ok_and(|bytes| !bytes.is_empty());
    if !bytes_ok {
      return Err(MintError::Epy);
    }
    Ok(Self {
      server,
      psk_id,
      secret,
      plaintext,
    })
  }

  /// Seals for the outer token `sub`, `jti` and device key `cnf_kid`.
  pub(crate) fn seal(
    &self,
    sub: &Subject,
    jti: &str,
    cnf_kid: CompositeKeyId,
    ikm: EphemeralKeyMaterial,
  ) -> Result<String, MintError> {
    let header = EpyHeader {
      kid: self.server.kid.clone(),
      psk_id: self.psk_id.clone(),
      sub: *sub,
      jti: jti.to_owned(),
      cnf_kid,
    };
    let aad = header.aad().map_err(|_| MintError::Epy)?;
    let psk_id = header.psk_id_bytes().map_err(|_| MintError::Epy)?;
    let (encapsulated, ciphertext) = hpke1::seal(
      &self.server.public,
      HPKE_INFO,
      aad.as_bytes(),
      &self.plaintext,
      self.secret.expose(),
      &psk_id,
      ikm,
    )
    .map_err(|_| MintError::Encryption)?;
    Ok(EncryptedPayload::compose(&header, &encapsulated, &ciphertext))
  }
}

impl fmt::Debug for EpySealer<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("EpySealer")
      .field("server", &self.server)
      .field("psk_id", &self.psk_id)
      .finish_non_exhaustive()
  }
}
