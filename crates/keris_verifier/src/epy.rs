//! Opening the `epy` claim (section "Encrypted payload profile", verification steps 2 to 6).
//!
//! Opening is two steps, so that the caller does the lookups:
//!
//! 1. [`SealedPayload::parse`] checks framing and the protected header (step 2) and exposes the
//!    server key `kid` and the `psk_id`.
//! 2. The caller looks up its private key for that `kid` and the device secret for that
//!    `psk_id`, with the enrollment the secret belongs to, then calls [`SealedPayload::open`]
//!    with the already-verified outer token. `open` checks the bindings (steps 3 and 4),
//!    decrypts with HPKE-1 in PSK mode (step 5) and checks the plaintext (step 6).
//!
//! The JOSE layer follows draft-ietf-jose-hpke-encrypt-22 section 5 for integrated encryption:
//! the HPKE `info` is empty, the HPKE `aad` is the ASCII protected header segment as received,
//! the HPKE `psk_id` is the base64url-decoded `psk_id` header value, the encapsulated key is the
//! second JWE part, and the IV and tag parts must be empty.
//!
//! Every failure must reject the whole request (step 5). The error says which step failed for
//! logging; it must not be shown to the peer.

use core::fmt;

use keris_core::{
  CompositeKeyId, DeviceSecret, EncryptedPayload, EpyHeader, HPKE_INFO, ServerKeyId, Subject, check_plaintext,
};

use crate::hpke1::{self, RecipientSecret};

/// Why an `epy` value was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EpyOpenError {
  /// The value is not a five-part compact JWE with empty IV and tag, or its protected header is
  /// not acceptable (wrong `typ` or `alg`, `enc`, `zip` or `ek` present, no `psk_id`, unknown
  /// parameters), or the encapsulated key is not 97 bytes (step 2).
  #[error("encrypted payload is malformed")]
  Malformed,
  /// The header does not match the outer token or the keys the caller looked up: `sub`, `jti`
  /// or `cnf.jkt` differ from the outer token, the device secret belongs to another enrollment,
  /// or the server key is not the one `kid` names (steps 3 and 4).
  #[error("encrypted payload is bound to another token or key")]
  Binding,
  /// HPKE decapsulation or decryption failed: a wrong server key or device secret, an
  /// encapsulated key that is not a valid P-384 point, or a tampered header or ciphertext
  /// (step 5).
  #[error("encrypted payload does not decrypt")]
  Decryption,
  /// The plaintext is not a JSON object, holds a duplicate member or a reserved claim, or
  /// exceeds 1,024 bytes (step 6).
  #[error("encrypted payload plaintext is not acceptable")]
  Plaintext,
}

/// The server's `epy` decryption key: a P-384 private key and its `kid`.
///
/// The scalar is wiped from memory when the key is dropped.
pub struct ServerDecryptionKey {
  kid: ServerKeyId,
  secret: RecipientSecret,
}

impl ServerDecryptionKey {
  /// The key `kid` with the 48-byte big-endian scalar `d`.
  ///
  /// # Errors
  ///
  /// Returns [`EpyOpenError::Malformed`] unless `d` is 48 bytes encoding a scalar in
  /// `[1, n - 1]`.
  pub fn new(kid: ServerKeyId, d: &[u8]) -> Result<Self, EpyOpenError> {
    let secret = RecipientSecret::from_scalar(d).map_err(|_| EpyOpenError::Malformed)?;
    Ok(Self { kid, secret })
  }

  /// The key's `kid`.
  #[must_use]
  pub const fn kid(&self) -> &ServerKeyId {
    &self.kid
  }
}

impl fmt::Debug for ServerDecryptionKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServerDecryptionKey")
      .field("kid", &self.kid)
      .finish_non_exhaustive()
  }
}

/// The values of the outer device token an `epy` must be bound to. The outer token must already
/// have passed every check of section "Device token" (step 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OuterToken<'a> {
  /// The outer token's `sub`.
  pub sub: &'a Subject,
  /// The outer token's `jti`.
  pub jti: &'a str,
  /// The outer token's `kid`: the device key that signed it.
  pub kid: &'a CompositeKeyId,
}

/// The device secret the caller found for the header's `psk_id`, with the device key of the
/// enrollment it belongs to.
#[derive(Clone, Copy, Debug)]
pub struct PskEntry<'a> {
  /// The device secret.
  pub secret: &'a DeviceSecret,
  /// The `dk:` key ID of the enrollment the secret was issued with.
  pub enrollment_kid: &'a CompositeKeyId,
}

/// An `epy` value whose framing and header have been checked and that has **not** been opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedPayload<'a> {
  parts: EncryptedPayload<'a>,
  header: EpyHeader,
  encapsulated_key: Vec<u8>,
  ciphertext: Vec<u8>,
}

impl<'a> SealedPayload<'a> {
  /// Checks the framing and protected header of an `epy` value (step 2).
  ///
  /// # Errors
  ///
  /// Returns [`EpyOpenError::Malformed`]; see its documentation.
  pub fn parse(epy: &'a str) -> Result<Self, EpyOpenError> {
    let parts = EncryptedPayload::parse(epy).map_err(|_| EpyOpenError::Malformed)?;
    let header = parts.header().map_err(|_| EpyOpenError::Malformed)?;
    let encapsulated_key = parts.encapsulated_key().map_err(|_| EpyOpenError::Malformed)?;
    let ciphertext = parts.ciphertext().map_err(|_| EpyOpenError::Malformed)?;
    Ok(Self {
      parts,
      header,
      encapsulated_key,
      ciphertext,
    })
  }

  /// The checked protected header.
  #[must_use]
  pub const fn header(&self) -> &EpyHeader {
    &self.header
  }

  /// The server encryption key the payload is sealed to: look up its private key.
  #[must_use]
  pub const fn kid(&self) -> &ServerKeyId {
    &self.header.kid
  }

  /// The device secret's identifier: look up the secret and its enrollment.
  #[must_use]
  pub fn psk_id(&self) -> &str {
    &self.header.psk_id
  }

  /// Checks the bindings and decrypts, returning the private claims JSON object without its
  /// trailing whitespace (steps 3 to 6).
  ///
  /// # Errors
  ///
  /// Returns [`EpyOpenError::Binding`], [`EpyOpenError::Decryption`] or
  /// [`EpyOpenError::Plaintext`]; see their documentation.
  pub fn open(
    &self,
    outer: OuterToken<'_>,
    server: &ServerDecryptionKey,
    psk: PskEntry<'_>,
  ) -> Result<String, EpyOpenError> {
    let header = &self.header;
    if server.kid != header.kid || psk.enrollment_kid != outer.kid {
      return Err(EpyOpenError::Binding);
    }
    if header.sub != *outer.sub || header.jti != outer.jti || header.cnf_kid != *outer.kid {
      return Err(EpyOpenError::Binding);
    }
    let psk_id = header.psk_id_bytes().map_err(|_| EpyOpenError::Malformed)?;
    let plaintext = hpke1::open_psk(
      &server.secret,
      &self.encapsulated_key,
      HPKE_INFO,
      self.parts.aad(),
      &self.ciphertext,
      psk.secret.expose(),
      &psk_id,
    )
    .map_err(|_| EpyOpenError::Decryption)?;
    check_plaintext(&plaintext)
      .map(str::to_owned)
      .map_err(|_| EpyOpenError::Plaintext)
  }
}
