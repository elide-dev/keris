//! The synchronous signer layer: keys that can sign on request.
//!
//! This is a convenience on top of the two-step path ([`crate::UnsignedSshToken`],
//! [`crate::UnsignedCompositeToken`], [`crate::UnsignedDpopProof`]). A backend that cannot sign
//! synchronously, such as an asynchronous agent or WebCrypto, uses the two-step path directly:
//! take the bytes to sign, sign them however it can, then call `finish`.

use keris_core::{Algorithm, CompositeKeyId, EcPublicJwk, SshPublicKey, SshSignature};

use crate::SignerError;

/// An SSH key, as an ssh-agent holds it.
pub trait SshSigner {
  /// The public key.
  fn public_key(&self) -> SshPublicKey;

  /// Signs `data` and returns the SSH signature blob (`string algorithm || string signature`,
  /// plus flags and counter for FIDO keys), as an agent's `SSH_AGENT_SIGN_RESPONSE` carries it.
  /// For an RSA key the signature must be `rsa-sha2-512`.
  ///
  /// # Errors
  ///
  /// Returns a [`SignerError`] when the key cannot sign.
  fn sign(&self, data: &[u8]) -> Result<SshSignature, SignerError>;
}

/// A composite device or sudo key: ECDSA and ML-DSA-87 under one `kid`.
pub trait CompositeSigner {
  /// The composite algorithm pinned for the key.
  fn alg(&self) -> Algorithm;

  /// The key identifier, `dk:` or `sk:`.
  fn kid(&self) -> CompositeKeyId;

  /// Signs `message` with both halves and returns the fixed-width ECDSA R || S signature
  /// followed by the pure ML-DSA-87 signature made with `context` as its context string.
  ///
  /// # Errors
  ///
  /// Returns a [`SignerError`] when either half cannot sign, including when the user declines
  /// a presence prompt.
  fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, SignerError>;
}

/// A P-256 key that signs ES256, such as a DPoP delegated key.
pub trait Es256Signer {
  /// The public key.
  fn public_jwk(&self) -> EcPublicJwk;

  /// Signs `message` with ECDSA P-256 and SHA-256, returning fixed-width R || S.
  ///
  /// # Errors
  ///
  /// Returns a [`SignerError`] when the key cannot sign.
  fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignerError>;
}

/// Independent PIV key approved for enterprise enrollment and tier 4 operations.
/// Implementations must require PIN verification and touch for every signature.
pub trait PivSigner {
  /// The public P-384 key from the approved PIV slot.
  fn public_jwk(&self) -> EcPublicJwk;

  /// Return fixed-width R || S over the ES384 input, converting DER if necessary.
  ///
  /// # Errors
  /// Return a signer error on cancellation, unavailable hardware or policy failure.
  fn sign_es384(&self, input: &[u8]) -> Result<[u8; 96], SignerError>;
}

/// Mint a Keris-PIV field with a single hardware authorization.
///
/// # Errors
/// Rejects non-P-384 keys and propagates signer failures without fallback.
pub fn piv_field(
  action: &keris_core::piv::Action,
  challenge: keris_core::piv::Challenge,
  signer: &dyn PivSigner,
) -> Result<String, crate::MintError> {
  let key = signer.public_jwk();
  if key.crv() != keris_core::Curve::P384 {
    return Err(crate::MintError::KeyRole);
  }
  let signature = signer.sign_es384(&action.signing_input(challenge, &key))?;
  Ok(keris_core::piv::field(&challenge.nonce, &signature))
}
