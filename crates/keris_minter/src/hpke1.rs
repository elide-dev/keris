//! The only module that calls the `hpke` crate: HPKE-1 sealing (DHKEM(P-384, HKDF-SHA384),
//! HKDF-SHA384, AES-256-GCM) in PSK mode, single shot (RFC 9180 sections 5.1.2 and 6.1).
//!
//! Kept small and private so that replacing the `hpke` crate touches nothing else.

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha384;
use hpke::kem::DhP384HkdfSha384;
use hpke::rand_core::{TryCryptoRng, TryRng};
use hpke::{Deserializable, Kem, OpModeS, PskBundle, Serializable};
use zeroize::Zeroize;

use crate::epy::{EPHEMERAL_IKM_LEN, EphemeralKeyMaterial};

/// HPKE sealing failed, or the ephemeral key material was not used exactly as `ikmE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SealError;

/// A recipient public key for HPKE-1.
#[derive(Clone)]
pub(crate) struct RecipientKey(<DhP384HkdfSha384 as Kem>::PublicKey);

impl RecipientKey {
  /// Parses an uncompressed SEC1 P-384 point, rejecting points off the curve and the identity.
  pub(crate) fn from_point(point: &[u8]) -> Result<Self, SealError> {
    <DhP384HkdfSha384 as Kem>::PublicKey::from_bytes(point)
      .map(Self)
      .map_err(|_| SealError)
  }
}

/// `SealPSK(pkR, info, aad, pt, psk, psk_id)` with `ikmE` as the ephemeral key material.
/// Returns the encapsulated key and the ciphertext (with its tag).
pub(crate) fn seal(
  recipient: &RecipientKey,
  info: &[u8],
  aad: &[u8],
  plaintext: &[u8],
  psk: &[u8],
  psk_id: &[u8],
  ikm: EphemeralKeyMaterial,
) -> Result<(Vec<u8>, Vec<u8>), SealError> {
  seal_with::<DhP384HkdfSha384>(&recipient.0, info, aad, plaintext, psk, psk_id, ikm)
}

/// [`seal`] for any KEM, so a test can drive the replay source through a KEM that asks for
/// other than 48 bytes.
fn seal_with<K: Kem>(
  recipient: &K::PublicKey,
  info: &[u8],
  aad: &[u8],
  plaintext: &[u8],
  psk: &[u8],
  psk_id: &[u8],
  ikm: EphemeralKeyMaterial,
) -> Result<(Vec<u8>, Vec<u8>), SealError> {
  let bundle = PskBundle::new(psk, psk_id).map_err(|_| SealError)?;
  let mut source = Replay::new(ikm);
  let sealed = hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha384, K>(
    &OpModeS::Psk(bundle),
    recipient,
    info,
    plaintext,
    aad,
    &mut source,
  );
  // Checked before the result is looked at: output computed from anything but the caller's
  // material is discarded, never returned.
  if !source.used_exactly_once() {
    return Err(SealError);
  }
  let (encapsulated, ciphertext) = sealed.map_err(|_| SealError)?;
  Ok((encapsulated.to_bytes().to_vec(), ciphertext))
}

/// The random source `hpke` draws the ephemeral key from, replaying the caller's material.
///
/// `hpke` 0.15.2 derives the ephemeral key pair by reading exactly `Nsk` = 48 bytes from its
/// random source, once, and passing them to `DeriveKeyPair` as `ikmE`. This source serves that
/// single exact read and wipes its copy. Any other request (a second read, another length, a
/// `next_u32` or `next_u64`) marks it misused, and [`seal_with`] then returns [`SealError`].
///
/// `hpke` requires an infallible source, so a misused read cannot itself fail: it is answered
/// with zeros, whatever is computed from them is discarded, and no caller byte is ever repeated
/// or padded. The `hpke` version is pinned exactly in the workspace manifest for this reason.
struct Replay {
  ikm: EphemeralKeyMaterial,
  reads: u8,
  misused: bool,
}

impl Replay {
  const fn new(ikm: EphemeralKeyMaterial) -> Self {
    Self {
      ikm,
      reads: 0,
      misused: false,
    }
  }

  const fn used_exactly_once(&self) -> bool {
    self.reads == 1 && !self.misused
  }
}

impl TryRng for Replay {
  type Error = core::convert::Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    self.misused = true;
    Ok(0)
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    self.misused = true;
    Ok(0)
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
    if self.reads == 0 && dst.len() == EPHEMERAL_IKM_LEN {
      for (out, byte) in dst.iter_mut().zip(self.ikm.bytes()) {
        *out = *byte;
      }
    } else {
      dst.fill(0);
      self.misused = true;
    }
    // The material is served at most once: wipe it now, not only on drop.
    self.ikm.zeroize();
    self.reads = self.reads.saturating_add(1);
    Ok(())
  }
}

impl TryCryptoRng for Replay {}

#[cfg(test)]
mod tests {
  use super::*;
  use hpke::kem::DhP256HkdfSha256;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  fn ikm() -> EphemeralKeyMaterial {
    EphemeralKeyMaterial::from_random_bytes(&[7; EPHEMERAL_IKM_LEN]).unwrap()
  }

  #[test]
  fn serves_one_exact_read_and_wipes_it() {
    let mut source = Replay::new(ikm());
    let mut out = [0u8; EPHEMERAL_IKM_LEN];
    source.try_fill_bytes(&mut out).unwrap();
    assert_eq!(out, [7; EPHEMERAL_IKM_LEN]);
    assert!(source.used_exactly_once());
    assert_eq!(source.ikm.bytes(), &[0; EPHEMERAL_IKM_LEN]);
    // A second read gets nothing of the caller's and marks the source misused.
    let mut again = [1u8; EPHEMERAL_IKM_LEN];
    source.try_fill_bytes(&mut again).unwrap();
    assert_eq!(again, [0; EPHEMERAL_IKM_LEN]);
    assert!(!source.used_exactly_once());
  }

  #[test]
  fn any_other_request_is_misuse() {
    let mut short = Replay::new(ikm());
    let mut out = [1u8; 32];
    short.try_fill_bytes(&mut out).unwrap();
    assert_eq!(out, [0; 32]);
    assert!(!short.used_exactly_once());
    let mut word = Replay::new(ikm());
    word.try_next_u64().unwrap();
    assert!(!word.used_exactly_once());
    let mut word = Replay::new(ikm());
    word.try_next_u32().unwrap();
    assert!(!word.used_exactly_once());
    assert!(!Replay::new(ikm()).used_exactly_once(), "never read");
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "P-256 key derivation under Miri takes minutes; cryptographic backends are tested natively and on WASM"
  )]
  fn sealing_fails_when_hpke_asks_for_anything_else() {
    // DHKEM(P-256) draws a 32-byte ikmE, not 48: the seal must fail, not use padded bytes.
    let (_, public) = DhP256HkdfSha256::derive_keypair(&[9; 32]);
    let sealed = seal_with::<DhP256HkdfSha256>(&public, b"", b"aad", b"{}", &[5; 32], b"id", ikm());
    assert_eq!(sealed, Err(SealError));
  }
}
