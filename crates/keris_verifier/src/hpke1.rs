//! The only module that calls the `hpke` crate: HPKE-1 opening (DHKEM(P-384, HKDF-SHA384),
//! HKDF-SHA384, AES-256-GCM), single shot (RFC 9180 sections 5.1.2 and 6.1).
//!
//! Kept small and private so that replacing the `hpke` crate touches nothing else. Production
//! code opens in PSK mode only; base mode exists here only for the draft's base-mode example.

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha384;
use hpke::kem::DhP384HkdfSha384;
use hpke::{Deserializable, Kem, OpModeR, PskBundle};

/// HPKE decapsulation or decryption failed, or an input was malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OpenError;

/// A recipient private key for HPKE-1. The `hpke` crate wipes it on drop.
pub(crate) struct RecipientSecret(<DhP384HkdfSha384 as Kem>::PrivateKey);

impl RecipientSecret {
  /// Parses a 48-byte big-endian scalar in `[1, n - 1]`.
  pub(crate) fn from_scalar(d: &[u8]) -> Result<Self, OpenError> {
    <DhP384HkdfSha384 as Kem>::PrivateKey::from_bytes(d)
      .map(Self)
      .map_err(|_| OpenError)
  }
}

/// `OpenPSK(enc, skR, info, aad, ct, psk, psk_id)`. The encapsulated key must be an
/// uncompressed P-384 point on the curve, not the identity.
pub(crate) fn open_psk(
  recipient: &RecipientSecret,
  encapsulated_key: &[u8],
  info: &[u8],
  aad: &[u8],
  ciphertext: &[u8],
  psk: &[u8],
  psk_id: &[u8],
) -> Result<Vec<u8>, OpenError> {
  let bundle = PskBundle::new(psk, psk_id).map_err(|_| OpenError)?;
  open(
    &OpModeR::Psk(bundle),
    recipient,
    encapsulated_key,
    info,
    aad,
    ciphertext,
  )
}

fn open(
  mode: &OpModeR<'_, DhP384HkdfSha384>,
  recipient: &RecipientSecret,
  encapsulated_key: &[u8],
  info: &[u8],
  aad: &[u8],
  ciphertext: &[u8],
) -> Result<Vec<u8>, OpenError> {
  let encapsulated = <DhP384HkdfSha384 as Kem>::EncappedKey::from_bytes(encapsulated_key).map_err(|_| OpenError)?;
  hpke::single_shot_open::<AesGcm256, HkdfSha384, DhP384HkdfSha384>(
    mode,
    &recipient.0,
    &encapsulated,
    info,
    ciphertext,
    aad,
  )
  .map_err(|_| OpenError)
}

#[cfg(test)]
mod tests {
  use super::*;
  use keris_core::base64url;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  /// draft-ietf-jose-hpke-encrypt-22 appendix A.3: an HPKE-1 integrated-encryption JWE in base
  /// mode, made by another implementation, opened with this module's `info` (empty) and `aad`
  /// (the protected header segment) construction. The public API refuses base mode.
  #[test]
  #[cfg_attr(
    miri,
    ignore = "HPKE under Miri takes minutes per open; cryptographic backends are tested natively and on WASM"
  )]
  fn opens_the_jose_hpke_appendix_a3_example() {
    let d = base64url::decode("UzFpz5G-_kWkiCKWCWdRXFxVoz9fTY4u9I_XmfPoOI7eEf0glEARLbsx06wb1EYu").unwrap();
    let key = RecipientSecret::from_scalar(&d).unwrap();
    let jwe = concat!(
      "eyJhbGciOiJIUEtFLTEiLCJraWQiOiJLNFAtU0pIbnFVcHotcVRYbFlDQlY2SVRGdThzSF9nc3gyS0dNRWNqazlzIn0.",
      "BG5NsNBMLw2aHZgcyEGwC2D5L3NQqWp6TCVneiNrWzK9OCuIqpZ6mxkTxf-UXtO2BiQjFLSm2GCnPItrjFEjHzTvg_aPUjZVNsSWFhgHseLC",
      "40zvBvBqhqGyRT1btnzhYw..k283DSyVnTKkfQnB0ngaY03st55x1OBqHLvnvp7VM0jA-yxgC7QgdAiyDCxfnpBgLE680KyJPJcDo0F9K50O",
      "2wZOBC5VAPUZlvkOkGucTvEfnVn6HPd1c-Btpm4eMEHOzEZ69nMQptgOtaA_XTdhiA34CX_bMaPO0MwrXu76HrMlfSXZ1C-298ZPHDOBHUx4",
      "IJROJaXMh4NKq76VLkIsdAdgguT4SXaTYBka5c1vEcLtjQh5zKtQHXHHevHO6gZmneYsg6sx-PvrXPItQe33bGwYAJ5zxhKTynoOfDa_zfZF",
      "SdWz3OX1wMa8WZMbCU1ibIjiEv0H1pOO0cs8mt7Xs5xjTqKBlW6m8EecD2H9YBqB4DVbMsckNnxkqIEM."
    );
    let parts: Vec<&str> = jwe.split('.').collect();
    let [header, encapsulated, iv, ciphertext, tag] = parts.as_slice() else {
      panic!("five parts")
    };
    assert_eq!((*iv, *tag), ("", ""));
    let enc = base64url::decode(encapsulated).unwrap();
    let ct = base64url::decode(ciphertext).unwrap();
    let plaintext = open(&OpModeR::Base, &key, &enc, b"", header.as_bytes(), &ct).unwrap();
    assert!(
      String::from_utf8(plaintext)
        .unwrap()
        .starts_with("You can trust us to stick with you")
    );
    // The aad is the header segment exactly, and the info is empty: anything else fails.
    assert_eq!(
      open(&OpModeR::Base, &key, &enc, b"", &header.as_bytes()[1..], &ct),
      Err(OpenError)
    );
    assert_eq!(
      open(&OpModeR::Base, &key, &enc, b"x", header.as_bytes(), &ct),
      Err(OpenError)
    );
    // The production path, PSK mode, refuses it: the key schedule differs.
    assert_eq!(
      open_psk(&key, &enc, b"", header.as_bytes(), &ct, &[1; 32], b"id"),
      Err(OpenError)
    );
  }
}
