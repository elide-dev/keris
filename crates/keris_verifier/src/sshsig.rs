//! SSHSIG signature verification for every key type of the table "SSH key types and their alg
//! values" (sections "SSH token" and "Enrollment rules"; OpenSSH `PROTOCOL.sshsig`,
//! `PROTOCOL.u2f`).
//!
//! `keris_core` has already parsed the SSHSIG strictly: the key type is allowed, the namespace
//! and hash are right, the signature algorithm belongs to the key, and RSA keys are 3072 to 8192
//! bits. What is left is the signature itself, over [`SshSig::signed_data`]:
//!
//! - Ed25519 with RFC 8032 strict verification (`verify_strict`): small-order keys and
//!   non-canonical encodings are rejected.
//! - ECDSA with the curve's hash (SHA-256, SHA-384, SHA-512 for P-521). R and S are SSH
//!   `mpint`s, which must be minimal and positive, and lie in `[1, n - 1]`. High S is accepted.
//! - RSA: PKCS #1 v1.5 with SHA-512 (`rsa-sha2-512`) only, the signature exactly as long as the
//!   modulus.
//! - FIDO (`sk-`) keys sign `SHA-256(application) || flags || counter || SHA-256(signed data)`.
//!   The user-presence flag must be set ("With a FIDO-backed SSH key, every token needs a
//!   touch."). The user-verification flag and the counter are not checked: the specification
//!   requires presence only, and a counter cannot be checked without per-key server state.

use keris_core::{Algorithm, SshSig};
use sha2::{Digest as _, Sha256, Sha512};

/// The FIDO authenticator flag for user presence (CTAP2, `authenticatorData` flags bit 0).
const USER_PRESENT: u8 = 0x01;

/// Whether `sig` is a valid signature over `message`, the JWS signing input.
pub(crate) fn verify(sig: &SshSig, message: &[u8]) -> bool {
  let signed = sig.signed_data(message);
  let key = sig.public_key();
  let signature = sig.signature();
  let mut blob = Reader(key.blob());
  // Every key blob starts with its type name, which `keris_core` has checked.
  if blob.string().is_none() {
    return false;
  }
  match key.algorithm() {
    Algorithm::SshsigEd25519 => blob
      .string()
      .is_some_and(|pk| ed25519(pk, &signed, signature.signature())),
    Algorithm::SshsigEcdsaP256 => blob.skip_string().and_then(|()| blob.string()).is_some_and(|point| {
      ecdsa_signature::<32>(signature.signature()).is_some_and(|(r, s)| p256_verify(point, &signed, &r, &s))
    }),
    Algorithm::SshsigEcdsaP384 => blob.skip_string().and_then(|()| blob.string()).is_some_and(|point| {
      ecdsa_signature::<48>(signature.signature()).is_some_and(|(r, s)| p384_verify(point, &signed, &r, &s))
    }),
    Algorithm::SshsigEcdsaP521 => blob.skip_string().and_then(|()| blob.string()).is_some_and(|point| {
      ecdsa_signature::<66>(signature.signature()).is_some_and(|(r, s)| p521_verify(point, &signed, &r, &s))
    }),
    Algorithm::SshsigSkEd25519 => {
      let (Some(pk), Some(application)) = (blob.string(), blob.string()) else {
        return false;
      };
      let Some(data) = sk_signed_data(application, signature.sk_flags_and_counter(), &signed) else {
        return false;
      };
      ed25519(pk, &data, signature.signature())
    }
    Algorithm::SshsigSkEcdsaP256 => {
      let (Some(()), Some(point), Some(application)) = (blob.skip_string(), blob.string(), blob.string()) else {
        return false;
      };
      let Some(data) = sk_signed_data(application, signature.sk_flags_and_counter(), &signed) else {
        return false;
      };
      ecdsa_signature::<32>(signature.signature()).is_some_and(|(r, s)| p256_verify(point, &data, &r, &s))
    }
    Algorithm::SshsigRsaSha512 => {
      let (Some(e), Some(n)) = (blob.string(), blob.string()) else {
        return false;
      };
      rsa_sha512(e, n, &signed, signature.signature())
    }
    _ => false,
  }
}

/// What a FIDO authenticator signs (OpenSSH `PROTOCOL.u2f`): the application and message
/// hashes around the flags and counter. `None` without user presence.
fn sk_signed_data(application: &[u8], flags_and_counter: Option<(u8, u32)>, signed: &[u8]) -> Option<Vec<u8>> {
  let (flags, counter) = flags_and_counter?;
  if flags & USER_PRESENT == 0 {
    return None;
  }
  let mut data = Sha256::digest(application).to_vec();
  data.push(flags);
  data.extend_from_slice(&counter.to_be_bytes());
  data.extend_from_slice(&Sha256::digest(signed));
  Some(data)
}

fn ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
  let (Ok(public_key), Ok(signature)) = (<&[u8; 32]>::try_from(public_key), <&[u8; 64]>::try_from(signature)) else {
    return false;
  };
  let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(public_key) else {
    return false;
  };
  key
    .verify_strict(message, &ed25519_dalek::Signature::from_bytes(signature))
    .is_ok()
}

/// The SSH ECDSA signature `string(mpint r || mpint s)`'s contents, as fixed-width `R` and `S`.
fn ecdsa_signature<const N: usize>(signature: &[u8]) -> Option<([u8; N], [u8; N])> {
  let mut r = Reader(signature);
  let (rr, ss) = (r.string()?, r.string()?);
  if !r.0.is_empty() {
    return None;
  }
  Some((mpint_fixed(rr)?, mpint_fixed(ss)?))
}

/// A positive, minimally encoded SSH `mpint` (RFC 4251 section 5), left-padded to `N` bytes.
fn mpint_fixed<const N: usize>(mpint: &[u8]) -> Option<[u8; N]> {
  let digits = match mpint {
    [] => return None,
    [first, ..] if first & 0x80 != 0 => return None,
    [0, rest @ ..] => match rest.first() {
      Some(next) if next & 0x80 != 0 => rest,
      _ => return None,
    },
    _ => mpint,
  };
  let mut out = [0; N];
  let start = N.checked_sub(digits.len())?;
  out.get_mut(start..)?.copy_from_slice(digits);
  Some(out)
}

fn p256_verify(point: &[u8], message: &[u8], r: &[u8; 32], s: &[u8; 32]) -> bool {
  use p256::ecdsa::signature::Verifier as _;
  use p256::ecdsa::{Signature, VerifyingKey};
  let (Ok(key), Ok(signature)) = (VerifyingKey::from_sec1_bytes(point), Signature::from_scalars(*r, *s)) else {
    return false;
  };
  key.verify(message, &signature).is_ok()
}

fn p384_verify(point: &[u8], message: &[u8], r: &[u8; 48], s: &[u8; 48]) -> bool {
  use p384::ecdsa::signature::Verifier as _;
  use p384::ecdsa::{Signature, VerifyingKey};
  let (Ok(key), Ok(signature)) = (VerifyingKey::from_sec1_bytes(point), Signature::from_scalars(*r, *s)) else {
    return false;
  };
  key.verify(message, &signature).is_ok()
}

fn p521_verify(point: &[u8], message: &[u8], r: &[u8; 66], s: &[u8; 66]) -> bool {
  use p521::ecdsa::signature::Verifier as _;
  use p521::ecdsa::{Signature, VerifyingKey};
  let (Ok(key), Ok(signature)) = (VerifyingKey::from_sec1_bytes(point), Signature::from_scalars(*r, *s)) else {
    return false;
  };
  key.verify(message, &signature).is_ok()
}

/// RSA PKCS #1 v1.5 with SHA-512, for a key of 3072 to 8192 bits.
fn rsa_sha512(e: &[u8], n: &[u8], message: &[u8], signature: &[u8]) -> bool {
  use rsa::pkcs1v15::{Signature, VerifyingKey};
  use rsa::signature::Verifier as _;
  use rsa::{BoxedUint, PublicKey};
  let (Some(e), Some(n)) = (mpint_positive(e), mpint_positive(n)) else {
    return false;
  };
  let Ok(key) = PublicKey::new_with_size_limits(
    BoxedUint::from_be_slice_vartime(n),
    BoxedUint::from_be_slice_vartime(e),
    keris_core::MIN_RSA_BITS..=keris_core::MAX_RSA_BITS,
  ) else {
    return false;
  };
  let Ok(signature) = Signature::try_from(signature) else {
    return false;
  };
  VerifyingKey::<Sha512>::new(key).verify(message, &signature).is_ok()
}

/// The magnitude of a positive, minimally encoded `mpint`.
fn mpint_positive(mpint: &[u8]) -> Option<&[u8]> {
  match mpint {
    [] => None,
    [first, ..] if first & 0x80 != 0 => None,
    [0, rest @ ..] => rest.first().filter(|next| **next & 0x80 != 0).map(|_| rest),
    _ => Some(mpint),
  }
}

/// Reads SSH wire-format strings (RFC 4251 section 5).
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
  fn string(&mut self) -> Option<&'a [u8]> {
    let (len, rest) = self.0.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    let (value, rest) = rest.split_at_checked(len)?;
    self.0 = rest;
    Some(value)
  }

  fn skip_string(&mut self) -> Option<()> {
    self.string().map(|_| ())
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn mpints_must_be_minimal_and_positive() {
    assert_eq!(mpint_fixed::<4>(&[1, 2]), Some([0, 0, 1, 2]));
    assert_eq!(mpint_fixed::<4>(&[0, 0x80]), Some([0, 0, 0, 0x80]));
    assert_eq!(mpint_fixed::<4>(&[0, 0x80, 0, 0, 0]), Some([0x80, 0, 0, 0]));
    assert_eq!(mpint_fixed::<4>(&[0, 0x80, 0, 0, 0, 0]), None);
    assert_eq!(mpint_fixed::<4>(&[0, 1]), None);
    assert_eq!(mpint_fixed::<4>(&[0]), None);
    assert_eq!(mpint_fixed::<4>(&[]), None);
    assert_eq!(mpint_fixed::<4>(&[0x80]), None);
    assert_eq!(mpint_fixed::<2>(&[1, 2, 3]), None);
    assert_eq!(mpint_positive(&[0, 0x80, 1]), Some(&[0x80, 1][..]));
    assert_eq!(mpint_positive(&[0, 1]), None);
    assert_eq!(mpint_positive(&[0xff]), None);
  }

  #[test]
  fn ecdsa_signatures_have_two_mpints_and_nothing_else() {
    let two = [0, 0, 0, 1, 5, 0, 0, 0, 1, 6];
    assert_eq!(ecdsa_signature::<2>(&two), Some(([0, 5], [0, 6])));
    assert_eq!(ecdsa_signature::<2>(&[&two[..], &[0]].concat()), None);
    assert_eq!(ecdsa_signature::<2>(&two[..9]), None);
  }

  #[test]
  fn fido_data_needs_user_presence() {
    assert!(sk_signed_data(b"ssh:", Some((0x00, 1)), b"m").is_none());
    assert!(sk_signed_data(b"ssh:", Some((0x04, 1)), b"m").is_none());
    assert!(sk_signed_data(b"ssh:", None, b"m").is_none());
    let data = sk_signed_data(b"ssh:", Some((0x05, 7)), b"m").unwrap();
    assert_eq!(data.len(), 32 + 1 + 4 + 32);
    assert_eq!(data.get(32..37), Some(&[0x05, 0, 0, 0, 7][..]));
  }
}
