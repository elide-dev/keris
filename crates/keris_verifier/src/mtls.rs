//! The TLS client certificate of the mTLS binding profile (section "mTLS binding profile"):
//! its SHA-256 hash, which a bound token names in `cnf.x5t#S256`, and its EC public key.
//!
//! Enterprise deployments MUST validate the chain and device policy at TLS termination. This parser does not validate
//! X.509: no chain, no names, no validity period, no extensions, and not its self-signature,
//! since the TLS handshake already proved possession of its key. The DER is walked just far
//! enough to reach `subjectPublicKeyInfo`, and every element on the way must be strict DER.

use keris_core::claims::Confirmation;
use keris_core::{Curve, EcPublicJwk, certificate_thumbprint, parse_client_cert_field};

use crate::VerifyError;
use crate::context::Context;

/// The largest certificate accepted, in DER bytes. A self-signed P-256 certificate is a few
/// hundred bytes; the limit is the single-header-value size of section "Transport".
pub const MAX_CERTIFICATE_BYTES: usize = 12 * 1024;

/// Why a client certificate cannot be used for a binding.
///
/// A connection whose certificate is refused can still carry unbound tokens: verify them with
/// no certificate in the [`Context`]. Bound tokens then fail with [`VerifyError::Binding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CertificateError {
  /// Not a DER certificate this profile can read: indefinite or non-minimal lengths, truncated
  /// or trailing bytes, a missing element, more than [`MAX_CERTIFICATE_BYTES`], or a
  /// `Client-Cert` value that is not a byte sequence.
  #[error("client certificate is malformed")]
  Malformed,
  /// The key is not an uncompressed point on a supported curve (section "Certificate").
  #[error("client certificate key is unsupported")]
  UnsupportedKey,
}

/// A client certificate: its SHA-256 hash and its EC public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientCertificate {
  thumbprint: [u8; 32],
  key: EcPublicJwk,
}

impl ClientCertificate {
  /// Reads the certificate the TLS stack received, in DER.
  ///
  /// # Errors
  ///
  /// Returns [`CertificateError::Malformed`] or [`CertificateError::UnsupportedKey`].
  pub fn from_der(der: &[u8]) -> Result<Self, CertificateError> {
    if der.len() > MAX_CERTIFICATE_BYTES {
      return Err(CertificateError::Malformed);
    }
    let key = subject_public_key(der)?;
    Ok(Self {
      thumbprint: certificate_thumbprint(der),
      key,
    })
  }

  /// Reads the certificate a TLS terminator forwarded in the `Client-Cert` header field (RFC
  /// 9440; section "Deployment"). The service must accept that header only from its
  /// terminator, which removes any copy the client sent.
  ///
  /// # Errors
  ///
  /// As [`ClientCertificate::from_der`], and [`CertificateError::Malformed`] when the value is
  /// not a single byte sequence.
  pub fn from_client_cert_header(value: &str) -> Result<Self, CertificateError> {
    // Base64 of the largest accepted certificate, plus the two colons.
    if value.len() > MAX_CERTIFICATE_BYTES.div_ceil(3).saturating_mul(4).saturating_add(2) {
      return Err(CertificateError::Malformed);
    }
    Self::from_der(&parse_client_cert_field(value).map_err(|_| CertificateError::Malformed)?)
  }

  /// The SHA-256 hash of the DER certificate, the value of `cnf.x5t#S256`.
  #[must_use]
  pub const fn thumbprint(&self) -> &[u8; 32] {
    &self.thumbprint
  }

  /// The certificate's EC public key.
  #[must_use]
  pub const fn public_key(&self) -> &EcPublicJwk {
    &self.key
  }
}

/// Checks a token's certificate binding, if it has one (section "Binding"). Returns whether the
/// token is certificate-bound.
///
/// A token bound with `x5t#S256` needs a certificate on the connection whose hash is that
/// value and, for a device or sudo token, whose key is the pinned EC key (`pinned`). A
/// `jkt` binding never holds here: it is DPoP's, checked only with a proof.
pub(crate) fn check_binding(
  cnf: Option<&Confirmation>,
  context: &Context<'_>,
  pinned: Option<&EcPublicJwk>,
) -> Result<bool, VerifyError> {
  match cnf {
    None => Ok(false),
    Some(Confirmation::X5tS256(thumbprint)) => {
      let certificate = context.client_certificate().ok_or(VerifyError::Binding)?;
      if certificate.thumbprint != *thumbprint || pinned.is_some_and(|key| *key != certificate.key) {
        return Err(VerifyError::Binding);
      }
      Ok(true)
    }
    Some(_) => Err(VerifyError::Binding),
  }
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
/// `[0] EXPLICIT Version`.
const VERSION: u8 = 0xa0;
/// `AlgorithmIdentifier { id-ecPublicKey, prime256v1 }` (RFC 5480 section 2.1.1), as DER.
const EC_P256_ALGORITHM: [u8; 19] = [
  0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
];

/// id-ecPublicKey with secp384r1 (RFC 5480).
#[cfg(feature = "es384")]
const EC_P384_ALGORITHM: [u8; 16] = [
  0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,
];

/// A cursor over DER elements: tag, definite minimal length, contents.
struct Der<'a> {
  rest: &'a [u8],
}

impl<'a> Der<'a> {
  const fn new(bytes: &'a [u8]) -> Self {
    Self { rest: bytes }
  }

  const fn is_empty(&self) -> bool {
    self.rest.is_empty()
  }

  /// The next element's tag and contents. Only low tag numbers, and lengths in short form or in
  /// one or two minimal long-form bytes, are DER this profile needs; anything else, including
  /// the indefinite form, is malformed.
  fn read(&mut self) -> Result<(u8, &'a [u8]), CertificateError> {
    let (&tag, rest) = self.rest.split_first().ok_or(CertificateError::Malformed)?;
    if tag & 0x1f == 0x1f {
      return Err(CertificateError::Malformed);
    }
    let (&first, rest) = rest.split_first().ok_or(CertificateError::Malformed)?;
    let (length, rest) = match first {
      0x00..=0x7f => (usize::from(first), rest),
      0x81 => match rest.split_first() {
        Some((&length, rest)) if length >= 0x80 => (usize::from(length), rest),
        _ => return Err(CertificateError::Malformed),
      },
      0x82 => match rest.split_first_chunk::<2>() {
        Some((length, rest)) if u16::from_be_bytes(*length) >= 0x100 => {
          (usize::from(u16::from_be_bytes(*length)), rest)
        }
        _ => return Err(CertificateError::Malformed),
      },
      _ => return Err(CertificateError::Malformed),
    };
    let (contents, rest) = rest.split_at_checked(length).ok_or(CertificateError::Malformed)?;
    self.rest = rest;
    Ok((tag, contents))
  }

  /// The next element's contents, which must have tag `tag`.
  fn expect(&mut self, tag: u8) -> Result<&'a [u8], CertificateError> {
    match self.read()? {
      (found, contents) if found == tag => Ok(contents),
      _ => Err(CertificateError::Malformed),
    }
  }

  /// Nothing may follow.
  fn end(&self) -> Result<(), CertificateError> {
    if self.is_empty() {
      Ok(())
    } else {
      Err(CertificateError::Malformed)
    }
  }
}

/// Walks `Certificate` (RFC 5280 section 4.1) to `subjectPublicKeyInfo` and reads its EC
/// key.
fn subject_public_key(der: &[u8]) -> Result<EcPublicJwk, CertificateError> {
  let mut outer = Der::new(der);
  let certificate = outer.expect(SEQUENCE)?;
  outer.end()?;

  let mut certificate = Der::new(certificate);
  let tbs = certificate.expect(SEQUENCE)?;
  certificate.expect(SEQUENCE)?; // signatureAlgorithm
  certificate.expect(BIT_STRING)?; // signatureValue
  certificate.end()?;

  let mut tbs = Der::new(tbs);
  let (mut tag, _) = tbs.read()?;
  if tag == VERSION {
    (tag, _) = tbs.read()?;
  }
  if tag != INTEGER {
    return Err(CertificateError::Malformed); // serialNumber
  }
  for _ in ["signature", "issuer", "validity", "subject"] {
    tbs.expect(SEQUENCE)?;
  }
  let spki = tbs.expect(SEQUENCE)?;
  // issuerUniqueID, subjectUniqueID and extensions are not read, but must be well formed.
  while !tbs.is_empty() {
    tbs.read()?;
  }

  let mut spki = Der::new(spki);
  let algorithm = spki.expect(SEQUENCE)?;
  let key = spki.expect(BIT_STRING)?;
  spki.end()?;
  #[cfg(feature = "es384")]
  if algorithm == EC_P384_ALGORITHM {
    let Some((&[0x00, 0x04], point)) = key.split_first_chunk::<2>() else {
      return Err(CertificateError::UnsupportedKey);
    };
    let Some((x, y)) = point.split_first_chunk::<48>() else {
      return Err(CertificateError::UnsupportedKey);
    };
    let (_, sec1) = key.split_first().ok_or(CertificateError::UnsupportedKey)?;
    if y.len() != 48 || p384::ecdsa::VerifyingKey::from_sec1_bytes(sec1).is_err() {
      return Err(CertificateError::UnsupportedKey);
    }
    return EcPublicJwk::new(Curve::P384, x, y).map_err(|_| CertificateError::UnsupportedKey);
  }
  if algorithm != EC_P256_ALGORITHM {
    return Err(CertificateError::UnsupportedKey);
  }
  // No unused bits, then an uncompressed point: 0x04 || x || y.
  let Some((&[0x00, 0x04], point)) = key.split_first_chunk::<2>() else {
    return Err(CertificateError::UnsupportedKey);
  };
  let Some((x, y)) = point.split_first_chunk::<32>() else {
    return Err(CertificateError::UnsupportedKey);
  };
  if y.len() != 32 || !on_p256(key) {
    return Err(CertificateError::UnsupportedKey);
  }
  EcPublicJwk::new(Curve::P256, x, y).map_err(|_| CertificateError::UnsupportedKey)
}

/// Whether `bit_string` (an unused-bits byte, then a SEC1 point) holds a point on P-256.
fn on_p256(bit_string: &[u8]) -> bool {
  bit_string
    .split_first()
    .is_some_and(|(_, point)| p256::ecdsa::VerifyingKey::from_sec1_bytes(point).is_ok())
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  fn read(bytes: &[u8]) -> Result<(u8, Vec<u8>), CertificateError> {
    let mut der = Der::new(bytes);
    let (tag, contents) = der.read()?;
    der.end()?;
    Ok((tag, contents.to_vec()))
  }

  #[test]
  fn lengths_must_be_definite_minimal_and_within_the_input() {
    assert_eq!(read(&[0x04, 0x01, 0xaa]), Ok((0x04, vec![0xaa])));
    assert_eq!(read(&[0x04, 0x00]), Ok((0x04, vec![])));
    let long = [&[0x04, 0x81, 0x80][..], &[0u8; 0x80]].concat();
    assert_eq!(read(&long).map(|(_, c)| c.len()), Ok(0x80));
    let longer = [&[0x04, 0x82, 0x01, 0x00][..], &[0u8; 0x100]].concat();
    assert_eq!(read(&longer).map(|(_, c)| c.len()), Ok(0x100));
    for bad in [
      &[][..],
      &[0x04],
      &[0x04, 0x02, 0xaa],                   // longer than the input
      &[0x04, 0x80, 0xaa, 0x00, 0x00],       // indefinite
      &[0x04, 0x81, 0x01, 0xaa],             // long form for a short length
      &[0x04, 0x82, 0x00, 0x80],             // two bytes for a one-byte length
      &[0x04, 0x83, 0x00, 0x00, 0x01, 0xaa], // three length bytes
      &[0x04, 0x84, 0xff, 0xff, 0xff, 0xff], // far over the input
      &[0x04, 0x81],                         // truncated length
      &[0x1f, 0x81, 0x01, 0x00],             // high tag number
      &[0x04, 0x01, 0xaa, 0x00],             // trailing byte
    ] {
      assert_eq!(read(bad), Err(CertificateError::Malformed), "{bad:02x?}");
    }
  }
}
