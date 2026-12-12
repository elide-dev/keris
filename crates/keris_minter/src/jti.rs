//! Token identifiers built from caller-supplied random bytes.
//!
//! The minter draws no randomness: the caller reads the bytes from the operating system's
//! CSPRNG, as the specification requires (section "Hashing and randomness"), and the minter
//! encodes them as lowercase hex, the form of the test vectors.

use core::fmt;

use crate::MintError;

/// The fewest random bytes in a token's `jti`: 128 bits (section "SSH token", table "SSH token
/// claims").
pub const MIN_JTI_BYTES: usize = 16;
/// The fewest random bytes in a DPoP proof's `jti`: 64 bits. RFC 9449 asks only for enough
/// entropy to be unique, and the specification's DPoP example uses 64 bits.
pub const MIN_DPOP_JTI_BYTES: usize = 8;
/// The most random bytes accepted in either kind of `jti`.
pub const MAX_JTI_BYTES: usize = 64;

/// The `jti` of an SSH token, enrollment statement, device token or sudo token.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Jti(String);

impl Jti {
  /// Encodes CSPRNG bytes as a `jti`.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Jti`] for fewer than [`MIN_JTI_BYTES`] or more than [`MAX_JTI_BYTES`]
  /// bytes.
  pub fn from_random_bytes(bytes: &[u8]) -> Result<Self, MintError> {
    hex(bytes, MIN_JTI_BYTES).map(Self)
  }

  /// The encoded identifier.
  #[must_use]
  pub fn as_str(&self) -> &str {
    &self.0
  }
}

impl fmt::Display for Jti {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

/// The `jti` of a DPoP proof.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DpopJti(String);

impl DpopJti {
  /// Encodes CSPRNG bytes as a DPoP proof `jti`.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Jti`] for fewer than [`MIN_DPOP_JTI_BYTES`] or more than
  /// [`MAX_JTI_BYTES`] bytes.
  pub fn from_random_bytes(bytes: &[u8]) -> Result<Self, MintError> {
    hex(bytes, MIN_DPOP_JTI_BYTES).map(Self)
  }

  /// The encoded identifier.
  #[must_use]
  pub fn as_str(&self) -> &str {
    &self.0
  }
}

impl fmt::Display for DpopJti {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

fn hex(bytes: &[u8], min: usize) -> Result<String, MintError> {
  if bytes.len() < min || bytes.len() > MAX_JTI_BYTES {
    return Err(MintError::Jti);
  }
  let mut out = String::with_capacity(bytes.len().saturating_mul(2));
  for byte in bytes {
    for nibble in [byte >> 4, byte & 0xf] {
      out.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
    }
  }
  Ok(out)
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn encodes_lowercase_hex() {
    let jti = Jti::from_random_bytes(&[
      0xf3, 0x16, 0xe0, 0xce, 0xdf, 0x32, 0xce, 0xbf, 0x6a, 0xab, 0x4e, 0x26, 0x17, 0xd3, 0x01, 0xaa,
    ])
    .unwrap();
    assert_eq!(jti.as_str(), "f316e0cedf32cebf6aab4e2617d301aa");
    assert_eq!(
      DpopJti::from_random_bytes(&[0x85, 0x82, 0x73, 0xcc, 0x8f, 0x4f, 0xa3, 0xf8])
        .unwrap()
        .to_string(),
      "858273cc8f4fa3f8"
    );
  }

  #[test]
  fn enforces_entropy() {
    assert!(matches!(Jti::from_random_bytes(&[0; 15]), Err(MintError::Jti)));
    assert!(matches!(Jti::from_random_bytes(&[0; 65]), Err(MintError::Jti)));
    assert!(Jti::from_random_bytes(&[0; 64]).is_ok());
    assert!(matches!(DpopJti::from_random_bytes(&[0; 7]), Err(MintError::Jti)));
    assert!(DpopJti::from_random_bytes(&[0; 8]).is_ok());
  }
}
