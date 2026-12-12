//! The device secret (section "Device secret"): the HPKE pre-shared key of the `epy` profile.

use core::fmt;

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The length of a device secret, in bytes.
pub const DEVICE_SECRET_LEN: usize = 32;

/// A device secret: 32 bytes the server drew from its CSPRNG at enrollment, used as the HPKE
/// `psk` of every `epy` the device seals.
///
/// Its bytes never appear in `Debug` output, it has no `PartialEq` (a secret should not be
/// compared with a variable-time `==`), and its bytes are overwritten with zeros when the value is
/// dropped. Copies the caller made before constructing it are the caller's to wipe.
#[derive(Clone)]
pub struct DeviceSecret([u8; DEVICE_SECRET_LEN]);

impl DeviceSecret {
  /// Wraps the 32 secret bytes.
  #[must_use]
  pub const fn new(bytes: [u8; DEVICE_SECRET_LEN]) -> Self {
    Self(bytes)
  }

  /// Wraps the secret from a slice, which must be exactly [`DEVICE_SECRET_LEN`] bytes.
  ///
  /// # Errors
  ///
  /// Returns [`DeviceSecretLengthError`] for any other length.
  pub fn from_slice(bytes: &[u8]) -> Result<Self, DeviceSecretLengthError> {
    let array: [u8; DEVICE_SECRET_LEN] = bytes.try_into().map_err(|_| DeviceSecretLengthError)?;
    Ok(Self(array))
  }

  /// Decodes the secret from canonical unpadded base64url straight into its own storage, so no
  /// intermediate copy of the bytes is left behind. `None` unless the text decodes to exactly
  /// [`DEVICE_SECRET_LEN`] bytes.
  pub(crate) fn from_base64url(text: &str) -> Option<Self> {
    let mut secret = Self([0; DEVICE_SECRET_LEN]);
    // On failure `secret` is dropped, which wipes whatever was partly decoded.
    let len = Base64UrlUnpadded::decode(text, &mut secret.0).ok()?.len();
    (len == DEVICE_SECRET_LEN).then_some(secret)
  }

  /// The secret bytes, to hand to HPKE as the `psk`.
  #[must_use]
  pub const fn expose(&self) -> &[u8; DEVICE_SECRET_LEN] {
    &self.0
  }
}

impl Zeroize for DeviceSecret {
  fn zeroize(&mut self) {
    self.0.zeroize();
  }
}

impl Drop for DeviceSecret {
  fn drop(&mut self) {
    self.0.zeroize();
  }
}

impl ZeroizeOnDrop for DeviceSecret {}

impl fmt::Debug for DeviceSecret {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("DeviceSecret(..)")
  }
}

/// A device secret was not [`DEVICE_SECRET_LEN`] bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("device secret must be 32 bytes")]
pub struct DeviceSecretLengthError;

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn hides_and_checks_its_bytes() {
    let secret = DeviceSecret::new([0xa5; 32]);
    assert_eq!(format!("{secret:?}"), "DeviceSecret(..)");
    assert_eq!(secret.expose(), &[0xa5; 32]);
    assert_eq!(DeviceSecret::from_slice(&[0xa5; 32]).unwrap().expose(), secret.expose());
    assert_eq!(DeviceSecret::from_slice(&[0; 31]).err(), Some(DeviceSecretLengthError));
    assert_eq!(DeviceSecret::from_slice(&[0; 33]).err(), Some(DeviceSecretLengthError));
    let mut wiped = DeviceSecret::new([1; 32]);
    wiped.zeroize();
    assert_eq!(wiped.expose(), &[0; 32]);
  }
}
