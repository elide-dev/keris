//! Windows TPM provider for Linux clients under WSL. Only the classical half
//! of a composite device key. No resident process and no private key bytes.

use std::io::{self, Write};
use std::process::{Command, Stdio};

use base64ct::{Base64, Encoding as _};
use keris_core::{Algorithm, Curve, EcPublicJwk, TokenType};
use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};

use crate::UnsignedCompositeToken;

const HOST: &str = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe";

/// A Windows user-scoped key reference. Persist the handle and public JWK with the enrollment.
#[derive(Debug)]
pub struct TpmDevice {
  handle: u128,
  public: EcPublicJwk,
}

fn invalid() -> io::Error {
  io::Error::new(io::ErrorKind::InvalidData, "Windows TPM operation failed")
}

fn invoke(op: &str, handle: u128, data: &[u8]) -> io::Result<(EcPublicJwk, [u8; 96])> {
  let mut child = Command::new(HOST)
    .args(["-NoProfile", "-NonInteractive", "-Command", include_str!("wsl.ps1")])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()?;
  let mut stdin = child.stdin.take().ok_or_else(invalid)?;
  let written = writeln!(stdin, "{op}\n{handle:032x}\n{}", Base64::encode_string(data));
  drop(stdin);
  let output = child.wait_with_output()?;
  written?;
  if !output.status.success() {
    return Err(invalid());
  }
  let text = std::str::from_utf8(&output.stdout).map_err(|_| invalid())?;
  let mut lines = text.lines();
  let blob = Base64::decode_vec(lines.next().ok_or_else(invalid)?).map_err(|_| invalid())?;
  let bytes = Base64::decode_vec(lines.next().ok_or_else(invalid)?).map_err(|_| invalid())?;
  if lines.next().is_some() {
    return Err(invalid());
  }
  let xy = blob.strip_prefix(b"ECS3\x30\x00\x00\x00").ok_or_else(invalid)?;
  let (x, y) = xy.split_at_checked(48).ok_or_else(invalid)?;
  let key = EcPublicJwk::new(Curve::P384, x, y).map_err(|_| invalid())?;
  let verifier = VerifyingKey::from_sec1_bytes(&[&[4u8][..], xy].concat()).map_err(|_| invalid())?;
  let signature = Signature::from_slice(&bytes).map_err(|_| invalid())?;
  verifier.verify(data, &signature).map_err(|_| invalid())?;
  Ok((key, bytes.try_into().map_err(|_| invalid())?))
}

impl TpmDevice {
  /// Test a fresh random handle using a temporary key, deleted by the host.
  ///
  /// # Errors
  /// Fails on missing interop, CNG refusal or an invalid P-384 signature.
  pub fn probe(nonce: u128) -> io::Result<()> {
    invoke("probe", nonce, format!("Keris TPM probe {nonce:032x}").as_bytes()).map(|_| ())
  }

  /// Create a persistent signing key at a fresh random handle during enrollment.
  /// Never overwrites an existing key.
  ///
  /// # Errors
  /// Returns an error on CNG failure or an invalid proof of possession.
  pub fn create(handle: u128) -> io::Result<Self> {
    let (public, _) = invoke("create", handle, format!("Keris TPM create {handle:032x}").as_bytes())?;
    Ok(Self { handle, public })
  }

  /// Restore a handle with the public key from trusted enrollment state.
  #[must_use]
  pub const fn restore(handle: u128, public: EcPublicJwk) -> Self {
    Self { handle, public }
  }

  /// Public half to include in the composite JWK.
  #[must_use]
  pub const fn public_key(&self) -> &EcPublicJwk {
    &self.public
  }

  /// Produce the ES384 half for an unsigned device token. Pass this and the
  /// independent ML-DSA-87 signature to `UnsignedCompositeToken::finish`.
  ///
  /// # Errors
  /// Rejects a different token profile, a changed public key or a failed signature.
  pub fn sign_device(&self, token: &UnsignedCompositeToken) -> io::Result<[u8; 96]> {
    if token.alg() != Algorithm::Es384MlDsa87 || token.typ() != TokenType::Device {
      return Err(invalid());
    }
    let (public, signature) = invoke("sign", self.handle, token.signing_input())?;
    if public != self.public {
      return Err(invalid());
    }
    Ok(signature)
  }
}

#[cfg(test)]
mod tests {
  #[test]
  #[ignore = "requires WSL interop and a physical P-384 Windows TPM"]
  fn windows_tpm() {
    let id = std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .unwrap()
      .as_nanos();
    super::TpmDevice::probe(id).unwrap();
  }
}
