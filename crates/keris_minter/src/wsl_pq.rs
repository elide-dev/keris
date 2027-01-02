//! Fallback for Windows TPMs without native ML-DSA-87.
use super::{HOST, UnsignedCompositeToken, invalid};
use base64ct::{Base64, Encoding as _};
use keris_core::{Algorithm, MlDsa87PublicJwk, TokenType};
use ml_dsa::{ExpandedSigningKey, MlDsa87, Seed};
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// Public device material and a TPM-wrapped seed. The nonexportable
/// Windows key has a separate namespace from the P-384 signing key.
#[derive(Debug)]
pub struct WrappedDeviceKey {
  handle: u128,
  blob: [u8; 256],
  public: MlDsa87PublicJwk,
}

fn call(handle: u128, blob: Option<&[u8; 256]>, out: &mut [u8]) -> io::Result<()> {
  let mut child = Command::new(HOST)
    .env_clear()
    .env("PATH", "/usr/bin:/bin")
    .args(["-NoProfile", "-NonInteractive", "-Command", include_str!("wsl_pq.ps1")])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()?;
  let mut stdin = child.stdin.take().ok_or_else(invalid)?;
  let write = if let Some(wrapped) = blob {
    writeln!(stdin, "open\n{handle:032x}\n{}", Base64::encode_string(wrapped))
  } else {
    writeln!(stdin, "create\n{handle:032x}")
  };
  drop(stdin);
  let mut stdout = child.stdout.take().ok_or_else(invalid)?;
  let read = stdout.read_exact(out);
  let extra = stdout.read(&mut [0; 1]);
  drop(stdout);
  if !child.wait()?.success() || write.is_err() || read.is_err() || extra? != 0 {
    return Err(invalid());
  }
  Ok(())
}
fn open(handle: u128, blob: &[u8; 256]) -> io::Result<Box<ExpandedSigningKey<MlDsa87>>> {
  let mut seed = Zeroizing::new(Seed::default());
  call(handle, Some(blob), seed.as_mut_slice())?;
  Ok(Box::new(ExpandedSigningKey::from_seed(&seed)))
}
impl WrappedDeviceKey {
  /// Provision once using a new user-scoped Windows TPM wrapping key.
  /// # Errors
  /// Fails if the handle exists, TPM protection fails or public key derivation fails.
  pub fn create(handle: u128) -> io::Result<Self> {
    let mut blob = [0; 256];
    call(handle, None, &mut blob)?;
    let public =
      MlDsa87PublicJwk::new(open(handle, &blob)?.verifying_key().encode().as_slice()).map_err(|_| invalid())?;
    Ok(Self { handle, blob, public })
  }
  /// Reopen with the enrolled public key. The next signature checks the pin.
  #[must_use]
  pub const fn restore(handle: u128, blob: [u8; 256], public: MlDsa87PublicJwk) -> Self {
    Self { handle, blob, public }
  }
  /// Ciphertext for persistent storage.
  #[must_use]
  pub const fn wrapped(&self) -> &[u8; 256] {
    &self.blob
  }
  /// Public ML-DSA half of the Keris device key.
  #[must_use]
  pub const fn public_key(&self) -> &MlDsa87PublicJwk {
    &self.public
  }
  /// Sign only a P-384 composite device token, using the Keris context.
  /// # Errors
  /// Refuses incompatible profiles, a changed public key or a failed TPM operation.
  pub fn sign_device(&self, token: &UnsignedCompositeToken) -> io::Result<Vec<u8>> {
    if token.alg() != Algorithm::Es384MlDsa87 || token.typ() != TokenType::Device {
      return Err(invalid());
    }
    let key = open(self.handle, &self.blob)?;
    if key.verifying_key().encode().as_slice() != self.public.public_key() {
      return Err(invalid());
    }
    let sig = key
      .sign_deterministic(token.signing_input(), token.ml_dsa_context())
      .map_err(|_| invalid())?;
    Ok(sig.encode().as_slice().to_vec())
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use keris_core::{CompositeKeyId, KeyRole};

  #[test]
  fn reject_wrong_profiles_before_opening_tpm() {
    let key = ExpandedSigningKey::<MlDsa87>::from_seed(&Seed::default());
    let public = MlDsa87PublicJwk::new(key.verifying_key().encode().as_slice()).unwrap();
    let device = WrappedDeviceKey::restore(1, [0; 256], public);
    let jwt = UnsignedCompositeToken::new(
      TokenType::Device,
      Algorithm::Es256MlDsa87,
      CompositeKeyId::new(KeyRole::Device, [0; 32]),
      "header.payload".into(),
    );
    assert!(device.sign_device(&jwt).is_err());
  }
}
