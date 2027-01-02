//! Windows TPM provider for Linux clients under WSL. Includes the classical half
//! of a composite device key and a TPM-wrapped ML-DSA seed.

use std::io::{self, Write};
use std::process::{Command, Stdio};

use base64ct::{Base64, Encoding as _};
use keris_core::{Algorithm, Curve, EcPublicJwk, TokenType};
use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};

use crate::UnsignedCompositeToken;

#[path = "wsl_pq.rs"]
mod pq;
pub use pq::WrappedDeviceKey;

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
  let mut command = Command::new(HOST);
  command.args(["-NoProfile", "-NonInteractive", "-Command", include_str!("wsl.ps1")]);
  #[cfg(test)]
  if tests::FIXTURE.get() {
    command = tests::fixture(data);
  }
  let mut child = command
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
  use super::*;
  use p384::ecdsa::{SigningKey, signature::Signer as _};

  std::thread_local! {
    pub(super) static FIXTURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
  }

  pub(super) fn fixture(data: &[u8]) -> Command {
    let signing = SigningKey::from_slice(&[7; 48]).unwrap();
    let point = signing.verifying_key().to_sec1_point(false);
    let blob = [b"ECS3\x30\x00\x00\x00".as_slice(), &point.as_bytes()[1..]].concat();
    let signature: Signature = signing.sign(data);
    let mut mock = Command::new("/bin/sh");
    mock.args([
      "-c",
      r#"read op && read handle && read input || exit 1
      test "$input" = "$1" || exit 1
      case "$handle" in
        *1) echo "$2"; echo "$3";;
        *2) echo "$2"; echo "$3"; echo extra;;
        *3) exit 1;;
        *) echo invalid;;
      esac"#,
      "fixture",
      &Base64::encode_string(data),
      &Base64::encode_string(&blob),
      &Base64::encode_string(&signature.to_bytes()),
    ]);
    mock
  }

  #[test]
  #[cfg(not(miri))]
  fn cng_protocol_and_pin_binding() {
    use keris_core::{CompositeKeyId, KeyRole};
    FIXTURE.set(true);
    TpmDevice::probe(1).unwrap();
    for handle in [2, 3, 4] {
      assert!(TpmDevice::probe(handle).is_err());
    }
    let enrolled = TpmDevice::create(1).unwrap();
    let device = TpmDevice::restore(1, enrolled.public_key().clone());
    let make = |alg| {
      UnsignedCompositeToken::new(
        TokenType::Device,
        alg,
        CompositeKeyId::new(KeyRole::Device, [0; 32]),
        "header.payload".into(),
      )
    };
    let token = make(Algorithm::Es384MlDsa87);
    assert!(device.sign_device(&token).is_ok());
    assert!(device.sign_device(&make(Algorithm::Es256MlDsa87)).is_err());
    let other = EcPublicJwk::new(Curve::P384, &[1; 48], &[2; 48]).unwrap();
    assert!(TpmDevice::restore(1, other).sign_device(&token).is_err());
    FIXTURE.set(false);
  }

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
