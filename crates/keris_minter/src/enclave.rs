//! Apple Secure Enclave provider, through the system CryptoKit. A one-shot Swift process
//! receives wrapped key handles and signing inputs on standard input. A handle is an opaque
//! blob that only the Secure Enclave of this Mac can use: no resident process, no keychain
//! entitlement and no private key bytes.
//!
//! It needs macOS 26, a Secure Enclave and the Swift toolchain. Run these blocking
//! operations away from transport event loops.

use std::io::{self, Write as _};
use std::process::{Command, Stdio};

use base64ct::{Base64, Encoding as _};
use keris_core::{Algorithm, CompositeKeyId, CompositePublicKey, Curve, EcPublicJwk, KeyRole, MlDsa87PublicJwk};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};

use crate::{CompositeSigner, Es256Signer, SignerError};

fn invalid() -> io::Error {
  io::Error::new(io::ErrorKind::InvalidData, "Secure Enclave operation failed")
}

/// The named results of one helper run.
struct Reply(Vec<(String, Vec<u8>)>);

impl Reply {
  fn take(&mut self, name: &str) -> io::Result<Vec<u8>> {
    let index = self.0.iter().position(|(found, _)| found == name).ok_or_else(invalid)?;
    Ok(self.0.swap_remove(index).1)
  }

  fn done(self) -> io::Result<()> {
    if self.0.is_empty() { Ok(()) } else { Err(invalid()) }
  }
}

/// Runs the helper. `fields` are ec, pq, wrapping, encapsulated, message and context.
fn invoke(operation: &str, flags: &str, fields: [&[u8]; 6]) -> io::Result<Reply> {
  let mut command = Command::new("/usr/bin/swift");
  command.args(["-e", include_str!("enclave.swift")]);
  // The helper gets no secrets from this process's environment, such as a PIN, and no
  // variables that redirect the toolchain.
  command.env_clear().env("PATH", "/usr/bin:/bin");
  for name in ["HOME", "TMPDIR", "USER"] {
    if let Some(value) = std::env::var_os(name) {
      command.env(name, value);
    }
  }
  #[cfg(test)]
  if let Some(mock) = tests::fixture() {
    command = mock;
  }
  let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
  let mut stdin = child.stdin.take().ok_or_else(invalid)?;
  let mut input = format!("{operation}\n{flags}\n");
  for field in fields {
    input.push_str(&Base64::encode_string(field));
    input.push('\n');
  }
  let written = stdin.write_all(input.as_bytes());
  drop(stdin);
  let output = child.wait_with_output()?;
  written?;
  if !output.status.success() {
    return Err(invalid());
  }
  let text = std::str::from_utf8(&output.stdout).map_err(|_| invalid())?;
  let parse = |line: &str| {
    let (name, value) = line.split_once(' ')?;
    Some((name.to_owned(), Base64::decode_vec(value).ok()?))
  };
  let reply: Option<Vec<_>> = text.lines().map(parse).collect();
  reply.map(Reply).ok_or_else(invalid)
}

fn p256_jwk(point: &[u8]) -> io::Result<EcPublicJwk> {
  let (x, y) = point.split_at_checked(32).ok_or_else(invalid)?;
  EcPublicJwk::new(Curve::P256, x, y).map_err(|_| invalid())
}

/// Checks an ES256 signature from the helper against the enrolled public key.
fn checked(public: &EcPublicJwk, message: &[u8], signature: Vec<u8>) -> io::Result<[u8; 64]> {
  let point = [&[4u8][..], public.x(), public.y()].concat();
  let verifier = VerifyingKey::from_sec1_bytes(&point).map_err(|_| invalid())?;
  let parsed = Signature::from_slice(&signature).map_err(|_| invalid())?;
  verifier.verify(message, &parsed).map_err(|_| invalid())?;
  signature.try_into().map_err(|_| invalid())
}

/// A Secure Enclave P-256 signing key, such as a DPoP delegated key. Persist the handle and
/// public JWK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnclaveKey {
  handle: Vec<u8>,
  public: EcPublicJwk,
}

impl EnclaveKey {
  /// Create a key. With `presence`, every signature needs Touch ID or the account password.
  ///
  /// # Errors
  /// Fails when the Secure Enclave or the Swift toolchain is unavailable.
  pub fn create(presence: bool) -> io::Result<Self> {
    let mut reply = invoke("create", if presence { "ep" } else { "e" }, [&[]; 6])?;
    let (handle, public) = (reply.take("ec")?, p256_jwk(&reply.take("point")?)?);
    reply.done()?;
    Ok(Self { handle, public })
  }

  /// Restore a key from trusted state.
  #[must_use]
  pub const fn restore(handle: Vec<u8>, public: EcPublicJwk) -> Self {
    Self { handle, public }
  }

  /// The wrapped key handle. Useless on any other Mac.
  #[must_use]
  pub fn handle(&self) -> &[u8] {
    &self.handle
  }

  /// The public key.
  #[must_use]
  pub const fn public_key(&self) -> &EcPublicJwk {
    &self.public
  }

  /// Sign `message` with ES256, returning fixed-width R || S, verified against the public key.
  ///
  /// # Errors
  /// Fails on a refused prompt, a foreign handle or a signature by a different key.
  pub fn sign(&self, message: &[u8]) -> io::Result<[u8; 64]> {
    let mut reply = invoke("sign", "", [&self.handle, &[], &[], &[], message, &[]])?;
    let signature = reply.take("ec")?;
    reply.done()?;
    checked(&self.public, message, signature)
  }
}

impl Es256Signer for EnclaveKey {
  fn public_jwk(&self) -> EcPublicJwk {
    self.public.clone()
  }

  fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignerError> {
    Self::sign(self, message).map_err(SignerError::new)
  }
}

/// A Secure Enclave ML-DSA-87 key: the post-quantum half beside a classical key held
/// elsewhere, such as a PIV token. Persist the handle and public JWK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnclaveMlDsaKey {
  handle: Vec<u8>,
  public: MlDsa87PublicJwk,
  presence: bool,
}

impl EnclaveMlDsaKey {
  /// Create a key. With `presence`, every signature needs Touch ID or the account password.
  ///
  /// # Errors
  /// Fails when the Secure Enclave or the Swift toolchain is unavailable.
  pub fn create(presence: bool) -> io::Result<Self> {
    let mut reply = invoke("create", if presence { "qp" } else { "q" }, [&[]; 6])?;
    let handle = reply.take("pq")?;
    let public = MlDsa87PublicJwk::new(&reply.take("public_pq")?).map_err(|_| invalid())?;
    reply.done()?;
    Ok(Self {
      handle,
      public,
      presence,
    })
  }

  /// Restore a key from trusted state. `presence` is what the key was created with.
  #[must_use]
  pub const fn restore(handle: Vec<u8>, public: MlDsa87PublicJwk, presence: bool) -> Self {
    Self {
      handle,
      public,
      presence,
    }
  }

  /// The wrapped key handle. Useless on any other Mac.
  #[must_use]
  pub fn handle(&self) -> &[u8] {
    &self.handle
  }

  /// The public key.
  #[must_use]
  pub const fn public_key(&self) -> &MlDsa87PublicJwk {
    &self.public
  }

  /// Sign `message` with pure ML-DSA-87 and `context`. The signature is not verified here.
  ///
  /// # Errors
  /// Fails on a refused prompt or a foreign handle.
  pub fn sign(&self, message: &[u8], context: &[u8]) -> io::Result<Vec<u8>> {
    let flags = if self.presence { "s" } else { "" };
    let mut reply = invoke("sign", flags, [&[], &self.handle, &[], &[], message, context])?;
    let signature = reply.take("pq")?;
    reply.done()?;
    Ok(signature)
  }
}

/// A composite `ES256+ML-DSA-87` device or sudo key with both halves in the Secure Enclave.
/// Persist the role, both handles and the public key with the enrollment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnclaveDevice {
  role: KeyRole,
  ec: Vec<u8>,
  pq: Vec<u8>,
  public: CompositePublicKey,
}

impl EnclaveDevice {
  /// Create a key of `role`. A sudo key needs Touch ID or the account password on every
  /// signature; a device key never prompts.
  ///
  /// # Errors
  /// Fails when the Secure Enclave or the Swift toolchain is unavailable.
  pub fn create(role: KeyRole) -> io::Result<Self> {
    let mut reply = invoke("create", if role == KeyRole::Sudo { "eqp" } else { "eq" }, [&[]; 6])?;
    let (ec, pq) = (reply.take("ec")?, reply.take("pq")?);
    let point = p256_jwk(&reply.take("point")?)?;
    let public_pq = MlDsa87PublicJwk::new(&reply.take("public_pq")?).map_err(|_| invalid())?;
    reply.done()?;
    let public = CompositePublicKey::new(Algorithm::Es256MlDsa87, point, public_pq).map_err(|_| invalid())?;
    Ok(Self { role, ec, pq, public })
  }

  /// Restore a key from trusted enrollment state.
  ///
  /// # Errors
  /// Rejects a public key that is not `ES256+ML-DSA-87`.
  pub fn restore(role: KeyRole, ec: Vec<u8>, pq: Vec<u8>, public: CompositePublicKey) -> io::Result<Self> {
    if public.alg() != Algorithm::Es256MlDsa87 {
      return Err(invalid());
    }
    Ok(Self { role, ec, pq, public })
  }

  /// The wrapped handles of the P-256 and ML-DSA-87 halves. Useless on any other Mac.
  #[must_use]
  pub fn handles(&self) -> (&[u8], &[u8]) {
    (&self.ec, &self.pq)
  }

  /// The composite public key to enroll.
  #[must_use]
  pub const fn public_key(&self) -> &CompositePublicKey {
    &self.public
  }
}

impl CompositeSigner for EnclaveDevice {
  fn alg(&self) -> Algorithm {
    Algorithm::Es256MlDsa87
  }

  fn kid(&self) -> CompositeKeyId {
    self.public.kid(self.role)
  }

  /// One helper run, and for a sudo key one prompt, covers both halves. The ES256 half is
  /// verified against the enrolled key; the ML-DSA-87 half is not verified here.
  fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, SignerError> {
    let flags = if self.role == KeyRole::Sudo { "s" } else { "" };
    let sign = || {
      let mut reply = invoke("sign", flags, [&self.ec, &self.pq, &[], &[], message, context])?;
      let (ec, pq) = (reply.take("ec")?, reply.take("pq")?);
      reply.done()?;
      Ok([&checked(self.public.ec(), message, ec)?[..], &pq].concat())
    };
    sign().map_err(|error: io::Error| SignerError::new(error))
  }
}

/// A Secure Enclave key agreement key that seals local state, such as an enrollment response
/// with its device secret, so that only this Mac can open it. Persist the handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnclaveSealer {
  handle: Vec<u8>,
}

impl EnclaveSealer {
  /// Create a sealing key.
  ///
  /// # Errors
  /// Fails when the Secure Enclave or the Swift toolchain is unavailable.
  pub fn create() -> io::Result<Self> {
    let mut reply = invoke("create", "w", [&[]; 6])?;
    let handle = reply.take("wrapping")?;
    reply.done()?;
    Ok(Self { handle })
  }

  /// Restore a sealing key from trusted state.
  #[must_use]
  pub const fn restore(handle: Vec<u8>) -> Self {
    Self { handle }
  }

  /// The wrapped key handle. Useless on any other Mac.
  #[must_use]
  pub fn handle(&self) -> &[u8] {
    &self.handle
  }

  /// Seal `plaintext` with HPKE to this key. Returns the encapsulated key and the ciphertext.
  ///
  /// # Errors
  /// Fails on a foreign handle.
  pub fn seal(&self, plaintext: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut reply = invoke("seal", "", [&[], &[], &self.handle, &[], plaintext, &[]])?;
    let sealed = (reply.take("encapsulated")?, reply.take("ciphertext")?);
    reply.done()?;
    Ok(sealed)
  }

  /// Open what [`EnclaveSealer::seal`] produced. The caller zeroizes the plaintext.
  ///
  /// # Errors
  /// Fails on a foreign handle or a changed ciphertext.
  pub fn open(&self, encapsulated: &[u8], ciphertext: &[u8]) -> io::Result<Vec<u8>> {
    let mut reply = invoke("open", "", [&[], &[], &self.handle, encapsulated, ciphertext, &[]])?;
    let plaintext = reply.take("plaintext")?;
    reply.done()?;
    Ok(plaintext)
  }
}

#[cfg(test)]
#[cfg_attr(miri, allow(dead_code, unused_imports))]
mod tests {
  use super::*;
  use crate::{TokenType, UnsignedCompositeToken};
  use p256::ecdsa::{SigningKey, signature::Signer as _};

  std::thread_local! {
    static FIXTURE: std::cell::RefCell<Option<Vec<String>>> = const { std::cell::RefCell::new(None) };
  }

  /// A stand-in helper that checks the request shape and prints the fixture's lines.
  pub(super) fn fixture() -> Option<Command> {
    let lines = FIXTURE.with_borrow(Clone::clone)?;
    let mut mock = Command::new("/bin/sh");
    mock.args([
      "-c",
      r#"test "$(wc -l | tr -d ' ')" = 8 || exit 1; shift; printf '%s\n' "$@""#,
      "sh",
      "fixture",
    ]);
    mock.args(lines);
    Some(mock)
  }

  fn reply(lines: &[(&str, &[u8])]) {
    let lines = lines
      .iter()
      .map(|(name, value)| format!("{name} {}", Base64::encode_string(value)));
    FIXTURE.set(Some(lines.collect()));
  }

  #[test]
  #[cfg(not(miri))]
  fn helper_protocol_and_pin_binding() {
    let signing = SigningKey::from_slice(&[7; 32]).unwrap();
    let point = signing.verifying_key().to_sec1_point(false);
    let point = &point.as_bytes()[1..];
    let sign = |message: &[u8]| -> Vec<u8> {
      let signature: Signature = signing.sign(message);
      signature.to_bytes().to_vec()
    };
    let pq_public = [5u8; 2592];

    reply(&[("ec", b"handle"), ("point", point)]);
    let key = EnclaveKey::create(false).unwrap();
    assert_eq!(key, EnclaveKey::restore(b"handle".to_vec(), p256_jwk(point).unwrap()));
    assert_eq!(key.public_jwk(), *key.public_key());
    reply(&[("ec", &sign(b"message"))]);
    assert_eq!(key.sign(b"message").unwrap().to_vec(), sign(b"message"));
    assert!(key.sign(b"another").is_err());
    reply(&[("ec", &sign(b"message")), ("extra", b"")]);
    assert!(key.sign(b"message").is_err());
    reply(&[("ec", &[0; 63])]);
    assert!(key.sign(b"message").is_err());
    reply(&[]);
    assert!(key.sign(b"message").is_err());
    assert!(EnclaveKey::create(true).is_err());
    FIXTURE.set(Some(vec!["not base64".into()]));
    assert!(EnclaveKey::create(true).is_err());
    reply(&[("ec", b"handle"), ("point", &point[1..])]);
    assert!(EnclaveKey::create(true).is_err());

    reply(&[("pq", b"seed"), ("public_pq", &pq_public)]);
    let pq = EnclaveMlDsaKey::create(true).unwrap();
    assert_eq!(
      pq,
      EnclaveMlDsaKey::restore(pq.handle().to_vec(), pq.public_key().clone(), true)
    );
    reply(&[("pq", b"signature")]);
    assert_eq!(pq.sign(b"message", b"context").unwrap(), b"signature");

    reply(&[
      ("ec", b"handle"),
      ("point", point),
      ("pq", b"seed"),
      ("public_pq", &pq_public),
    ]);
    let device = EnclaveDevice::create(KeyRole::Device).unwrap();
    assert_eq!(device.handles(), (&b"handle"[..], &b"seed"[..]));
    let restored = EnclaveDevice::restore(
      KeyRole::Device,
      b"handle".to_vec(),
      b"seed".to_vec(),
      device.public_key().clone(),
    );
    assert_eq!(restored.unwrap(), device);
    assert_eq!(
      (device.alg(), device.kid()),
      (Algorithm::Es256MlDsa87, device.public_key().kid(KeyRole::Device))
    );
    let token = UnsignedCompositeToken::new(TokenType::Device, device.alg(), device.kid(), "header.payload".into());
    reply(&[("ec", &sign(token.signing_input())), ("pq", b"signature")]);
    let signature = device.sign(token.signing_input(), token.ml_dsa_context()).unwrap();
    assert_eq!(signature, [&sign(token.signing_input())[..], b"signature"].concat());
    reply(&[("ec", &sign(b"another")), ("pq", b"signature")]);
    assert!(device.sign(token.signing_input(), token.ml_dsa_context()).is_err());

    reply(&[("wrapping", b"handle")]);
    let sealer = EnclaveSealer::create().unwrap();
    assert_eq!(sealer, EnclaveSealer::restore(sealer.handle().to_vec()));
    reply(&[("encapsulated", b"key"), ("ciphertext", b"sealed")]);
    assert_eq!(sealer.seal(b"secret").unwrap(), (b"key".to_vec(), b"sealed".to_vec()));
    reply(&[("plaintext", b"secret")]);
    assert_eq!(sealer.open(b"key", b"sealed").unwrap(), b"secret");
    FIXTURE.set(None);
  }

  /// Creates throwaway keys in the Secure Enclave. Nothing persists: a handle that is dropped
  /// is gone. Device keys do not prompt.
  #[test]
  #[ignore = "requires macOS 26, a Secure Enclave and the Swift toolchain"]
  fn secure_enclave() {
    let device = EnclaveDevice::create(KeyRole::Device).unwrap();
    let token = UnsignedCompositeToken::new(TokenType::Device, device.alg(), device.kid(), "header.payload".into());
    let context = token.ml_dsa_context();
    let signature = device.sign(token.signing_input(), context).unwrap();
    assert_eq!(signature.len(), 64 + 4627);
    token.finish_concatenated(&signature).unwrap();

    let (ec, pq) = device.handles();
    let other = EnclaveDevice::create(KeyRole::Device).unwrap();
    let mixed = EnclaveDevice::restore(KeyRole::Device, ec.to_vec(), pq.to_vec(), other.public_key().clone()).unwrap();
    assert!(mixed.sign(b"header.payload", context).is_err());

    let key = EnclaveKey::create(false).unwrap();
    key.sign(b"header.payload").unwrap();
    let pq = EnclaveMlDsaKey::create(false).unwrap();
    assert_eq!(pq.sign(b"header.payload", context).unwrap().len(), 4627);

    let sealer = EnclaveSealer::create().unwrap();
    let (encapsulated, ciphertext) = sealer.seal(b"secret").unwrap();
    assert_eq!(sealer.open(&encapsulated, &ciphertext).unwrap(), b"secret");
    assert!(
      EnclaveSealer::create()
        .unwrap()
        .open(&encapsulated, &ciphertext)
        .is_err()
    );
  }
}
