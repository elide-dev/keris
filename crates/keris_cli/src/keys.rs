//! Keys: references to the device, sudo and DPoP keys a client signs with, and the key files of
//! the server-side roles the `issue` commands simulate.
//!
//! A client key is named by a reference, never read from the command line:
//!
//! - `test:<file>` names a key held in a file, from keris_minter's software keys. Only a build
//!   with the `insecure-test-keys` feature accepts it, and every run that uses one says so on
//!   standard error: the specification forbids enrolling software keys (section "Key storage").
//! - `se:<file>` names a file holding Secure Enclave-wrapped key handles on macOS.
//! - `piv:<file>` names a file that points at a YubiKey PIV slot holding the P-384 half, with
//!   the ML-DSA-87 half in the Secure Enclave, on macOS. The PIN comes from `KERIS_PIV_PIN`.
//!
//! Server-side keys (the issuer's signing key, the key set roots, the `epy` encryption key) are
//! software keys in files, as keris_issuer's `software-signer` feature provides them; a real
//! issuer keeps them in an HSM.
//!
//! Every key file holds secrets: it is created owner-only, and refused when it is not (Unix).

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use keris_core::{CompositePublicKey, EcPublicJwk, KeyRole, RootKey, ServerKeyId, base64url};
use keris_issuer::software::{ML_DSA_SEED_LEN, P384_PRIVATE_KEY_LEN, SoftwareIssuerKey, SoftwareRootKey};
use keris_issuer::{IssuerSigner as _, RootSigner as _};
use keris_minter::{CompositeSigner, Es256Signer};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::error::{CliError, CliResult};
use crate::files::{self, Access};

/// Where a client key lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum KeyRef {
  /// `test:<file>`: a software key in a file, for tests only.
  Test(PathBuf),
  /// `se:<file>`: a Secure Enclave key.
  SecureEnclave(PathBuf),
  /// `piv:<file>`: a YubiKey PIV key paired with a Secure Enclave ML-DSA-87 key.
  Piv(PathBuf),
}

impl FromStr for KeyRef {
  type Err = String;

  fn from_str(text: &str) -> Result<Self, Self::Err> {
    let nonempty = |rest: &str| {
      if rest.is_empty() {
        Err(format!("`{text}`: the reference names no file"))
      } else {
        Ok(PathBuf::from(rest))
      }
    };
    if let Some(rest) = text.strip_prefix("test:") {
      nonempty(rest).map(Self::Test)
    } else if let Some(rest) = text.strip_prefix("se:") {
      nonempty(rest).map(Self::SecureEnclave)
    } else if let Some(rest) = text.strip_prefix("piv:") {
      nonempty(rest).map(Self::Piv)
    } else {
      Err(format!("`{text}`: expected `test:<file>`, `se:<file>` or `piv:<file>`"))
    }
  }
}

impl fmt::Display for KeyRef {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Test(path) => write!(f, "test:{}", path.display()),
      Self::SecureEnclave(path) => write!(f, "se:{}", path.display()),
      Self::Piv(path) => write!(f, "piv:{}", path.display()),
    }
  }
}

/// A composite key a client signs with, and its public half.
pub(crate) struct CompositeKey {
  pub(crate) signer: Box<dyn CompositeSigner>,
  pub(crate) public: CompositePublicKey,
}

impl fmt::Debug for CompositeKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("CompositeKey")
      .field("kid", &self.signer.kid())
      .finish_non_exhaustive()
  }
}

/// The composite key `key` names, which must have the role `role`.
pub(crate) fn composite_key(key: &KeyRef, role: KeyRole) -> CliResult<CompositeKey> {
  match key {
    KeyRef::Test(path) => test_keys::composite(path, role),
    #[cfg(target_os = "macos")]
    KeyRef::SecureEnclave(path) => crate::enclave::composite(path, role, false),
    #[cfg(target_os = "macos")]
    KeyRef::Piv(path) => crate::enclave::composite(path, role, true),
    #[cfg(not(target_os = "macos"))]
    KeyRef::SecureEnclave(_) | KeyRef::Piv(_) => Err(no_secure_enclave()),
  }
}

/// The P-256 key `key` names, for DPoP proofs.
pub(crate) fn es256_key(key: &KeyRef) -> CliResult<Box<dyn Es256Signer>> {
  match key {
    KeyRef::Test(path) => test_keys::p256(path),
    #[cfg(target_os = "macos")]
    KeyRef::SecureEnclave(path) => crate::enclave::p256(path),
    #[cfg(not(target_os = "macos"))]
    KeyRef::SecureEnclave(_) => Err(no_secure_enclave()),
    KeyRef::Piv(_) => Err(CliError::Usage(
      "`piv:` keys are P-384: a DPoP key must be P-256".to_owned(),
    )),
  }
}

#[cfg(not(target_os = "macos"))]
fn no_secure_enclave() -> CliError {
  CliError::Usage("`se:` and `piv:` keys: not built with secure-enclave".to_owned())
}

pub(crate) fn seal_enrollment(key: &KeyRef, out: &Path) -> CliResult {
  #[cfg(target_os = "macos")]
  if let KeyRef::SecureEnclave(path) | KeyRef::Piv(path) = key {
    let input = Zeroizing::new(files::arg_or_stdin(None, "enrollment response")?);
    let sealed = crate::enclave::seal(path, matches!(key, KeyRef::Piv(_)), input.as_bytes())?;
    return files::write_atomic(out, sealed.to_string().as_bytes(), Access::OwnerOnly, true);
  }
  let _ = (key, out);
  Err(CliError::Usage(
    "seal-enrollment requires an `se:` or `piv:` device key on macOS".into(),
  ))
}
pub(crate) fn enrollment(key: &KeyRef, path: &Path) -> CliResult<keris_core::EnrollmentResponse> {
  let data = files::read_secret_json(path)?;
  let bytes = match key {
    KeyRef::Test(_) => Zeroizing::new(data.to_string().into_bytes()),
    #[cfg(target_os = "macos")]
    KeyRef::SecureEnclave(key) => crate::enclave::open(key, false, &data)?,
    #[cfg(target_os = "macos")]
    KeyRef::Piv(key) => crate::enclave::open(key, true, &data)?,
    #[cfg(not(target_os = "macos"))]
    KeyRef::SecureEnclave(_) | KeyRef::Piv(_) => return Err(no_secure_enclave()),
  };
  keris_core::EnrollmentResponse::from_json(&bytes).map_err(CliError::rejected)
}

/// A `Keris-PIV` field approving `action`, from the approval key `key` names.
pub(crate) fn approve(
  key: &KeyRef,
  action: &keris_core::piv::Action,
  challenge: keris_core::piv::Challenge,
) -> CliResult<String> {
  #[cfg(not(target_os = "macos"))]
  let _ = (action, challenge);
  match key {
    #[cfg(target_os = "macos")]
    KeyRef::Piv(path) => crate::enclave::approve(path, action, challenge),
    #[cfg(not(target_os = "macos"))]
    KeyRef::Piv(_) => Err(no_secure_enclave()),
    _ => Err(CliError::Usage("--key: an approval key is `piv:<file>`".to_owned())),
  }
}

/// What `keris keys create` makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
  /// A device key (`dk:`).
  Device,
  /// A sudo key (`sk:`).
  Sudo,
  /// A DPoP delegated key, P-256.
  Dpop,
  /// The enterprise PIV approval key: a P-384 key in a YubiKey slot.
  Approval,
  /// The issuer's access token signing key, `ES384+ML-DSA-87`.
  Issuer,
  /// The `ES384` key set root.
  RootEs384,
  /// The `ML-DSA-87` key set root.
  RootMlDsa87,
  /// The server's `epy` encryption key, P-384.
  Encryption,
}

impl FromStr for Role {
  type Err = String;

  fn from_str(text: &str) -> Result<Self, Self::Err> {
    Ok(match text {
      "device" => Self::Device,
      "sudo" => Self::Sudo,
      "dpop" => Self::Dpop,
      "approval" => Self::Approval,
      "issuer" => Self::Issuer,
      "root-es384" => Self::RootEs384,
      "root-ml-dsa-87" => Self::RootMlDsa87,
      "encryption" => Self::Encryption,
      _ => {
        return Err(format!(
          "`{text}`: expected device, sudo, dpop, approval, issuer, root-es384, root-ml-dsa-87 or encryption"
        ));
      }
    })
  }
}

/// Creates a key of `role` in `out`, which must not exist yet, and returns its public half. A
/// client key (`device`, `sudo`, `dpop`) is created in `backend`; a server key needs `kid` when
/// its role publishes one, and the `piv` backend needs the `slot` that holds the P-384 key.
pub(crate) fn create(role: Role, backend: &str, out: &Path, kid: Option<&str>, slot: Option<&str>) -> CliResult<Value> {
  #[cfg(not(target_os = "macos"))]
  let _ = slot;
  let server_kid = || -> CliResult<ServerKeyId> {
    let kid = kid.ok_or_else(|| CliError::Usage("this role needs --kid".to_owned()))?;
    kid
      .parse()
      .map_err(|error| CliError::Usage(format!("--kid `{kid}`: {error}")))
  };
  let (file, public) = match role {
    Role::Device | Role::Sudo | Role::Dpop => match backend {
      "test" => test_keys::create(role, out)?,
      #[cfg(target_os = "macos")]
      "se" => crate::enclave::create(role)?,
      #[cfg(target_os = "macos")]
      "piv" => crate::enclave::create_piv(role, slot)?,
      #[cfg(not(target_os = "macos"))]
      "se" | "piv" => return Err(no_secure_enclave()),
      other => {
        return Err(CliError::Usage(format!(
          "--backend `{other}`: expected test, se or piv"
        )));
      }
    },
    #[cfg(target_os = "macos")]
    Role::Approval => crate::enclave::create_approval(slot)?,
    #[cfg(not(target_os = "macos"))]
    Role::Approval => return Err(no_secure_enclave()),
    Role::Issuer => {
      let kid = server_kid()?;
      let ec = random_p384_scalar()?;
      let pq = Zeroizing::new(files::random::<ML_DSA_SEED_LEN>()?);
      let key = SoftwareIssuerKey::from_secrets(kid.clone(), &ec, &pq).map_err(key_error)?;
      let file = json!({
        "keris_key": "issuer",
        "kid": kid.as_str(),
        "ec_private": base64url::encode(ec.as_slice()),
        "pq_seed": base64url::encode(pq.as_slice()),
      });
      let public = json!({ "kid": kid.as_str(), "key": json_of(&key.public_key().to_json())? });
      (file, public)
    }
    Role::RootEs384 => {
      let d = random_p384_scalar()?;
      let root = SoftwareRootKey::es384(&d).map_err(key_error)?.root();
      let file = json!({ "keris_key": "root-es384", "d": base64url::encode(d.as_slice()) });
      (file, root_json(&root)?)
    }
    Role::RootMlDsa87 => {
      let seed = Zeroizing::new(files::random::<ML_DSA_SEED_LEN>()?);
      let root = SoftwareRootKey::ml_dsa_87(&seed).map_err(key_error)?.root();
      let file = json!({ "keris_key": "root-ml-dsa-87", "seed": base64url::encode(seed.as_slice()) });
      (file, root_json(&root)?)
    }
    Role::Encryption => {
      let kid = server_kid()?;
      let d = random_p384_scalar()?;
      let jwk = p384_public(&d)?;
      let file = json!({ "keris_key": "encryption", "kid": kid.as_str(), "d": base64url::encode(d.as_slice()) });
      (file, json!({ "kid": kid.as_str(), "jwk": json_of(&jwk.to_json())? }))
    }
  };
  let text = Zeroizing::new(file.to_string());
  files::write_atomic(out, text.as_bytes(), Access::OwnerOnly, true)?;
  Ok(public)
}

/// A random P-384 private scalar. A value of zero or not below the group order is drawn again;
/// the chance of that is about 2^-190.
fn random_p384_scalar() -> CliResult<Zeroizing<[u8; P384_PRIVATE_KEY_LEN]>> {
  for _ in 0..8 {
    let d = Zeroizing::new(files::random::<P384_PRIVATE_KEY_LEN>()?);
    if SoftwareRootKey::es384(&d).is_ok() {
      return Ok(d);
    }
  }
  Err(CliError::Input(
    "operating system randomness: no valid P-384 scalar".to_owned(),
  ))
}

/// The public point of the P-384 private scalar `d`. keris_issuer computes it for an `ES384`
/// root; the CLI borrows that rather than depend on an elliptic curve crate itself.
fn p384_public(d: &[u8; P384_PRIVATE_KEY_LEN]) -> CliResult<EcPublicJwk> {
  match SoftwareRootKey::es384(d).map_err(key_error)?.root() {
    RootKey::Es384(jwk) => Ok(jwk),
    _ => Err(key_error("not an ES384 key")),
  }
}

fn root_json(root: &RootKey) -> CliResult<Value> {
  let jwk = match root {
    RootKey::Es384(jwk) => jwk.to_json(),
    RootKey::MlDsa87(jwk) => jwk.to_json(),
  };
  Ok(json!({ "kid": root.kid(), "jwk": json_of(&jwk)? }))
}

/// A JSON text the libraries produced, as a value to embed.
pub(crate) fn json_of(text: &str) -> CliResult<Value> {
  serde_json::from_str(text).map_err(|error| CliError::input("library JSON", error))
}

fn key_error(error: impl fmt::Display) -> CliError {
  CliError::Input(format!("key: {error}"))
}

/// A key file: its JSON, refused unless owner-only, of the kind `kind`.
fn key_file(path: &Path, kind: &str) -> CliResult<Value> {
  let value = files::read_secret_json(path)?;
  if value.get("keris_key").and_then(Value::as_str) != Some(kind) {
    return Err(CliError::Input(format!(
      "{}: not a keris {kind} key file",
      path.display()
    )));
  }
  Ok(value)
}

/// A base64url member of a key file, of exactly `N` bytes.
fn secret_member<const N: usize>(file: &Value, path: &Path, name: &str) -> CliResult<Zeroizing<[u8; N]>> {
  let bad = || CliError::Input(format!("{}: `{name}` is not {N} bytes of base64url", path.display()));
  let text = file.get(name).and_then(Value::as_str).ok_or_else(bad)?;
  let bytes = Zeroizing::new(base64url::decode(text).map_err(|_| bad())?);
  let mut out = Zeroizing::new([0u8; N]);
  if bytes.len() != N {
    return Err(bad());
  }
  out.copy_from_slice(&bytes);
  Ok(out)
}

/// The issuer's signing key from its key file.
pub(crate) fn issuer_key(path: &Path) -> CliResult<SoftwareIssuerKey> {
  let file = key_file(path, "issuer")?;
  let kid: ServerKeyId = file
    .get("kid")
    .and_then(Value::as_str)
    .and_then(|kid| kid.parse().ok())
    .ok_or_else(|| CliError::Input(format!("{}: no valid `kid`", path.display())))?;
  let ec = secret_member::<P384_PRIVATE_KEY_LEN>(&file, path, "ec_private")?;
  let pq = secret_member::<ML_DSA_SEED_LEN>(&file, path, "pq_seed")?;
  SoftwareIssuerKey::from_secrets(kid, &ec, &pq).map_err(key_error)
}

/// A key set root from its key file.
pub(crate) fn root_key(path: &Path) -> CliResult<SoftwareRootKey> {
  let file = files::read_secret_json(path)?;
  match file.get("keris_key").and_then(Value::as_str) {
    Some("root-es384") => {
      SoftwareRootKey::es384(&*secret_member::<P384_PRIVATE_KEY_LEN>(&file, path, "d")?).map_err(key_error)
    }
    Some("root-ml-dsa-87") => {
      SoftwareRootKey::ml_dsa_87(&*secret_member::<ML_DSA_SEED_LEN>(&file, path, "seed")?).map_err(key_error)
    }
    _ => Err(CliError::Input(format!(
      "{}: not a keris root key file",
      path.display()
    ))),
  }
}

/// The server's `epy` encryption key: its `kid`, private scalar and public key.
pub(crate) struct EncryptionKeyFile {
  pub(crate) kid: ServerKeyId,
  pub(crate) d: Zeroizing<[u8; P384_PRIVATE_KEY_LEN]>,
  pub(crate) public: EcPublicJwk,
}

impl fmt::Debug for EncryptionKeyFile {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("EncryptionKeyFile")
      .field("kid", &self.kid)
      .finish_non_exhaustive()
  }
}

/// The server's `epy` encryption key from its key file.
pub(crate) fn encryption_key(path: &Path) -> CliResult<EncryptionKeyFile> {
  let file = key_file(path, "encryption")?;
  let kid: ServerKeyId = file
    .get("kid")
    .and_then(Value::as_str)
    .and_then(|kid| kid.parse().ok())
    .ok_or_else(|| CliError::Input(format!("{}: no valid `kid`", path.display())))?;
  let d = secret_member::<P384_PRIVATE_KEY_LEN>(&file, path, "d")?;
  let public = p384_public(&d)?;
  Ok(EncryptionKeyFile { kid, d, public })
}

/// Software client keys, compiled only with `insecure-test-keys`.
#[cfg(feature = "insecure-test-keys")]
mod test_keys {
  use super::*;
  use keris_minter::software::{SoftwareCompositeKey, SoftwareP256Key};

  /// Said on standard error each time a test key is used.
  fn warn_test_key(path: &Path) {
    files::warn(&format!(
      "WARNING: {} is an insecure test key; the specification forbids enrolling software keys",
      path.display()
    ));
  }

  fn test_key_file(path: &Path, kind: &str) -> CliResult<Value> {
    let file = key_file(path, kind)?;
    if file.get("test-only").and_then(Value::as_bool) != Some(true) {
      return Err(CliError::Input(format!("{}: not marked test-only", path.display())));
    }
    warn_test_key(path);
    Ok(file)
  }

  fn role_name(role: KeyRole) -> &'static str {
    match role {
      KeyRole::Device => "device",
      _ => "sudo",
    }
  }

  pub(super) fn composite(path: &Path, role: KeyRole) -> CliResult<CompositeKey> {
    let file = test_key_file(path, "composite")?;
    if file.get("role").and_then(Value::as_str) != Some(role_name(role)) {
      return Err(CliError::Usage(format!(
        "{}: not a {} key",
        path.display(),
        role_name(role)
      )));
    }
    let ec = secret_member::<32>(&file, path, "ec_seed")?;
    let pq = secret_member::<32>(&file, path, "pq_seed")?;
    let key = SoftwareCompositeKey::from_seeds(role, &ec, &pq).map_err(key_error)?;
    let public = key.public_key().clone();
    Ok(CompositeKey {
      signer: Box::new(key),
      public,
    })
  }

  pub(super) fn p256(path: &Path) -> CliResult<Box<dyn Es256Signer>> {
    let file = test_key_file(path, "p256")?;
    let seed = secret_member::<32>(&file, path, "seed")?;
    Ok(Box::new(SoftwareP256Key::from_seed(&seed).map_err(key_error)?))
  }

  pub(super) fn create(role: Role, out: &Path) -> CliResult<(Value, Value)> {
    warn_test_key(out);
    match role {
      Role::Dpop => {
        let seed = Zeroizing::new(files::random::<32>()?);
        let key = SoftwareP256Key::from_seed(&seed).map_err(key_error)?;
        let jwk = key.public_jwk();
        let file = json!({ "keris_key": "p256", "test-only": true, "seed": base64url::encode(seed.as_slice()) });
        Ok((file, json!({ "jkt": jwk.jkt(), "jwk": json_of(&jwk.to_json())? })))
      }
      _ => {
        let key_role = if role == Role::Device {
          KeyRole::Device
        } else {
          KeyRole::Sudo
        };
        let ec = Zeroizing::new(files::random::<32>()?);
        let pq = Zeroizing::new(files::random::<32>()?);
        let key = SoftwareCompositeKey::from_seeds(key_role, &ec, &pq).map_err(key_error)?;
        let file = json!({
          "keris_key": "composite",
          "test-only": true,
          "role": role_name(key_role),
          "ec_seed": base64url::encode(ec.as_slice()),
          "pq_seed": base64url::encode(pq.as_slice()),
        });
        let public = json!({ "kid": key.key_id().to_string(), "key": json_of(&key.public_key().to_json())? });
        Ok((file, public))
      }
    }
  }
}

/// Without `insecure-test-keys`, a `test:` key is refused.
#[cfg(not(feature = "insecure-test-keys"))]
mod test_keys {
  use super::*;

  fn not_built() -> CliError {
    CliError::Usage("`test:` keys: not built with insecure-test-keys".to_owned())
  }

  pub(super) fn composite(_path: &Path, _role: KeyRole) -> CliResult<CompositeKey> {
    Err(not_built())
  }

  pub(super) fn p256(_path: &Path) -> CliResult<Box<dyn Es256Signer>> {
    Err(not_built())
  }

  pub(super) fn create(_role: Role, _out: &Path) -> CliResult<(Value, Value)> {
    Err(not_built())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn key_references_parse() {
    assert_eq!("test:a.json".parse(), Ok(KeyRef::Test(PathBuf::from("a.json"))));
    assert_eq!("se:keys".parse(), Ok(KeyRef::SecureEnclave(PathBuf::from("keys"))));
    assert_eq!("piv:keys".parse(), Ok(KeyRef::Piv(PathBuf::from("keys"))));
    assert_eq!(KeyRef::Piv(PathBuf::from("a")).to_string(), "piv:a");
    assert!(es256_key(&KeyRef::Piv(PathBuf::from("a"))).is_err());
    for bad in ["test:", "se:", "piv:", "a.json", "file:a.json", ""] {
      assert!(bad.parse::<KeyRef>().is_err(), "{bad}");
    }
    assert_eq!(KeyRef::Test(PathBuf::from("a")).to_string(), "test:a");
  }

  #[test]
  fn roles_parse() {
    assert_eq!("root-ml-dsa-87".parse(), Ok(Role::RootMlDsa87));
    assert!("root".parse::<Role>().is_err());
  }

  #[test]
  #[cfg(not(target_os = "macos"))]
  fn secure_enclave_keys_are_not_built() {
    let error = composite_key(&KeyRef::SecureEnclave(PathBuf::from("k")), KeyRole::Device).unwrap_err();
    assert!(matches!(error, CliError::Usage(message) if message.contains("secure-enclave")));
  }
}
