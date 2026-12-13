//! Bridge to the system CryptoKit implementation. The helper receives wrapped key handles
//! and signing inputs on standard input. Software key material is never used here.
use crate::{
  error::{CliError, CliResult},
  files,
  keys::{CompositeKey, Role, json_of},
};
use base64ct::{Base64, Encoding};
use keris_core::{Algorithm, CompositeKeyId, CompositePublicKey, Curve, EcPublicJwk, KeyRole, MlDsa87PublicJwk};
use keris_minter::{CompositeSigner, Es256Signer, SignerError};
use serde_json::{Value, json};
use std::{
  io::{self, Write},
  path::Path,
  process::{Command, Stdio},
};

fn call(input: &Value) -> CliResult<Value> {
  let mut child = Command::new("/usr/bin/swift")
    .args(["-e", include_str!("enclave.swift")])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .spawn()
    .map_err(|e| CliError::input("Swift", e))?;
  let written = child
    .stdin
    .take()
    .ok_or_else(|| CliError::Input("Swift stdin unavailable".into()))?
    .write_all(input.to_string().as_bytes());
  let out = child.wait_with_output().map_err(|e| CliError::input("Swift", e))?;
  written.map_err(|e| CliError::input("Swift", e))?;
  if !out.status.success() {
    return Err(CliError::Input(format!(
      "Secure Enclave operation failed ({})",
      out.status
    )));
  }
  serde_json::from_slice(&out.stdout).map_err(|e| CliError::input("CryptoKit response", e))
}
fn bytes(v: &Value, name: &str) -> CliResult<Vec<u8>> {
  v[name]
    .as_str()
    .and_then(|s| Base64::decode_vec(s).ok())
    .ok_or_else(|| CliError::Input(format!("invalid Secure Enclave {name}")))
}
fn ec(v: &Value) -> CliResult<EcPublicJwk> {
  let point = bytes(v, "point")?;
  let (x, y) = point
    .split_at_checked(32)
    .ok_or_else(|| CliError::Input("invalid P-256 point".into()))?;
  EcPublicJwk::new(Curve::P256, x, y).map_err(CliError::rejected)
}
fn public(v: &Value) -> CliResult<CompositePublicKey> {
  let pq = MlDsa87PublicJwk::new(&bytes(v, "public_pq")?).map_err(CliError::rejected)?;
  CompositePublicKey::new(Algorithm::Es256MlDsa87, ec(v)?, pq).map_err(CliError::rejected)
}
pub(super) fn create(role: Role) -> CliResult<(Value, Value)> {
  let (name, key_role) = match role {
    Role::Dpop => ("dpop", None),
    Role::Device => ("device", Some(KeyRole::Device)),
    Role::Sudo => ("sudo", Some(KeyRole::Sudo)),
    _ => return Err(CliError::Usage("invalid Secure Enclave role".into())),
  };
  let mut file = call(&json!({"operation":"create","role":name}))?;
  let fields = file
    .as_object_mut()
    .ok_or_else(|| CliError::Input("malformed CryptoKit key".into()))?;
  fields.insert("role".into(), json!(name));
  fields.insert("keris_key".into(), json!("secure-enclave"));
  let output = if let Some(role) = key_role {
    let k = public(&file)?;
    json!({"kid":k.kid(role).to_string(),"key":json_of(&k.to_json())?})
  } else {
    let k = ec(&file)?;
    json!({"jkt":k.jkt(),"jwk":json_of(&k.to_json())?})
  };
  Ok((file, output))
}
fn load(path: &Path, role: &str) -> CliResult<Value> {
  let v = files::read_secret_json(path)?;
  if v.get("role").and_then(Value::as_str) != Some(role)
    || v.get("keris_key").and_then(Value::as_str) != Some("secure-enclave")
  {
    return Err(CliError::Input(format!("expected a Secure Enclave {role} key")));
  }
  Ok(v)
}
fn sign(file: &Value, message: &[u8], context: &[u8]) -> Result<Vec<u8>, SignerError> {
  let request = json!({"operation":"sign","role":file["role"],"ec":file["ec"],"pq":file["pq"],
    "message":Base64::encode_string(message),"context":Base64::encode_string(context)});
  call(&request)
    .and_then(|v| bytes(&v, "signature"))
    .map_err(|e| SignerError::new(io::Error::other(e.to_string())))
}
struct Composite {
  file: Value,
  kid: CompositeKeyId,
}
impl CompositeSigner for Composite {
  fn alg(&self) -> Algorithm {
    Algorithm::Es256MlDsa87
  }
  fn kid(&self) -> CompositeKeyId {
    self.kid
  }
  fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, SignerError> {
    sign(&self.file, message, context)
  }
}
pub(super) fn composite(path: &Path, role: KeyRole) -> CliResult<CompositeKey> {
  let file = load(path, if role == KeyRole::Device { "device" } else { "sudo" })?;
  let public = public(&file)?;
  let signer = Box::new(Composite {
    kid: public.kid(role),
    file,
  });
  Ok(CompositeKey { signer, public })
}
struct Delegated {
  file: Value,
  public: EcPublicJwk,
}
impl Es256Signer for Delegated {
  fn public_jwk(&self) -> EcPublicJwk {
    self.public.clone()
  }
  fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignerError> {
    sign(&self.file, message, &[])?
      .try_into()
      .map_err(|_| SignerError::new(io::Error::other("invalid ES256 signature length")))
  }
}
pub(super) fn p256(path: &Path) -> CliResult<Box<dyn Es256Signer>> {
  let file = load(path, "dpop")?;
  Ok(Box::new(Delegated {
    public: ec(&file)?,
    file,
  }))
}

pub(super) fn seal(path: &Path, response: &[u8]) -> CliResult<Value> {
  let file = load(path, "device")?;
  let parsed = keris_core::EnrollmentResponse::from_json(response).map_err(CliError::rejected)?;
  if parsed.dk != public(&file)?.kid(KeyRole::Device) || parsed.secret().is_none() {
    return Err(CliError::Input(
      "expected enrollment with a device secret for this key".into(),
    ));
  }
  call(
    &json!({"operation":"seal","role":"device","wrapping":file.get("wrapping"),"message":Base64::encode_string(response)}),
  )
}
pub(super) fn open(path: &Path, sealed: &Value) -> CliResult<zeroize::Zeroizing<Vec<u8>>> {
  let file = load(path, "device")?;
  let reply = call(
    &json!({"operation":"open","role":"device","wrapping":file.get("wrapping"),"message":sealed.get("ciphertext"),"encapsulated":sealed.get("encapsulated")}),
  )?;
  bytes(&reply, "plaintext").map(zeroize::Zeroizing::new)
}
