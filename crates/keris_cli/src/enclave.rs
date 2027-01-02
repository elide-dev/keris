//! Hardware client keys on macOS, through keris_minter's providers: `se:` keys held by the
//! Secure Enclave, and `piv:` keys whose P-384 half is in a YubiKey PIV slot and whose
//! ML-DSA-87 half is in the Secure Enclave. A key file holds wrapped handles and public
//! keys, never private key bytes.
use crate::{
  error::{CliError, CliResult},
  files,
  keys::{CompositeKey, Role, json_of},
};
use base64ct::{Base64, Encoding};
use keris_core::{Algorithm, CompositeKeyId, CompositePublicKey, Curve, EcPublicJwk, KeyRole, MlDsa87PublicJwk};
use keris_minter::enclave::{EnclaveDevice, EnclaveKey, EnclaveMlDsaKey, EnclaveSealer};
use keris_minter::piv::{PcscCard, PivApprover, PivDevice, PivError, Slot};
use keris_minter::{CompositeSigner, Es256Signer, SignerError};
use serde_json::{Value, json};
use std::{io, path::Path};

/// The environment variable that holds the PIV PIN, for slots whose policy asks for one.
const PIN: &str = "KERIS_PIV_PIN";
const SE: &str = "secure-enclave";
const PIV: &str = "piv";
const APPROVAL: &str = "piv-approval";

fn hardware(error: impl std::fmt::Display) -> CliError {
  CliError::Input(format!("hardware key: {error}"))
}
fn encoded(bytes: &[u8]) -> Value {
  json!(Base64::encode_string(bytes))
}
fn bytes(v: &Value, name: &str) -> CliResult<Vec<u8>> {
  v[name]
    .as_str()
    .and_then(|s| Base64::decode_vec(s).ok())
    .ok_or_else(|| CliError::Input(format!("invalid hardware key {name}")))
}
fn ec(v: &Value, crv: Curve) -> CliResult<EcPublicJwk> {
  let point = bytes(v, "point")?;
  let (x, y) = point
    .split_at_checked(crv.coordinate_len())
    .ok_or_else(|| CliError::Input("invalid EC point".into()))?;
  EcPublicJwk::new(crv, x, y).map_err(CliError::rejected)
}
fn point(key: &EcPublicJwk) -> Value {
  encoded(&[key.x(), key.y()].concat())
}
fn public(v: &Value) -> CliResult<CompositePublicKey> {
  let pq = MlDsa87PublicJwk::new(&bytes(v, "public_pq")?).map_err(CliError::rejected)?;
  let (alg, crv) = if v.get("keris_key").and_then(Value::as_str) == Some(PIV) {
    (Algorithm::Es384MlDsa87, Curve::P384)
  } else {
    (Algorithm::Es256MlDsa87, Curve::P256)
  };
  CompositePublicKey::new(alg, ec(v, crv)?, pq).map_err(CliError::rejected)
}
fn role_name(role: KeyRole) -> &'static str {
  if role == KeyRole::Device { "device" } else { "sudo" }
}
/// The public output of `keris keys create` for a composite key.
fn created(mut file: Value, kind: &str, role: KeyRole) -> CliResult<(Value, Value)> {
  let fields = file
    .as_object_mut()
    .ok_or_else(|| CliError::Input("malformed key".into()))?;
  fields.insert("role".into(), json!(role_name(role)));
  fields.insert("keris_key".into(), json!(kind));
  if role == KeyRole::Device {
    let sealer = EnclaveSealer::create().map_err(hardware)?;
    fields.insert("wrapping".into(), encoded(sealer.handle()));
  }
  let key = public(&file)?;
  let output = json!({"kid":key.kid(role).to_string(),"key":json_of(&key.to_json())?});
  Ok((file, output))
}

pub(super) fn create(role: Role) -> CliResult<(Value, Value)> {
  let role = match role {
    Role::Device => KeyRole::Device,
    Role::Sudo => KeyRole::Sudo,
    Role::Dpop => {
      let key = EnclaveKey::create(false).map_err(hardware)?;
      let file = json!({"ec":encoded(key.handle()),"point":point(key.public_key()),"role":"dpop","keris_key":SE});
      let jwk = key.public_key();
      return Ok((file, json!({"jkt":jwk.jkt(),"jwk":json_of(&jwk.to_json())?})));
    }
    _ => return Err(CliError::Usage("invalid Secure Enclave role".into())),
  };
  let key = EnclaveDevice::create(role).map_err(hardware)?;
  let (handle, pq) = key.handles();
  let public = key.public_key();
  let file = json!({"ec":encoded(handle),"pq":encoded(pq),"point":point(public.ec()),
    "public_pq":encoded(public.pq().public_key())});
  created(file, SE, role)
}

fn pin() -> Option<String> {
  std::env::var(PIN).ok().filter(|pin| !pin.is_empty())
}
/// Asks for the PIN without echoing it: on the terminal when there is one, otherwise in a
/// system dialog. The PIN never reaches an argument list or the shell history.
fn prompt_pin() -> io::Result<String> {
  use std::io::{BufRead as _, Write as _};
  use std::process::{Command, Stdio};
  let entered = if let Ok(tty) = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty") {
    let echo = |setting: &str| -> io::Result<()> {
      let status = Command::new("/bin/stty")
        .arg(setting)
        .stdin(tty.try_clone()?)
        .status()?;
      if status.success() {
        Ok(())
      } else {
        Err(io::Error::other("cannot hide the PIN"))
      }
    };
    (&tty).write_all(b"YubiKey PIV PIN: ")?;
    echo("-echo")?;
    let mut line = String::new();
    let read = io::BufReader::new(tty.try_clone()?).read_line(&mut line);
    let restored = echo("echo");
    (&tty).write_all(b"\n")?;
    read.and(restored)?;
    line
  } else {
    let script = r#"text returned of (display dialog "Enter the YubiKey PIV PIN for Keris" default answer "" with title "Keris" with icon caution with hidden answer)"#;
    let output = Command::new("/usr/bin/osascript")
      .args(["-e", script])
      .stderr(Stdio::null())
      .output()?;
    if !output.status.success() {
      return Err(io::Error::other("PIN entry cancelled"));
    }
    String::from_utf8(output.stdout).map_err(io::Error::other)?
  };
  let entered = entered.trim_end_matches(['\r', '\n']);
  if entered.is_empty() {
    return Err(io::Error::other("PIN entry cancelled"));
  }
  Ok(entered.to_owned())
}
fn piv_error(error: PivError) -> CliError {
  let hint = match error {
    PivError::AuthenticationRequired => format!(": set {PIN}, or touch the token when it blinks"),
    PivError::Transport(ref cause) => format!(": {cause}"),
    PivError::Key => ": generate a P-384 key in the slot first; imported keys are refused".to_owned(),
    _ => String::new(),
  };
  CliError::Input(format!("YubiKey PIV: {error}{hint}"))
}

/// Adopts the P-384 key an administrator generated in `slot` and pairs it with a new Secure
/// Enclave ML-DSA-87 key. Nothing is written to the token.
pub(super) fn create_piv(role: Role, slot: Option<&str>) -> CliResult<(Value, Value)> {
  let role = match role {
    Role::Device => KeyRole::Device,
    Role::Sudo => KeyRole::Sudo,
    _ => return Err(CliError::Usage("--backend piv: expected --role device or sudo".into())),
  };
  let (text, slot) = slot_argument(slot)?;
  let pin = pin();
  let nonce = u128::from_be_bytes(files::random()?);
  let mut card = PcscCard::open(None).map_err(piv_error)?;
  let mut session = card.session().map_err(piv_error)?;
  let device = PivDevice::adopt(&mut session, slot, pin.as_deref().map(str::as_bytes), nonce).map_err(piv_error)?;
  let presence = role == KeyRole::Sudo;
  if presence && !device.enforces_presence(&mut session).map_err(piv_error)? {
    return Err(CliError::Input(
      "YubiKey PIV: a sudo key needs a slot with touch policy always or cached, or PIN policy always".into(),
    ));
  }
  let pq = EnclaveMlDsaKey::create(presence).map_err(hardware)?;
  let file = json!({"serial":device.serial(),"slot":text.to_ascii_lowercase(),"point":point(device.public_key()),
    "pq":encoded(pq.handle()),"public_pq":encoded(pq.public_key().public_key())});
  created(file, PIV, role)
}

fn slot_argument(slot: Option<&str>) -> CliResult<(&str, Slot)> {
  let text = slot.ok_or_else(|| CliError::Usage("a PIV key needs --slot".into()))?;
  let slot = u8::from_str_radix(text, 16).ok().and_then(Slot::from_id);
  let slot = slot.ok_or_else(|| {
    CliError::Usage(format!(
      "--slot `{text}`: expected 9a, 9c, 9d, 9e or a retired slot, 82 to 95"
    ))
  })?;
  Ok((text, slot))
}
/// The PIN for an approval, which every signature needs.
fn approval_pin() -> io::Result<Vec<u8>> {
  let pin = match pin() {
    Some(pin) => pin,
    None => prompt_pin()?,
  };
  files::warn("touch the YubiKey when it blinks");
  Ok(pin.into_bytes())
}

/// Adopts the key in `slot` as the enterprise PIV approval key. The slot must hold a P-384
/// key generated on the token, with PIN policy always and touch policy always. The output
/// carries the slot's attestation certificate for provisioning. Nothing is written to the token.
pub(super) fn create_approval(slot: Option<&str>) -> CliResult<(Value, Value)> {
  let (text, slot) = slot_argument(slot)?;
  let nonce = u128::from_be_bytes(files::random()?);
  let mut card = PcscCard::open(None).map_err(piv_error)?;
  let pin = approval_pin().map_err(hardware)?;
  let mut session = card.session().map_err(piv_error)?;
  let device = PivDevice::adopt(&mut session, slot, Some(&pin), nonce).map_err(piv_error)?;
  let evidence = Base64::encode_string(&device.attestation(&mut session).map_err(piv_error)?);
  let lines: Vec<&str> = evidence
    .as_bytes()
    .chunks(64)
    .filter_map(|line| std::str::from_utf8(line).ok())
    .collect();
  let pem = format!(
    "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
    lines.join("\n")
  );
  // Checks the policy only: no signature is made.
  let approver = PivApprover::new(device, session, approval_pin).map_err(piv_error)?;
  let (device, jwk) = (approver.device(), approver.device().public_key());
  let file = json!({"keris_key":APPROVAL,"role":"approval","serial":device.serial(),
    "slot":text.to_ascii_lowercase(),"point":point(jwk)});
  let output = json!({"jkt":jwk.jkt(),"jwk":json_of(&jwk.to_json())?,"serial":device.serial(),
    "slot":text.to_ascii_lowercase(),"attestation":pem});
  Ok((file, output))
}

/// One `Keris-PIV` field: a fresh PIN verification and touch approve `action`.
pub(super) fn approve(
  path: &Path,
  action: &keris_core::piv::Action,
  challenge: keris_core::piv::Challenge,
) -> CliResult<String> {
  let file = load(path, "approval", APPROVAL)?;
  let (slot, serial) = token_slot(&file)?;
  let device = PivDevice::restore(serial, slot, ec(&file, Curve::P384)?);
  let mut card = PcscCard::open(Some(serial)).map_err(piv_error)?;
  let session = card.session().map_err(piv_error)?;
  let approver = PivApprover::new(device, session, approval_pin).map_err(piv_error)?;
  keris_minter::piv_field(action, challenge, &approver).map_err(|error| match error {
    keris_minter::MintError::Signer(error) => {
      hardware(std::error::Error::source(&error).map_or(error.to_string(), ToString::to_string))
    }
    other => hardware(other),
  })
}
fn token_slot(file: &Value) -> CliResult<(Slot, u32)> {
  let slot = file.get("slot").and_then(Value::as_str);
  let slot = slot
    .and_then(|slot| u8::from_str_radix(slot, 16).ok())
    .and_then(Slot::from_id);
  let serial = file.get("serial").and_then(Value::as_u64);
  match (slot, serial.and_then(|serial| u32::try_from(serial).ok())) {
    (Some(slot), Some(serial)) => Ok((slot, serial)),
    _ => Err(CliError::Input("invalid PIV key file".into())),
  }
}

fn load(path: &Path, role: &str, kind: &str) -> CliResult<Value> {
  let v = files::read_secret_json(path)?;
  if v.get("role").and_then(Value::as_str) != Some(role) || v.get("keris_key").and_then(Value::as_str) != Some(kind) {
    return Err(CliError::Input(format!("expected a {kind} {role} key")));
  }
  Ok(v)
}

/// A P-384 half in a PIV slot beside an ML-DSA-87 half in the Secure Enclave.
struct Paired {
  device: PivDevice,
  pq: EnclaveMlDsaKey,
  kid: CompositeKeyId,
}
impl CompositeSigner for Paired {
  fn alg(&self) -> Algorithm {
    Algorithm::Es384MlDsa87
  }
  fn kid(&self) -> CompositeKeyId {
    self.kid
  }
  fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, SignerError> {
    let pin = pin();
    let mut card = PcscCard::open(Some(self.device.serial())).map_err(SignerError::new)?;
    let mut session = card.session().map_err(SignerError::new)?;
    let ec = self
      .device
      .sign(&mut session, pin.as_deref().map(str::as_bytes), message)
      .map_err(|error| SignerError::new(io::Error::other(piv_error(error).to_string())))?;
    drop(session);
    let pq = self.pq.sign(message, context).map_err(SignerError::new)?;
    Ok([&ec[..], &pq].concat())
  }
}

pub(super) fn composite(path: &Path, role: KeyRole, piv: bool) -> CliResult<CompositeKey> {
  let file = load(path, role_name(role), if piv { PIV } else { SE })?;
  let public = public(&file)?;
  let signer: Box<dyn CompositeSigner> = if piv {
    let (slot, serial) = token_slot(&file)?;
    Box::new(Paired {
      device: PivDevice::restore(serial, slot, public.ec().clone()),
      pq: EnclaveMlDsaKey::restore(bytes(&file, "pq")?, public.pq().clone(), role == KeyRole::Sudo),
      kid: public.kid(role),
    })
  } else {
    Box::new(EnclaveDevice::restore(role, bytes(&file, "ec")?, bytes(&file, "pq")?, public.clone()).map_err(hardware)?)
  };
  Ok(CompositeKey { signer, public })
}
pub(super) fn p256(path: &Path) -> CliResult<Box<dyn Es256Signer>> {
  let file = load(path, "dpop", SE)?;
  Ok(Box::new(EnclaveKey::restore(
    bytes(&file, "ec")?,
    ec(&file, Curve::P256)?,
  )))
}

pub(super) fn seal(path: &Path, piv: bool, response: &[u8]) -> CliResult<Value> {
  let file = load(path, "device", if piv { PIV } else { SE })?;
  let parsed = keris_core::EnrollmentResponse::from_json(response).map_err(CliError::rejected)?;
  if parsed.dk != public(&file)?.kid(KeyRole::Device) || parsed.secret().is_none() {
    return Err(CliError::Input(
      "expected enrollment with a device secret for this key".into(),
    ));
  }
  let sealer = EnclaveSealer::restore(bytes(&file, "wrapping")?);
  let (encapsulated, ciphertext) = sealer.seal(response).map_err(hardware)?;
  Ok(json!({"encapsulated":encoded(&encapsulated),"ciphertext":encoded(&ciphertext)}))
}
pub(super) fn open(path: &Path, piv: bool, sealed: &Value) -> CliResult<zeroize::Zeroizing<Vec<u8>>> {
  let file = load(path, "device", if piv { PIV } else { SE })?;
  let sealer = EnclaveSealer::restore(bytes(&file, "wrapping")?);
  sealer
    .open(&bytes(sealed, "encapsulated")?, &bytes(sealed, "ciphertext")?)
    .map(zeroize::Zeroizing::new)
    .map_err(hardware)
}
