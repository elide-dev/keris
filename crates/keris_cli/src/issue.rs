//! File-backed enrollment, token exchange and key publication.
use std::path::Path;

use keris_core::{CompositePublicKey, DeviceSecret, EcPublicJwk, EncryptionKey, IssuerKey, KeySet, base64url};
use keris_issuer::{
  AcceptedEnrollment, CurrentEnrollment, EnrollmentRequest, ExchangeEnrollment, ExchangeRequest, Grant, IssuerSigner,
  NewDeviceSecret, PendingEnrollment, RootSigner, SigningRandomness, UnsignedKeySet,
};
use keris_verifier::{Context, GitHubAccount, SshAccount};
use serde_json::{Value, json};

use crate::error::{CliError, CliResult};
use crate::files::Access;
use crate::inputs::{Account, Pin};
use crate::jti_store::JtiStore;
use crate::{IssueEnroll, IssueExchange, IssueKeySet, IssueKind, files, inputs, keys};

pub(crate) fn run(kind: IssueKind) -> CliResult {
  match kind {
    IssueKind::Enroll(args) => enroll(args),
    IssueKind::Exchange(args) => exchange(args),
    IssueKind::KeySet(args) => key_set(&args),
  }
}

fn accept<K>(pending: PendingEnrollment<K>, store: &mut JtiStore<'_>, now: u64) -> CliResult<AcceptedEnrollment<K>> {
  let keys = pending.replay_keys().map(|key| (key.typ, key.jti, key.record_until));
  let fresh = store.insert_all(now, &keys)?;
  pending
    .consumed(fresh.first() == Some(&true), fresh.get(1) == Some(&true))
    .map_err(CliError::rejected)
}

enum Enrollment {
  First(keris_issuer::StagedEnrollment<keris_issuer::FirstEnrollment>),
  Renewal(keris_issuer::StagedEnrollment<keris_issuer::Renewal>),
}

fn enroll(args: IssueEnroll) -> CliResult {
  let statement = files::arg_or_stdin(args.statement, "enrollment statement")?;
  let proof = files::read_text(&args.device_token)?;
  let req = EnrollmentRequest::parse(&statement, &proof).map_err(CliError::rejected)?;
  let account = Account::read(&args.account)?;
  let now = inputs::now(args.now)?;
  let ctx = Context::new(now, &args.aud);
  let mut store = JtiStore::open(&args.jti_store)?;
  // All pin files for this issuer share one index. Replacing the index switches
  // both key IDs and retires the predecessor in one filesystem operation.
  let mut index_name = std::path::absolute(&args.jti_store)
    .map_err(|e| CliError::input("issuer state", e))?
    .into_os_string();
  index_name.push(".pins");
  let index_path = std::path::PathBuf::from(index_name);
  let _index_lock = files::lock(&index_path)?;
  let before = if index_path.try_exists().map_err(|e| CliError::input("pin index", e))? {
    files::read_secret_json(&index_path)?
  } else {
    json!({})
  };
  let current = args.current.as_deref().map(Pin::read).transpose()?;
  let secret = if args.epy || current.as_ref().is_some_and(|pin| pin.psk_id.is_some()) {
    Some(
      NewDeviceSecret::new(DeviceSecret::new(files::random()?), &files::random::<16>()?).map_err(CliError::rejected)?,
    )
  } else {
    None
  };
  if args.response.try_exists().map_err(|e| CliError::input("response", e))?
    || args.pin.try_exists().map_err(|e| CliError::input("pin", e))?
  {
    return Err(CliError::Input(
      "pin and response destinations must be new files".into(),
    ));
  }
  let staged = if let Some(pin) = &current {
    let pending = req
      .verify_renewal(
        &CurrentEnrollment {
          pin: pin.device_pin(),
          psk_id: pin.psk_id.as_deref(),
        },
        &GitHubAccount {
          sub: account.sub,
          login: &account.login,
        },
        &ctx,
      )
      .map_err(CliError::rejected)?;
    let staged = accept(pending, &mut store, now)?
      .stage(args.lifetime, secret)
      .map_err(CliError::rejected)?;
    Enrollment::Renewal(staged)
  } else {
    let pending = req
      .verify_ssh(
        &SshAccount {
          sub: account.sub,
          login: &account.login,
          keys: &account.keys,
        },
        &ctx,
      )
      .map_err(CliError::rejected)?;
    let staged = accept(pending, &mut store, now)?
      .stage(args.lifetime, secret)
      .map_err(CliError::rejected)?;
    Enrollment::First(staged)
  };
  let pin_record = match &staged {
    Enrollment::First(s) => s.pin_record(),
    Enrollment::Renewal(s) => s.pin_record(),
  };
  let mut record = keys::json_of(&Pin::record_json(pin_record)?)?;
  let generation = base64url::encode(&files::random::<32>()?);
  let mut after = before.clone();
  let index = after
    .as_object_mut()
    .ok_or_else(|| CliError::Input("malformed pin index".into()))?;
  if let Some(previous) = current {
    let previous_generation = previous
      .generation
      .ok_or_else(|| CliError::Input("current pin is outside this issuer's index".into()))?;
    for id in [previous.dk, previous.sk] {
      if index.get(&id.to_string()).and_then(Value::as_str) != Some(&previous_generation) {
        return Err(CliError::Rejected(
          "current enrollment is retired or belongs to a different issuer".into(),
        ));
      }
      index.remove(&id.to_string());
    }
  }
  for id in [pin_record.dk(), pin_record.sk()] {
    if index.insert(id.to_string(), json!(generation)).is_some() {
      return Err(CliError::Rejected(format!("{id} already enrolled")));
    }
  }
  let fields = record
    .as_object_mut()
    .ok_or_else(|| CliError::Input("malformed pin".into()))?;
  fields.insert("generation".into(), json!(generation));
  fields.insert("index".into(), json!(index_path));
  files::write_atomic(&args.pin, record.to_string().as_bytes(), Access::OwnerOnly, true)?;
  if let Err(e) = files::write_atomic(&index_path, after.to_string().as_bytes(), Access::OwnerOnly, false) {
    std::fs::remove_file(&args.pin).map_err(|e| CliError::input("remove staged pin", e))?;
    return Err(e);
  }
  let response = match staged {
    Enrollment::First(s) => s.pinned(true),
    Enrollment::Renewal(s) => s.pinned_replacing(true),
  }
  .map_err(CliError::rejected)?;
  if let Err(e) = files::write_atomic(&args.response, response.as_bytes(), Access::OwnerOnly, true) {
    files::write_atomic(&index_path, before.to_string().as_bytes(), Access::OwnerOnly, false)?;
    std::fs::remove_file(&args.pin).map_err(|e| CliError::input("remove staged pin", e))?;
    return Err(e);
  }
  files::print_json(&json!({"dk":record.get("dk"),"sk":record.get("sk"),"expires_at":record.get("expires_at")}))
}

fn endpoint(error: keris_issuer::IssueError) -> CliError {
  let response = keris_issuer::token_endpoint_error(&error);
  match files::print_text(&response.body()) {
    Ok(()) => CliError::rejected(error),
    Err(e) => e,
  }
}

fn exchange(args: IssueExchange) -> CliResult {
  let form = files::arg_or_stdin(args.form, "exchange form")?;
  let req = ExchangeRequest::parse_form(form.as_bytes()).map_err(endpoint)?;
  let mut store = JtiStore::open(&args.jti_store)?;
  let pin = Pin::read(&args.pin)?;
  let key = keys::issuer_key(&args.issuer_key)?;
  let policy = files::read_json(&args.policy)?;
  let scopes = |name: &str| {
    policy
      .get(name)
      .and_then(Value::as_array)
      .and_then(|a| a.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
      .ok_or_else(|| CliError::Input(format!("policy requires {name} as a string array")))
  };
  let now = inputs::now(args.now)?;
  let enrollment = ExchangeEnrollment::new(pin.sudo_pin(), pin.dk, Some(&pin.login)).map_err(endpoint)?;
  let certificate = args
    .client_cert
    .as_deref()
    .map(inputs::client_certificate)
    .transpose()?;
  let mut context = Context::new(now, &args.aud);
  if let Some((_, cert)) = &certificate {
    context = context.with_client_certificate(cert);
  }
  let pending = req.verify(&enrollment, &context).map_err(endpoint)?;
  let replay = pending.replay_key();
  let grant = Grant {
    resource_scopes: &scopes("resource_scopes")?,
    account_scopes: &scopes("account_scopes")?,
  };
  if policy.get("resource").and_then(Value::as_str) != Some(req.resource()) {
    return Err(endpoint(keris_issuer::IssueError::TargetRefused));
  }
  if policy.get("sub").and_then(Value::as_str) != Some(&pin.sub.to_string()) {
    return Err(endpoint(keris_issuer::IssueError::Scope));
  }
  let fresh = store.insert(now, replay.typ, replay.jti, replay.record_until)?;
  let issued = pending
    .consumed(fresh)
    .and_then(|v| v.grant(&grant))
    .map_err(endpoint)?
    .access_token(&args.issuer, args.lifetime, &files::random::<16>()?, key.kid())
    .map_err(endpoint)?
    .sign_with(&key, SigningRandomness::new(files::random()?))
    .map_err(endpoint)?;
  files::print_text(&issued.response())
}

fn signing(path: &Path) -> CliResult<IssuerKey> {
  let v = files::read_json(path)?;
  let (kid, key) = if v.get("keris_key").is_some() {
    let k = keys::issuer_key(path)?;
    (k.kid(), k.public_key())
  } else {
    (
      key_id(&v)?,
      CompositePublicKey::from_json(
        v.get("key")
          .ok_or_else(|| CliError::Input("missing signing key".into()))?
          .to_string()
          .as_bytes(),
      )
      .map_err(CliError::rejected)?,
    )
  };
  IssuerKey::new(kid, key).map_err(CliError::rejected)
}
fn key_id(v: &Value) -> CliResult<keris_core::ServerKeyId> {
  v["kid"]
    .as_str()
    .and_then(|s| s.parse().ok())
    .ok_or_else(|| CliError::Input("invalid server key ID".into()))
}
fn encryption(path: &Path) -> CliResult<EncryptionKey> {
  let v = files::read_json(path)?;
  let (kid, key) = if v.get("keris_key").is_some() {
    let k = keys::encryption_key(path)?;
    (k.kid, k.public)
  } else {
    (
      key_id(&v)?,
      EcPublicJwk::from_json(
        v.get("jwk")
          .ok_or_else(|| CliError::Input("missing encryption JWK".into()))?
          .to_string()
          .as_bytes(),
      )
      .map_err(CliError::rejected)?,
    )
  };
  EncryptionKey::new(kid, key).map_err(CliError::rejected)
}
fn key_set(args: &IssueKeySet) -> CliResult {
  let now = inputs::now(args.now)?;
  let exp = now
    .checked_add(args.lifetime)
    .ok_or_else(|| CliError::Usage("key set expiry overflow".into()))?;
  let set = KeySet::new(
    now,
    exp,
    args.signing.iter().map(|p| signing(p)).collect::<CliResult<_>>()?,
    args
      .encryption
      .iter()
      .map(|p| encryption(p))
      .collect::<CliResult<_>>()?,
  )
  .map_err(CliError::rejected)?;
  let mut roots = args
    .root
    .iter()
    .map(|p| inputs::root_public(p))
    .collect::<CliResult<Vec<_>>>()?;
  let signers = args
    .root_key
    .iter()
    .map(|p| keys::root_key(p))
    .collect::<CliResult<Vec<_>>>()?;
  if !signers.is_empty() && (!roots.is_empty() || !args.signature.is_empty()) {
    return Err(CliError::Usage("choose software or offline roots".into()));
  }
  roots.extend(signers.iter().map(RootSigner::root));
  let unsigned = UnsignedKeySet::new(set, &roots).map_err(CliError::rejected)?;
  let signatures = if signers.is_empty() {
    if args.signature.is_empty() {
      let requests: Vec<_> = unsigned
        .signing_requests()
        .iter()
        .map(|r| json!({"kid":r.kid(),"signing_input":base64url::encode(r.signing_input())}))
        .collect();
      return files::print_json(&json!(requests));
    }
    args
      .signature
      .iter()
      .map(|s| base64url::decode(s).map_err(CliError::rejected))
      .collect::<CliResult<Vec<_>>>()?
  } else {
    unsigned
      .signing_requests()
      .iter()
      .map(|r| {
        let signer = signers
          .iter()
          .find(|s| s.root().kid() == r.kid())
          .ok_or_else(|| CliError::Input("missing root".into()))?;
        signer
          .sign(r.signing_input(), SigningRandomness::new(files::random()?))
          .map_err(CliError::rejected)
      })
      .collect::<CliResult<_>>()?
  };
  let published = unsigned.finish(&signatures).map_err(CliError::rejected)?;
  match &args.out {
    Some(path) => files::write_atomic(path, published.signed_document().as_bytes(), Access::Public, false),
    None => files::print_text(published.signed_document()),
  }
}
