//! `keris mint`: tokens and proofs made as a client makes them.

use std::path::Path;

use keris_core::claims::{DeviceInfo, EnrollmentKeys, Platform};
use keris_core::{ContentDigest, EcPublicJwk, KeyRole, Subject, base64url};
use keris_minter::{
  DeviceTokenBuilder, DpopJti, DpopProofBuilder, EnrollmentBuilder, EphemeralKeyMaterial, EpySealer, Jti, MintError,
  RequestSignatureBuilder, ServerEncryptionKey, SshTokenBuilder, SudoTokenBuilder, exchange_request_body,
};
use serde_json::{Value, json};

use crate::error::{CliError, CliResult};
use crate::files;
use crate::inputs;
use crate::keys::{self, CompositeKey};
use crate::ssh;
use crate::{MintDevice, MintDpop, MintEnroll, MintKind, MintRequest, MintSsh, MintSudo};

/// Runs `keris mint`.
pub(crate) fn run(kind: MintKind) -> CliResult {
  match kind {
    MintKind::Ssh(args) => files::print_text(&ssh_token(&args)?),
    MintKind::Enroll(args) => files::print_json(&enroll(&args)?),
    MintKind::Device(args) => files::print_text(&device(&args)?),
    MintKind::Sudo(args) => files::print_text(&sudo(&args)?),
    MintKind::Exchange(args) => {
      let token = files::arg_or_stdin(args.token, "sudo token")?;
      files::print_text(&exchange_request_body(&token).map_err(mint_error)?)
    }
    MintKind::Dpop(args) => files::print_text(&dpop(args)?),
    MintKind::Request(args) => files::print_json(&request(args)?),
  }
}

fn mint_error(error: MintError) -> CliError {
  CliError::Input(format!("cannot mint: {error}"))
}

fn subject(sub: &str) -> CliResult<Subject> {
  sub
    .parse()
    .map_err(|error| CliError::Usage(format!("--sub `{sub}`: {error}")))
}

/// A fresh `jti` of 16 random bytes.
fn jti() -> CliResult<Jti> {
  Jti::from_random_bytes(&files::random::<16>()?).map_err(mint_error)
}

fn certificate_der(path: Option<&Path>) -> CliResult<Option<Vec<u8>>> {
  path
    .map(|path| inputs::client_certificate(path).map(|(der, _)| der))
    .transpose()
}

fn ssh_token(args: &MintSsh) -> CliResult<String> {
  let now = inputs::now(args.now)?;
  let public = ssh::public_key(&args.ssh_key)?;
  let mut builder = SshTokenBuilder::new(subject(&args.sub)?, &args.login, &args.aud, now, jti()?);
  if let Some(lifetime) = args.lifetime {
    builder = builder.lifetime(lifetime);
  }
  if let Some(key) = &args.dpop_key {
    builder = builder
      .dpop_bound(&keys::es256_key(key)?.public_jwk())
      .map_err(mint_error)?;
  }
  if let Some(der) = certificate_der(args.client_cert.as_deref())? {
    builder = builder.mtls_bound(&der);
  }
  let unsigned = builder.build(&public).map_err(mint_error)?;
  ssh::sign(&args.ssh_keygen, &args.ssh_key, unsigned)
}

fn platform(name: &str) -> CliResult<Platform> {
  match name {
    "macos" => Ok(Platform::MacOs),
    "linux" => Ok(Platform::Linux),
    "windows" => Ok(Platform::Windows),
    other => Err(CliError::Usage(format!(
      "--platform `{other}`: expected macos, linux or windows"
    ))),
  }
}

fn enroll(args: &MintEnroll) -> CliResult<Value> {
  let now = inputs::now(args.now)?;
  let sub = subject(&args.sub)?;
  let device_key = keys::composite_key(&args.device_key, KeyRole::Device)?;
  let sudo_key = keys::composite_key(&args.sudo_key, KeyRole::Sudo)?;
  let device = DeviceInfo::new(&args.device_name, platform(&args.platform)?)
    .map_err(|error| CliError::Usage(format!("--device-name: {error}")))?;
  let keys = EnrollmentKeys {
    dk: device_key.public.clone(),
    sk: sudo_key.public.clone(),
  };
  let builder = EnrollmentBuilder::new(sub, &args.login, &args.aud, now, jti()?, device, keys);
  let statement = match (&args.ssh_key, &args.current_key) {
    (Some(ssh_key), None) => {
      let unsigned = builder
        .build_ssh(&ssh::public_key(ssh_key)?)
        .map_err(mint_error)?;
      ssh::sign(&args.ssh_keygen, ssh_key, unsigned)?
    }
    (None, Some(current)) => {
      let current = keys::composite_key(current, KeyRole::Device)?;
      builder
        .build_renewal(current.signer.alg(), current.signer.kid())
        .and_then(|unsigned| unsigned.sign_with(current.signer.as_ref()))
        .map_err(mint_error)?
    }
    _ => {
      return Err(CliError::Usage(
        "give --ssh-key for a first enrollment or --current-key for a renewal".to_owned(),
      ));
    }
  };
  // The possession proof: a device token by the new device key, for the enrollment endpoint.
  let device_token = DeviceTokenBuilder::new(sub, &args.aud, now, jti()?)
    .build(device_key.signer.alg(), device_key.signer.kid())
    .and_then(|unsigned| unsigned.sign_with(device_key.signer.as_ref()))
    .map_err(mint_error)?;
  Ok(json!({
    "statement": statement,
    "device_token": device_token,
    "dk": device_key.signer.kid().to_string(),
    "sk": sudo_key.signer.kid().to_string(),
  }))
}

fn sign_composite(key: &CompositeKey, unsigned: keris_minter::UnsignedCompositeToken) -> CliResult<String> {
  unsigned.sign_with(key.signer.as_ref()).map_err(mint_error)
}

fn device(args: &MintDevice) -> CliResult<String> {
  let now = inputs::now(args.now)?;
  let key = keys::composite_key(&args.key, KeyRole::Device)?;
  let mut builder = DeviceTokenBuilder::new(subject(&args.sub)?, &args.aud, now, jti()?);
  if let Some(lifetime) = args.lifetime {
    builder = builder.lifetime(lifetime);
  }
  if let Some(login) = &args.login {
    builder = builder.preferred_username(login);
  }
  if let Some(der) = certificate_der(args.client_cert.as_deref())? {
    builder = builder.mtls_bound(&der);
  }
  let (alg, kid) = (key.signer.alg(), key.signer.kid());
  let unsigned = match &args.epy {
    None => builder.build(alg, kid).map_err(mint_error)?,
    Some(claims_path) => {
      let usage = |flag: &str| CliError::Usage(format!("--epy needs {flag}"));
      let claims = files::read_text(claims_path)?;
      let enrollment = files::read_secret_json(args.enrollment.as_deref().ok_or_else(|| usage("--enrollment"))?)?;
      let (psk_id, secret) = device_secret(&enrollment)?;
      let server_path = args.server_key.as_deref().ok_or_else(|| usage("--server-key"))?;
      let server = server_encryption_key(server_path)?;
      let sealer = EpySealer::new(&server, psk_id, &secret, &claims).map_err(mint_error)?;
      let ikm = EphemeralKeyMaterial::from_random_bytes(&files::random::<{ keris_minter::EPHEMERAL_IKM_LEN }>()?)
        .map_err(mint_error)?;
      builder.build_sealed(alg, kid, &sealer, ikm).map_err(mint_error)?
    }
  };
  sign_composite(&key, unsigned)
}

/// The `psk_id` and device secret of an enrollment response.
fn device_secret(response: &Value) -> CliResult<(String, keris_core::DeviceSecret)> {
  let bad = || CliError::Input("enrollment response: no device secret".to_owned());
  let psk_id = response.get("psk_id").and_then(Value::as_str).ok_or_else(bad)?;
  let psk = response.get("psk").and_then(Value::as_str).ok_or_else(bad)?;
  let bytes = zeroize::Zeroizing::new(base64url::decode(psk).map_err(|_| bad())?);
  let secret = keris_core::DeviceSecret::from_slice(&bytes).map_err(|_| bad())?;
  Ok((psk_id.to_owned(), secret))
}

/// The server encryption key: `keris keys create --role encryption` output, `{"kid","jwk"}`.
fn server_encryption_key(path: &Path) -> CliResult<ServerEncryptionKey> {
  let value = files::read_json(path)?;
  let bad = |what: &str| CliError::Input(format!("{}: {what}", path.display()));
  let kid = value
    .get("kid")
    .and_then(Value::as_str)
    .and_then(|kid| kid.parse().ok())
    .ok_or_else(|| bad("no valid `kid`"))?;
  let jwk = value.get("jwk").ok_or_else(|| bad("no `jwk`"))?;
  let jwk = EcPublicJwk::from_json(jwk.to_string().as_bytes()).map_err(|error| bad(&error.to_string()))?;
  ServerEncryptionKey::new(kid, &jwk).map_err(mint_error)
}

fn sudo(args: &MintSudo) -> CliResult<String> {
  let now = inputs::now(args.now)?;
  let key = keys::composite_key(&args.key, KeyRole::Sudo)?;
  let sub = subject(&args.sub)?;
  let mut builder = if args.exchange {
    let usage = |flag: &str| CliError::Usage(format!("--exchange needs {flag}"));
    if args.method.is_some() || args.uri.is_some() || args.body.is_some() {
      return Err(CliError::Usage(
        "--exchange takes --scope and --resource, not a request".to_owned(),
      ));
    }
    let scope = args.scope.as_deref().ok_or_else(|| usage("--scope"))?;
    let resource = args.resource.as_deref().ok_or_else(|| usage("--resource"))?;
    SudoTokenBuilder::exchange(sub, &args.aud, now, jti()?, scope, resource)
  } else {
    let usage = |flag: &str| CliError::Usage(format!("a direct sudo token needs {flag}"));
    if args.scope.is_some() || args.resource.is_some() {
      return Err(CliError::Usage("--scope and --resource need --exchange".to_owned()));
    }
    let method = args.method.as_deref().ok_or_else(|| usage("--method"))?;
    let uri = args.uri.as_deref().ok_or_else(|| usage("--uri"))?;
    let builder = SudoTokenBuilder::direct(sub, &args.aud, now, jti()?, method, uri);
    match &args.body {
      Some(body) => builder.body(&files::read_bytes(body)?),
      None => builder,
    }
  };
  if let Some(lifetime) = args.lifetime {
    builder = builder.lifetime(lifetime);
  }
  if let Some(der) = certificate_der(args.client_cert.as_deref())? {
    builder = builder.mtls_bound(&der);
  }
  let unsigned = builder
    .build(key.signer.alg(), key.signer.kid())
    .map_err(mint_error)?;
  sign_composite(&key, unsigned)
}

fn dpop(args: MintDpop) -> CliResult<String> {
  let now = inputs::now(args.now)?;
  let token = files::arg_or_stdin(args.token, "SSH token")?;
  let key = keys::es256_key(&args.key)?;
  let jti = DpopJti::from_random_bytes(&files::random::<16>()?).map_err(mint_error)?;
  let mut builder = DpopProofBuilder::new(key.public_jwk(), jti, args.method, args.uri, now, &token);
  if let Some(nonce) = args.nonce {
    builder = builder.nonce(nonce);
  }
  builder
    .build()
    .and_then(|unsigned| unsigned.sign_with(key.as_ref()))
    .map_err(mint_error)
}

fn request(args: MintRequest) -> CliResult<Value> {
  let now = inputs::now(args.now)?;
  let token = files::arg_or_stdin(args.token, "access token")?;
  let key = keys::composite_key(&args.key, KeyRole::Device)?;
  let body = args.body.as_deref().map(files::read_bytes).transpose()?;
  let authorization = format!("Bearer {token}");
  let content_digest = body.as_deref().map(|body| ContentDigest::of(body).to_string());
  let mut headers = inputs::headers(&args.header)?;
  headers.push(("authorization".to_owned(), authorization.clone()));
  if let Some(digest) = &content_digest {
    headers.push(("content-digest".to_owned(), digest.clone()));
  }
  let header_refs: Vec<(&str, &str)> = headers
    .iter()
    .map(|(name, value)| (name.as_str(), value.as_str()))
    .collect();
  let message = keris_core::HttpMessage {
    method: &args.method,
    target_uri: &args.uri,
    headers: &header_refs,
  };
  let mut builder = RequestSignatureBuilder::new(now);
  if let Some(nonce) = &args.nonce {
    builder = builder.nonce(nonce);
  }
  let signature = builder
    .build(&key.signer.kid(), key.signer.alg(), &message)
    .and_then(|unsigned| unsigned.sign_with(key.signer.as_ref()))
    .map_err(mint_error)?;
  Ok(json!({
    "authorization": authorization,
    "content_digest": content_digest,
    "signature_input": signature.signature_input,
    "signature": signature.signature,
  }))
}
