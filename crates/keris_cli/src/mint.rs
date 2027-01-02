//! `keris mint`: tokens and proofs made as a client makes them.

use std::path::Path;

use keris_core::claims::{DeviceInfo, EnrollmentKeys, Platform};
use keris_core::{ContentDigest, EcPublicJwk, KeyRole, Subject};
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
use crate::{MintDevice, MintDpop, MintEnroll, MintKind, MintPiv, MintRequest, MintSsh, MintSudo};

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
    MintKind::Piv(args) => files::print_text(&piv(args)?),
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
      let unsigned = builder.build_ssh(&ssh::public_key(ssh_key)?).map_err(mint_error)?;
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
      let enrollment = keys::enrollment(
        &args.key,
        args.enrollment.as_deref().ok_or_else(|| usage("--enrollment"))?,
      )?;
      enrollment
        .check(&subject(&args.sub)?, &kid, &enrollment.sk, now)
        .map_err(CliError::rejected)?;
      let (psk_id, secret) = enrollment
        .into_secret()
        .ok_or_else(|| CliError::Input("enrollment has no device secret".into()))?
        .into_parts();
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
  let unsigned = builder.build(key.signer.alg(), key.signer.kid()).map_err(mint_error)?;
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
  let mut builder = RequestSignatureBuilder::new(now);
  for (name, _) in &headers {
    if name == "authorization" || name == "content-digest" || name.starts_with('@') {
      return Err(CliError::Usage(format!("the request builder supplies {name}")));
    }
    builder = builder.cover_header(name);
  }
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
  if let Some(nonce) = &args.nonce {
    builder = builder.nonce(nonce);
  }
  let unsigned = builder
    .build(&key.signer.kid(), key.signer.alg(), &message)
    .map_err(mint_error)?;
  let signature_base = String::from_utf8_lossy(unsigned.signature_base()).into_owned();
  let signature = unsigned.sign_with(key.signer.as_ref()).map_err(mint_error)?;
  Ok(json!({
    "signature_base": signature_base,
    "authorization": authorization,
    "content_digest": content_digest,
    "signature_input": signature.signature_input,
    "signature": signature.signature,
  }))
}
/// The inputs an enterprise PIV approval covers, in the order the action lists them.
struct Approved<'a> {
  token: Option<&'a str>,
  statement: Option<&'a str>,
  device_token: Option<&'a str>,
  csr: Option<&'a [u8]>,
  signature_base: Option<&'a [u8]>,
  leaf: Option<&'a [u8]>,
}

fn piv_action(name: &str, given: &Approved<'_>) -> CliResult<keris_core::piv::Action> {
  use keris_core::piv::Action;
  fn need<T>(value: Option<T>, flag: &str) -> CliResult<T> {
    value.ok_or_else(|| CliError::Usage(format!("this --action needs {flag}")))
  }
  Ok(match name {
    "enroll" | "renew" => {
      let statement = need(given.statement, "--statement")?;
      let device = need(given.device_token, "--device-token")?;
      let csr = need(given.csr, "--csr")?;
      if name == "enroll" {
        Action::enroll(statement, device, csr)
      } else {
        Action::renew(statement, device, csr)
      }
    }
    "sudo" => Action::sudo(need(given.token, "a token")?, need(given.leaf, "--client-cert")?),
    "access" => Action::access(
      need(given.token, "a token")?,
      need(given.signature_base, "--signature-base")?,
      need(given.leaf, "--client-cert")?,
    ),
    other => {
      return Err(CliError::Usage(format!(
        "--action `{other}`: expected enroll, renew, sudo or access"
      )));
    }
  })
}

/// A certificate request in DER, from a DER or PEM file.
fn csr_der(path: &Path) -> CliResult<Vec<u8>> {
  use base64ct::{Base64, Encoding as _};
  let bytes = files::read_bytes(path)?;
  match std::str::from_utf8(&bytes) {
    Ok(text) if text.trim_start().starts_with("-----BEGIN") => {
      let body: String = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("-----"))
        .collect();
      Base64::decode_vec(&body).map_err(|error| CliError::input(&path.display().to_string(), error))
    }
    _ => Ok(bytes),
  }
}

fn piv(args: MintPiv) -> CliResult<String> {
  let text = |path: &Option<std::path::PathBuf>| -> CliResult<Option<String>> {
    let text = path.as_deref().map(files::read_text).transpose()?;
    Ok(text.map(|text| text.trim_ascii().to_owned()))
  };
  let privileged = matches!(args.action.as_str(), "sudo" | "access");
  let token = if privileged {
    Some(files::arg_or_stdin(args.token, "token")?)
  } else {
    None
  };
  let (statement, device_token) = (text(&args.statement)?, text(&args.device_token)?);
  let csr = args.csr.as_deref().map(csr_der).transpose()?;
  let signature_base = args.signature_base.as_deref().map(files::read_bytes).transpose()?;
  let leaf = certificate_der(args.client_cert.as_deref())?;
  let action = piv_action(
    &args.action,
    &Approved {
      token: token.as_deref(),
      statement: statement.as_deref(),
      device_token: device_token.as_deref(),
      csr: csr.as_deref(),
      signature_base: signature_base.as_deref(),
      leaf: leaf.as_deref(),
    },
  )?;
  let nonce = keris_core::base64url::decode(&args.nonce)
    .ok()
    .and_then(|nonce| nonce.try_into().ok());
  let nonce = nonce.ok_or_else(|| CliError::Usage("--nonce: expected 32 bytes of base64url".to_owned()))?;
  let challenge = keris_core::piv::Challenge {
    nonce,
    issued_at: args.issued_at,
  };
  keys::approve(&args.key, &action, challenge)
}

#[cfg(test)]
mod piv_tests {
  use super::*;

  #[test]
  fn actions_match_the_enterprise_piv_vectors() {
    let vectors: Value = serde_json::from_str(include_str!("../../../vectors/enterprise-piv.json")).unwrap();
    let key = EcPublicJwk::from_json(vectors["jwk"].to_string().as_bytes()).unwrap();
    let nonce = keris_core::base64url::decode(vectors["nonce"].as_str().unwrap()).unwrap();
    let challenge = keris_core::piv::Challenge {
      nonce: nonce.try_into().unwrap(),
      issued_at: vectors["issued_at"].as_u64().unwrap(),
    };
    let given = Approved {
      token: None,
      statement: Some("statement"),
      device_token: Some("device"),
      csr: Some(b"csr"),
      signature_base: Some(b"request"),
      leaf: Some(b"leaf"),
    };
    let names = [
      ("enroll", None),
      ("renew", None),
      ("sudo", Some("sudo")),
      ("access", Some("access")),
    ];
    for ((name, token), case) in names.into_iter().zip(vectors["cases"].as_array().unwrap()) {
      let action = piv_action(name, &Approved { token, ..given }).unwrap();
      let expected = keris_core::base64url::decode(case["signing_input"].as_str().unwrap()).unwrap();
      assert_eq!(action.signing_input(challenge, &key), expected, "{name}");
    }
    let none = Approved {
      token: None,
      statement: None,
      device_token: None,
      csr: None,
      signature_base: None,
      leaf: None,
    };
    for name in ["enroll", "renew", "sudo", "access", "session"] {
      assert!(matches!(piv_action(name, &none), Err(CliError::Usage(_))), "{name}");
    }
    assert!(
      piv_action(
        "access",
        &Approved {
          token: Some("t"),
          signature_base: None,
          ..given
        }
      )
      .is_err()
    );
  }
}
