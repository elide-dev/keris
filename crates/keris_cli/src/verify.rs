//! `keris verify`: a token checked as a resource server or the issuer would check it.

use std::path::Path;

use keris_core::{Claims, TokenType, base64url};
use keris_verifier::{
  AccessToken, Context, DeviceToken, DpopProof, EnrollmentStatement, GitHubAccount, HttpRequest, PskEntry,
  SealedPayload, ServerDecryptionKey, SignedRequest, SshAccount, SshToken, SudoToken, Unconsumed, Verified,
  VerifyError,
};
use serde_json::{Value, json};

use crate::Verify;
use crate::error::{CliError, CliResult};
use crate::files;
use crate::inputs::{self, Account, Pin};
use crate::jti_store::JtiStore;
use crate::keys;

/// Runs `keris verify`.
pub(crate) fn run(args: &Verify) -> CliResult {
  let token = files::arg_or_stdin(args.token.clone(), "token")?;
  let now = inputs::now(args.now)?;
  let typ = token_type(&token)?;
  if typ != TokenType::Enrollment {
    keris_verifier::classify(&args.scheme, &token).map_err(CliError::rejected)?;
  }
  let certificate = args
    .client_cert
    .as_deref()
    .map(inputs::client_certificate)
    .transpose()?;
  let mut context = Context::new(now, &args.aud);
  if let Some((_, certificate)) = &certificate {
    context = context.with_client_certificate(certificate);
  }
  let mut store = args.jti_store.as_deref().map(JtiStore::open).transpose()?;
  let replay = Replay {
    store: store.as_mut(),
    now,
  };

  let (header, claims) = inputs::token_parts(&token)?;
  let mut output = json!({ "valid": true, "typ": typ.to_string(), "header": header, "claims": claims });
  match typ {
    TokenType::Ssh => verify_ssh(args, &token, &context, replay, &mut output)?,
    TokenType::Enrollment => verify_enrollment(args, &token, &context, replay, &mut output)?,
    TokenType::Device => verify_device(args, &token, &context, replay, &mut output)?,
    TokenType::Sudo => verify_sudo(args, &token, &context, replay, &mut output)?,
    TokenType::AccessToken => verify_access_token(args, &token, &context, replay, &mut output)?,
    _ => return Err(CliError::rejected(VerifyError::TypeMismatch)),
  }
  if args.jti_store.is_none() && output.get("replay").is_some_and(|replay| !replay.is_null()) {
    files::warn("jti not recorded: pass --jti-store to refuse a replay");
  }
  files::print_json(&output)
}

/// The `typ` in the token's header, without verifying anything.
fn token_type(token: &str) -> CliResult<TokenType> {
  let malformed = || CliError::rejected(VerifyError::Malformed);
  let header = token.split('.').next().ok_or_else(malformed)?;
  let json = base64url::decode(header).map_err(|_| malformed())?;
  let value: Value = serde_json::from_slice(&json).map_err(|_| malformed())?;
  value
    .get("typ")
    .and_then(Value::as_str)
    .and_then(|typ| typ.parse().ok())
    .ok_or_else(|| CliError::rejected(VerifyError::TypeMismatch))
}

/// Where single-use `jti` values are recorded, if anywhere.
struct Replay<'s, 'p> {
  store: Option<&'s mut JtiStore<'p>>,
  now: u64,
}

impl Replay<'_, '_> {
  /// Records each key; whether each was fresh. Without a store nothing is recorded and every key
  /// counts as fresh.
  fn record(&mut self, keys: &[(TokenType, &str, u64)]) -> CliResult<Vec<bool>> {
    match self.store.as_deref_mut() {
      Some(store) => store.insert_all(self.now, keys),
      None => Ok(vec![true; keys.len()]),
    }
  }

  /// Finishes a single-use token.
  fn consume<C: Claims>(&mut self, unconsumed: Unconsumed<C>) -> CliResult<(Verified<C>, Value)> {
    let key = unconsumed.replay_key();
    let (typ, jti, until) = (key.typ, key.jti.to_owned(), key.record_until);
    let fresh = self.record(&[(typ, &jti, until)])?.first() == Some(&true);
    let described = self.describe(typ, &jti, until);
    let verified = unconsumed.consumed(fresh).map_err(CliError::rejected)?;
    Ok((verified, described))
  }

  fn describe(&self, typ: TokenType, jti: &str, until: u64) -> Value {
    json!({ "typ": typ.to_string(), "jti": jti, "until": until, "recorded": self.store.is_some() })
  }
}

fn required<'a, T: ?Sized>(value: Option<&'a T>, flag: &str, what: &str) -> CliResult<&'a T> {
  value.ok_or_else(|| CliError::Usage(format!("{what} needs {flag}")))
}

fn verify_ssh(
  args: &Verify,
  token: &str,
  context: &Context<'_>,
  mut replay: Replay<'_, '_>,
  output: &mut Value,
) -> CliResult {
  let account = Account::read(required(args.account.as_deref(), "--account", "an SSH token")?)?;
  let ssh_account = SshAccount {
    sub: account.sub,
    login: &account.login,
    keys: &account.keys,
  };
  let parsed = SshToken::parse(token).map_err(CliError::rejected)?;
  if args.scheme.eq_ignore_ascii_case("dpop") {
    let proof_text = files::read_text(required(args.dpop.as_deref(), "--dpop", "the DPoP scheme")?)?;
    let proof = DpopProof::parse(&[proof_text.as_str()]).map_err(CliError::rejected)?;
    let body = read_body(args.body.as_deref())?;
    let request = HttpRequest {
      method: required(args.method.as_deref(), "--method", "the DPoP scheme")?,
      target_uri: required(args.uri.as_deref(), "--uri", "the DPoP scheme")?,
      content_digest: None,
      body: body.as_deref(),
    };
    let nonces: Vec<&str> = args.dpop_nonce.iter().map(String::as_str).collect();
    let verified = parsed
      .verify_dpop(&ssh_account, context, &proof, &request, &nonces)
      .map_err(CliError::rejected)?;
    // Recording the proof's jti is recommended, not required (section "DPoP binding profile").
    let key = verified.proof_replay_key();
    let (typ, jti, until) = (key.typ, key.jti.to_owned(), key.record_until);
    let fresh = replay.record(&[(typ, &jti, until)])?.first() == Some(&true);
    output["replay"] = replay.describe(typ, &jti, until);
    verified.proof_consumed(fresh).map_err(CliError::rejected)?;
  } else {
    parsed.verify(&ssh_account, context).map_err(CliError::rejected)?;
    // SSH tokens may be presented again until they expire: there is nothing to record.
    output["replay"] = Value::Null;
  }
  Ok(())
}

fn verify_enrollment(
  args: &Verify,
  token: &str,
  context: &Context<'_>,
  mut replay: Replay<'_, '_>,
  output: &mut Value,
) -> CliResult {
  let account = Account::read(required(
    args.account.as_deref(),
    "--account",
    "an enrollment statement",
  )?)?;
  let statement = EnrollmentStatement::parse(token).map_err(CliError::rejected)?;
  let pin = args.pin.as_deref().map(Pin::read).transpose()?;
  let unconsumed = match &pin {
    None => statement.verify_ssh(
      &SshAccount {
        sub: account.sub,
        login: &account.login,
        keys: &account.keys,
      },
      context,
    ),
    Some(pin) => statement.verify_renewal(
      &pin.device_pin(),
      &GitHubAccount {
        sub: account.sub,
        login: &account.login,
      },
      context,
    ),
  }
  .map_err(CliError::rejected)?;
  let possession = args
    .device_token
    .as_deref()
    .map(|path| {
      let device_token = files::read_text(path)?;
      unconsumed
        .verify_possession(&device_token, context)
        .map_err(CliError::rejected)
    })
    .transpose()?;
  let (verified, described) = replay.consume(unconsumed)?;
  output["replay"] = described;
  drop(verified);
  match possession {
    Some(possession) => {
      let (_, described) = replay.consume(possession)?;
      output["possession"] = json!({ "valid": true, "replay": described });
    }
    None => files::warn("the possession proof was not checked: pass --device-token"),
  }
  Ok(())
}

fn verify_device(
  args: &Verify,
  token: &str,
  context: &Context<'_>,
  mut replay: Replay<'_, '_>,
  output: &mut Value,
) -> CliResult {
  let pin = Pin::read(required(args.pin.as_deref(), "--pin", "a device token")?)?;
  let unconsumed = DeviceToken::parse(token)
    .and_then(|token| token.verify(&pin.device_pin(), context))
    .map_err(CliError::rejected)?;
  let verified = match unconsumed.into_reusable() {
    // Bound to this connection's certificate: the client may present it again.
    Ok(verified) => {
      output["replay"] = Value::Null;
      output["reusable"] = Value::Bool(true);
      verified
    }
    Err(unconsumed) => {
      let (verified, described) = replay.consume(unconsumed)?;
      output["replay"] = described;
      verified
    }
  };
  if let (Some(epy), Some(key_path)) = (verified.claims().epy.as_deref(), args.epy_key.as_deref()) {
    output["epy"] = open_epy(epy, &verified, key_path, &pin)?;
  }
  Ok(())
}

fn open_epy(
  epy: &str,
  verified: &Verified<keris_core::claims::DeviceClaims>,
  key_path: &Path,
  pin: &Pin,
) -> CliResult<Value> {
  let key = keys::encryption_key(key_path)?;
  let server = ServerDecryptionKey::new(key.kid, key.d.as_slice()).map_err(CliError::rejected)?;
  let secret = pin
    .secret
    .as_ref()
    .ok_or_else(|| CliError::Rejected("rejected: the enrollment has no device secret".to_owned()))?;
  let outer = verified
    .outer_token()
    .ok_or_else(|| CliError::rejected(VerifyError::UnknownKey))?;
  let sealed = SealedPayload::parse(epy).map_err(CliError::rejected)?;
  if pin.psk_id.as_deref() != Some(sealed.psk_id()) {
    return Err(CliError::rejected(VerifyError::UnknownKey));
  }
  let plaintext = sealed
    .open(
      outer,
      &server,
      PskEntry {
        secret,
        enrollment_kid: &pin.dk,
      },
    )
    .map_err(CliError::rejected)?;
  serde_json::from_str(&plaintext).map_err(|error| CliError::input("epy claims", error))
}

fn verify_sudo(
  args: &Verify,
  token: &str,
  context: &Context<'_>,
  mut replay: Replay<'_, '_>,
  output: &mut Value,
) -> CliResult {
  let pin = Pin::read(required(args.pin.as_deref(), "--pin", "a sudo token")?)?;
  let body = read_body(args.body.as_deref())?;
  let headers = inputs::headers(&args.header)?;
  let content_digest = headers
    .iter()
    .find(|(name, _)| name == "content-digest")
    .map(|(_, value)| value.as_str());
  let request = HttpRequest {
    method: required(args.method.as_deref(), "--method", "a sudo token")?,
    target_uri: required(args.uri.as_deref(), "--uri", "a sudo token")?,
    content_digest,
    body: body.as_deref(),
  };
  let unconsumed = SudoToken::parse(token)
    .and_then(|token| token.verify(&pin.sudo_pin(), context, &request))
    .map_err(CliError::rejected)?;
  let (_, described) = replay.consume(unconsumed)?;
  output["replay"] = described;
  Ok(())
}

fn verify_access_token(
  args: &Verify,
  token: &str,
  context: &Context<'_>,
  mut replay: Replay<'_, '_>,
  output: &mut Value,
) -> CliResult {
  let what = "an access token";
  let key_set = inputs::verified_key_set(
    required(args.key_set.as_deref(), "--key-set", what)?,
    &args.root,
    context.now(),
  )?;
  let issuer = required(args.issuer.as_deref(), "--issuer", what)?;
  let pin = Pin::read(required(args.pin.as_deref(), "--pin", what)?)?;
  let body = read_body(args.body.as_deref())?;
  let mut headers = inputs::headers(&args.header)?;
  // The token is the Authorization field; it need not be repeated on the command line.
  if !headers.iter().any(|(name, _)| name == "authorization") {
    headers.push(("authorization".to_owned(), format!("Bearer {token}")));
  }
  let header_refs: Vec<(&str, &str)> = headers
    .iter()
    .map(|(name, value)| (name.as_str(), value.as_str()))
    .collect();
  let request = SignedRequest {
    method: required(args.method.as_deref(), "--method", what)?,
    target_uri: required(args.uri.as_deref(), "--uri", what)?,
    headers: &header_refs,
    body: body.as_deref(),
  };
  let unconsumed = AccessToken::parse(token)
    .and_then(|parsed| parsed.verify(&key_set, issuer, context))
    .and_then(|issued| issued.verify_request(&pin.device_pin(), &request, context, args.nonce.as_deref()))
    .map_err(CliError::rejected)?;
  let (_, described) = replay.consume(unconsumed)?;
  output["replay"] = described;
  Ok(())
}

fn read_body(path: Option<&Path>) -> CliResult<Option<Vec<u8>>> {
  path.map(files::read_bytes).transpose()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_type_comes_from_the_header() {
    let token = |header: &str| format!("{}.e30.c2ln", base64url::encode(header.as_bytes()));
    assert_eq!(
      token_type(&token(r#"{"typ":"at+jwt"}"#)).unwrap(),
      TokenType::AccessToken
    );
    assert!(matches!(
      token_type(&token(r#"{"typ":"jwt"}"#)),
      Err(CliError::Rejected(_))
    ));
    assert!(matches!(token_type("@.@.@"), Err(CliError::Rejected(_))));
  }
}
