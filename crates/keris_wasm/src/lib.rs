//! JavaScript entry points for Keris. The host supplies trusted account data and time.
#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

use keris_verifier::{Context, SshAccount, SshToken};
use wasm_bindgen::prelude::*;

/// Classify a compact token by its authorization scheme and header.
///
/// # Errors
///
/// Throws if the token is malformed or unsuitable for the scheme. Classification does not verify a signature.
#[wasm_bindgen(js_name = classifyToken)]
pub fn classify_token(scheme: &str, token: &str) -> Result<String, JsError> {
  keris_verifier::classify(scheme, token)
    .map(|typ| typ.to_string())
    .map_err(|_| JsError::new("invalid token"))
}

/// Verify a plain SSH bearer token and return its authenticated subject.
/// Supply the expected audience, Unix time in seconds, and account identity and SSH keys from a trusted lookup.
///
/// # Errors
///
/// Throws when the token, account, keys, audience, lifetime or signature fails verification.
#[wasm_bindgen(js_name = verifySshBearer)]
pub fn verify_ssh_bearer(
  token: &str,
  audience: &str,
  now: u64,
  subject: &str,
  login: &str,
  authorized_keys: Vec<String>,
) -> Result<String, JsError> {
  let invalid = || JsError::new("invalid SSH bearer token or account");
  let sub = subject.parse().map_err(|_| invalid())?;
  let keys = authorized_keys
    .iter()
    .map(|key| key.parse())
    .collect::<Result<Vec<_>, _>>()
    .map_err(|_| invalid())?;
  let account = SshAccount {
    sub,
    login,
    keys: &keys,
  };
  let verified = SshToken::parse(token)
    .and_then(|parsed| parsed.verify(&account, &Context::new(now, audience)))
    .map_err(|_| invalid())?;
  Ok(verified.claims().sub.to_string())
}
