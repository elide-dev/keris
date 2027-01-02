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

/// Verify a reusable enterprise device token against a live, trusted enrollment.
/// The caller must validate the TLS client chain and supply the actual peer DER,
/// trusted account, pin, expiration and platform policy. Never pass revoked pins.
///
/// # Errors
///
/// Rejects single-use tokens, mismatched keys, expired pins and invalid signatures.
#[wasm_bindgen(js_name = verifyDeviceMtls)]
#[allow(clippy::too_many_arguments)]
pub fn verify_device_mtls(
  token: &str,
  audience: &str,
  now: u64,
  subject: &str,
  pinned_key: &str,
  expires_at: u64,
  platform: &str,
  peer_der: &[u8],
) -> Result<String, JsError> {
  use keris_core::{CompositePublicKey, Curve};
  use keris_verifier::{ClientCertificate, DeviceToken, PinnedKey};

  let invalid = || JsError::new("invalid enterprise device identity");
  let key = CompositePublicKey::from_json(pinned_key.as_bytes()).map_err(|_| invalid())?;
  match (platform, key.ec().crv()) {
    ("piv" | "tpm2", Curve::P384) | ("apple-secure-enclave", Curve::P256) => {}
    _ => return Err(invalid()),
  }
  let pin = PinnedKey {
    key: &key,
    sub: subject.parse().map_err(|_| invalid())?,
    expires_at,
    revoked: false,
  };
  let peer = ClientCertificate::from_der(peer_der).map_err(|_| invalid())?;
  let context = Context::new(now, audience).with_client_certificate(&peer);
  let verified = DeviceToken::parse(token)
    .and_then(|parsed| parsed.verify(&pin, &context))
    .map_err(|_| invalid())?
    .into_reusable()
    .map_err(|_| invalid())?;
  Ok(verified.claims().sub.to_string())
}
