//! The token exchange request a client posts to the issuer's token endpoint (section "Token
//! exchange profile, Exchange", step 2).

use keris_core::claims::{SudoClaims, SudoRequest};
use keris_core::{Compact, decode_unverified};

use crate::MintError;

/// The `application/x-www-form-urlencoded` body of a token exchange request (RFC 8693 section
/// 2.1) for `sudo_token`, a finished exchange-form sudo token. Its `scope` and `resource`
/// parameters (RFC 8707) are the token's own `scope` and `resource` claims, so they cannot differ
/// from what the user approved: the issuer compares each byte for byte.
///
/// Parameters come in the order of the specification's example, `resource` last. Every byte but
/// the unreserved characters is percent-encoded, so the body reads back unchanged under any form
/// decoder.
///
/// # Errors
///
/// Returns [`MintError::ExchangeToken`] when `sudo_token` is not a well-formed sudo token in the
/// exchange form.
pub fn exchange_request_body(sudo_token: &str) -> Result<String, MintError> {
  let compact = Compact::split(sudo_token).map_err(|_| MintError::ExchangeToken)?;
  let decoded = decode_unverified::<SudoClaims>(&compact).map_err(|_| MintError::ExchangeToken)?;
  let SudoRequest::Exchange { scope, resource } = &decoded.claims().request else {
    return Err(MintError::ExchangeToken);
  };
  let params = [
    ("grant_type", keris_core::TOKEN_EXCHANGE_GRANT_TYPE),
    ("subject_token", sudo_token),
    ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
    ("scope", scope.as_str()),
    ("resource", resource.as_str()),
  ];
  let mut body = String::with_capacity(sudo_token.len().saturating_add(256));
  for (name, value) in params {
    if !body.is_empty() {
      body.push('&');
    }
    body.push_str(name);
    body.push('=');
    for byte in value.bytes() {
      if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
        body.push(char::from(byte));
      } else {
        body.push_str(&format!("%{byte:02X}"));
      }
    }
  }
  Ok(body)
}
