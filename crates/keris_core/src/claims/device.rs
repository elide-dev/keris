//! Device token claims (section "Device token", Claims).

use super::{
  ClaimsError, Confirmation, DEVICE_TOKEN_MAX_LIFETIME, LifetimeError, Subject, check_lifetime, github_login,
  impl_claims, non_empty, opt_confirmation, subject,
};
use crate::header::JwsHeader;
use crate::json::{Json, Object, ObjectWriter};
use crate::typ::TokenType;

/// The claims of a device token.
///
/// Serialized in the order `sub`, `preferred_username`, `aud`, `iat`, `exp`, `jti`, `cnf`,
/// `epy`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeviceClaims {
  /// The GitHub account; must equal the enrollment's.
  pub sub: Subject,
  /// The GitHub login, for display only.
  pub preferred_username: Option<String>,
  /// The exact origin of the target service.
  pub aud: String,
  /// Time of minting, in seconds since the epoch.
  pub iat: u64,
  /// Expiry, in seconds since the epoch.
  pub exp: u64,
  /// The token's unique identifier; gateways accept each once unless the token is bound by
  /// mTLS.
  pub jti: String,
  /// The mTLS binding, `x5t#S256`, if any. A device token cannot carry `jkt`.
  pub cnf: Option<Confirmation>,
  /// The encrypted payload, a compact JWE, if any. It is not parsed here: a server that does
  /// not implement the `epy` profile must ignore it. Parse it with
  /// [`crate::EncryptedPayload::parse`]. A non-string `epy` is ignored like an unknown claim.
  pub epy: Option<String>,
}

impl DeviceClaims {
  /// Checks `exp - iat` against [`DEVICE_TOKEN_MAX_LIFETIME`].
  ///
  /// # Errors
  ///
  /// As [`check_lifetime`].
  pub const fn check_lifetime(&self) -> Result<(), LifetimeError> {
    check_lifetime(self.iat, self.exp, DEVICE_TOKEN_MAX_LIFETIME)
  }

  fn from_object(object: &Object) -> Result<Self, ClaimsError> {
    let epy = match object.get("epy") {
      Some(Json::String(epy)) => Some(epy.clone()),
      _ => None,
    };
    Ok(Self {
      sub: subject(object, "sub")?,
      preferred_username: object.opt_str("preferred_username")?.map(str::to_owned),
      aud: object.str("aud")?.to_owned(),
      iat: object.uint("iat")?,
      exp: object.uint("exp")?,
      jti: object.str("jti")?.to_owned(),
      cnf: opt_confirmation(object)?,
      epy,
    })
  }

  fn validate(&self) -> Result<(), ClaimsError> {
    if let Some(name) = &self.preferred_username {
      github_login(name)?;
    }
    non_empty(&self.aud)?;
    non_empty(&self.jti)?;
    if matches!(self.cnf, Some(Confirmation::Jkt(_))) {
      return Err(ClaimsError::Invalid);
    }
    Ok(())
  }

  fn writer(&self) -> ObjectWriter {
    let mut w = ObjectWriter::new()
      .str("sub", &self.sub.to_string())
      .opt_str("preferred_username", self.preferred_username.as_deref())
      .str("aud", &self.aud)
      .uint("iat", self.iat)
      .uint("exp", self.exp)
      .str("jti", &self.jti);
    if let Some(cnf) = &self.cnf {
      w = w.object("cnf", cnf.writer());
    }
    w.opt_str("epy", self.epy.as_deref())
  }
}

impl_claims!(DeviceClaims, TokenType::Device, JwsHeader);

#[cfg(test)]
mod tests {
  use super::*;
  use crate::claims::Claims;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const PLAIN: &str = r#"{"sub":"github:171284","aud":"https://cache.elide.cloud","iat":1797019740,"exp":1797019800,"jti":"a8a8a9cc2cfc627e4e8f7ec94670e971"}"#;

  #[test]
  fn round_trips_with_optional_claims() {
    let claims = DeviceClaims::from_json(PLAIN.as_bytes()).unwrap();
    assert_eq!(claims.to_json().unwrap(), PLAIN);
    let full = r#"{"sub":"github:171284","preferred_username":"sgammon","aud":"https://cache.elide.cloud","iat":1797019740,"exp":1797019800,"jti":"a8a8a9cc2cfc627e4e8f7ec94670e971","cnf":{"x5t#S256":"SWUfF2F-tjzRC20k5rDRoD3RPZVWCUPgJRw2OBQ56zs"},"epy":"a.b..c."}"#;
    let claims = DeviceClaims::from_json(full.as_bytes()).unwrap();
    assert_eq!(claims.epy.as_deref(), Some("a.b..c."));
    assert_eq!(claims.to_json().unwrap(), full);
  }

  #[test]
  fn a_device_token_cannot_be_dpop_bound() {
    let jkt = PLAIN.replace('}', r#","cnf":{"jkt":"s4EHiPy3sorcUBc8KQqDLgKEGjNWWcaHNguntrRUBq8"}}"#);
    assert_eq!(DeviceClaims::from_json(jkt.as_bytes()), Err(ClaimsError::Invalid));
  }

  #[test]
  fn a_malformed_epy_is_ignored() {
    let numeric = PLAIN.replace('}', r#","epy":5}"#);
    assert_eq!(DeviceClaims::from_json(numeric.as_bytes()).unwrap().epy, None);
  }

  #[test]
  fn lifetime_limit() {
    let mut claims = DeviceClaims::from_json(PLAIN.as_bytes()).unwrap();
    assert_eq!(claims.check_lifetime(), Ok(()));
    claims.exp = claims.iat + 601;
    assert_eq!(claims.check_lifetime(), Err(LifetimeError::TooLong));
  }
}
