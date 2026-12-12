//! SSH token claims (section "SSH token"), plain or bound (section "Bound SSH token", section
//! "mTLS binding profile").

use super::{
  Confirmation, DPOP_BOUND_SSH_TOKEN_MAX_LIFETIME, LifetimeError, SSH_TOKEN_MAX_LIFETIME, Subject, check_lifetime,
  github_login, impl_claims, non_empty, opt_confirmation, subject,
};
use crate::header::JwsHeader;
use crate::json::{Object, ObjectWriter};
use crate::typ::TokenType;

/// The claims of an SSH token.
///
/// Serialized in the order `sub`, `preferred_username`, `aud`, `iat`, `exp`, `jti`, `cnf`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SshClaims {
  /// The GitHub account.
  pub sub: Subject,
  /// The GitHub login, which the server confirms resolves to `sub`.
  pub preferred_username: String,
  /// The exact origin of the target service.
  pub aud: String,
  /// Time of minting, in seconds since the epoch.
  pub iat: u64,
  /// Expiry, in seconds since the epoch.
  pub exp: u64,
  /// The token's unique identifier.
  pub jti: String,
  /// The binding, if any: `jkt` for DPoP (tier 2), `x5t#S256` for mTLS.
  pub cnf: Option<Confirmation>,
}

impl SshClaims {
  /// The longest lifetime this token may have: 86,400 seconds when bound by DPoP, else 600.
  #[must_use]
  pub const fn max_lifetime(&self) -> u64 {
    match self.cnf {
      Some(Confirmation::Jkt(_)) => DPOP_BOUND_SSH_TOKEN_MAX_LIFETIME,
      _ => SSH_TOKEN_MAX_LIFETIME,
    }
  }

  /// Checks `exp - iat` against [`SshClaims::max_lifetime`].
  ///
  /// # Errors
  ///
  /// As [`check_lifetime`].
  pub const fn check_lifetime(&self) -> Result<(), LifetimeError> {
    check_lifetime(self.iat, self.exp, self.max_lifetime())
  }

  fn from_object(object: &Object) -> Result<Self, super::ClaimsError> {
    Ok(Self {
      sub: subject(object, "sub")?,
      preferred_username: object.str("preferred_username")?.to_owned(),
      aud: object.str("aud")?.to_owned(),
      iat: object.uint("iat")?,
      exp: object.uint("exp")?,
      jti: object.str("jti")?.to_owned(),
      cnf: opt_confirmation(object)?,
    })
  }

  fn validate(&self) -> Result<(), super::ClaimsError> {
    github_login(&self.preferred_username)?;
    non_empty(&self.aud)?;
    non_empty(&self.jti)
  }

  fn writer(&self) -> ObjectWriter {
    let mut w = ObjectWriter::new()
      .str("sub", &self.sub.to_string())
      .str("preferred_username", &self.preferred_username)
      .str("aud", &self.aud)
      .uint("iat", self.iat)
      .uint("exp", self.exp)
      .str("jti", &self.jti);
    if let Some(cnf) = &self.cnf {
      w = w.object("cnf", cnf.writer());
    }
    w
  }
}

impl_claims!(SshClaims, TokenType::Ssh, JwsHeader);

#[cfg(test)]
mod tests {
  use super::*;
  use crate::claims::{Claims, ClaimsError};
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const PLAIN: &str = r#"{"sub":"github:171284","preferred_username":"sgammon","aud":"https://api.elide.cloud","iat":1797019740,"exp":1797020340,"jti":"f316e0cedf32cebf6aab4e2617d301aa"}"#;

  #[test]
  fn plain_and_bound_round_trip() {
    let claims = SshClaims::from_json(PLAIN.as_bytes()).unwrap();
    assert_eq!(claims.to_json().unwrap(), PLAIN);
    assert_eq!(claims.check_lifetime(), Ok(()));
    let bound = PLAIN.replace('}', r#","cnf":{"jkt":"s4EHiPy3sorcUBc8KQqDLgKEGjNWWcaHNguntrRUBq8"}}"#);
    let bound = SshClaims::from_json(bound.as_bytes()).unwrap();
    assert_eq!(bound.max_lifetime(), 86_400);
    let mtls = PLAIN.replace(
      '}',
      r#","cnf":{"x5t#S256":"SWUfF2F-tjzRC20k5rDRoD3RPZVWCUPgJRw2OBQ56zs"}}"#,
    );
    let mtls = SshClaims::from_json(mtls.as_bytes()).unwrap();
    assert_eq!(mtls.max_lifetime(), 600);
    assert_eq!(SshClaims::decode(&claims.encode().unwrap()), Ok(claims));
  }

  #[test]
  fn unknown_claims_are_ignored_and_not_written() {
    let extra = PLAIN.replace('}', r#","nbf":1,"epy":"x","x":[1,2],"roles":{"a":1}}"#);
    let claims = SshClaims::from_json(extra.as_bytes()).unwrap();
    assert_eq!(claims.to_json().unwrap(), PLAIN);
  }

  #[test]
  fn rejections() {
    for (from, to, error) in [
      (
        r#""aud":"https://api.elide.cloud""#,
        r#""aud":["https://api.elide.cloud"]"#,
        ClaimsError::Invalid,
      ),
      (
        r#""aud":"https://api.elide.cloud""#,
        r#""aud":"""#,
        ClaimsError::Invalid,
      ),
      (r#""aud":"https://api.elide.cloud","#, "", ClaimsError::Missing),
      (r#""preferred_username":"sgammon","#, "", ClaimsError::Missing),
      (r#""sub":"github:171284""#, r#""sub":"171284""#, ClaimsError::Invalid),
      (r#""iat":1797019740"#, r#""iat":1797019740.0"#, ClaimsError::Invalid),
      (r#""iat":1797019740"#, r#""iat":-1"#, ClaimsError::Invalid),
      (r#""iat":1797019740"#, r#""iat":"1797019740""#, ClaimsError::Invalid),
      (
        r#""jti":"f316e0cedf32cebf6aab4e2617d301aa""#,
        r#""jti":"""#,
        ClaimsError::Invalid,
      ),
      (
        r#""exp":1797020340"#,
        r#""exp":1797020340,"exp":1797020340"#,
        ClaimsError::Json,
      ),
      (
        r#""exp":1797020340"#,
        r#""exp":1797020340,"cnf":{}"#,
        ClaimsError::Invalid,
      ),
      (
        r#""exp":1797020340"#,
        r#""exp":1797020340,"cnf":"x""#,
        ClaimsError::Invalid,
      ),
    ] {
      let json = PLAIN.replace(from, to);
      assert_eq!(SshClaims::from_json(json.as_bytes()), Err(error), "{json}");
    }
    assert_eq!(SshClaims::decode("e30="), Err(ClaimsError::Encoding));
    assert_eq!(SshClaims::from_json(b"[]"), Err(ClaimsError::Json));
  }

  #[test]
  fn serialization_refuses_what_parsing_would_reject() {
    let mut claims = SshClaims::from_json(PLAIN.as_bytes()).unwrap();
    claims.aud.clear();
    assert_eq!(claims.to_json(), Err(ClaimsError::Invalid));
  }
}
