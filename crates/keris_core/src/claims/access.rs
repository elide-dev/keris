//! Access token claims (section "Access token"; RFC 9068).

use super::{
  ACCESS_TOKEN_MAX_LIFETIME, ClaimsError, LifetimeError, Subject, check_lifetime, check_scope, device_kid_confirmation,
  github_login, impl_claims, non_empty, subject,
};
use crate::header::JwsHeader;
use crate::json::{Object, ObjectWriter};
use crate::kid::{CompositeKeyId, KeyRole};
use crate::typ::TokenType;

/// The claims of an issuer-signed access token.
///
/// Serialized in the order `iss`, `sub`, `preferred_username`, `aud`, `client_id`, `iat`, `exp`,
/// `jti`, `scope`, `cnf`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccessTokenClaims {
  /// The issuer.
  pub iss: String,
  /// The GitHub account.
  pub sub: Subject,
  /// The GitHub login from the pin store, for display only.
  pub preferred_username: Option<String>,
  /// The resource server.
  pub aud: String,
  /// The OAuth client the token was issued to (RFC 9068 section 2.2): the `dk:` key identifier
  /// of the enrollment's device key (section "Access token"). It must equal [`Self::cnf_kid`];
  /// that equality is a verification step and is not enforced by this type.
  pub client_id: CompositeKeyId,
  /// Time of issue, in seconds since the epoch.
  pub iat: u64,
  /// Expiry, in seconds since the epoch.
  pub exp: u64,
  /// The token's unique identifier; the resource server accepts each once.
  pub jti: String,
  /// The granted scopes.
  pub scope: String,
  /// The device key the token is bound to, carried as `cnf.kid` (RFC 7800 section 3.4;
  /// section "Access token"): a `dk:` key identifier.
  pub cnf_kid: CompositeKeyId,
}

impl AccessTokenClaims {
  /// Checks `exp - iat` against [`ACCESS_TOKEN_MAX_LIFETIME`].
  ///
  /// # Errors
  ///
  /// As [`check_lifetime`].
  pub const fn check_lifetime(&self) -> Result<(), LifetimeError> {
    check_lifetime(self.iat, self.exp, ACCESS_TOKEN_MAX_LIFETIME)
  }

  fn from_object(object: &Object) -> Result<Self, ClaimsError> {
    Ok(Self {
      iss: object.str("iss")?.to_owned(),
      sub: subject(object, "sub")?,
      preferred_username: object.opt_str("preferred_username")?.map(str::to_owned),
      aud: object.str("aud")?.to_owned(),
      client_id: object.str("client_id")?.parse().map_err(|_| ClaimsError::Invalid)?,
      iat: object.uint("iat")?,
      exp: object.uint("exp")?,
      jti: object.str("jti")?.to_owned(),
      scope: object.str("scope")?.to_owned(),
      cnf_kid: device_kid_confirmation(object.object("cnf")?)?,
    })
  }

  fn validate(&self) -> Result<(), ClaimsError> {
    non_empty(&self.iss)?;
    if let Some(name) = &self.preferred_username {
      github_login(name)?;
    }
    non_empty(&self.aud)?;
    non_empty(&self.jti)?;
    check_scope(&self.scope)?;
    if self.cnf_kid.role() != KeyRole::Device || self.client_id.role() != KeyRole::Device {
      return Err(ClaimsError::Invalid);
    }
    Ok(())
  }

  fn writer(&self) -> ObjectWriter {
    ObjectWriter::new()
      .str("iss", &self.iss)
      .str("sub", &self.sub.to_string())
      .opt_str("preferred_username", self.preferred_username.as_deref())
      .str("aud", &self.aud)
      .str("client_id", &self.client_id.to_string())
      .uint("iat", self.iat)
      .uint("exp", self.exp)
      .str("jti", &self.jti)
      .str("scope", &self.scope)
      .object("cnf", ObjectWriter::new().str("kid", &self.cnf_kid.to_string()))
  }
}

impl_claims!(AccessTokenClaims, TokenType::AccessToken, JwsHeader);

#[cfg(test)]
mod tests {
  use super::*;
  use crate::claims::Claims;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const ACCESS: &str = r#"{"iss":"https://auth.elide.cloud","sub":"github:171284","preferred_username":"sgammon","aud":"https://admin.elide.cloud","client_id":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg","iat":1797019745,"exp":1797019805,"jti":"c8fdf63c9743a5e427f43152a9305818","scope":"admin:cache.purge","cnf":{"kid":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg"}}"#;

  #[test]
  fn specification_example_round_trips() {
    let claims = AccessTokenClaims::from_json(ACCESS.as_bytes()).unwrap();
    assert_eq!(claims.to_json().unwrap(), ACCESS);
    assert_eq!(claims.check_lifetime(), Ok(()));
  }

  #[test]
  fn rejections() {
    for (from, to, error) in [
      (r#""iss":"https://auth.elide.cloud","#, "", ClaimsError::Missing),
      (r#","scope":"admin:cache.purge""#, "", ClaimsError::Missing),
      (
        r#""client_id":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg","#,
        "",
        ClaimsError::Missing,
      ),
      (r#""client_id":"dk:"#, r#""client_id":"sk:"#, ClaimsError::Invalid),
      (
        r#""client_id":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg""#,
        r#""client_id":"elide-cli""#,
        ClaimsError::Invalid,
      ),
      (
        r#","cnf":{"kid":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg"}"#,
        "",
        ClaimsError::Missing,
      ),
      (r#""kid":"dk:"#, r#""kid":"sk:"#, ClaimsError::Invalid),
      // The `dk:` key ID under `jkt`, the RFC 9449 thumbprint member, is refused.
      (r#""cnf":{"kid":"#, r#""cnf":{"jkt":"#, ClaimsError::Invalid),
      (
        r#""cnf":{"kid":"#,
        r#""cnf":{"jkt":"s4EHiPy3sorcUBc8KQqDLgKEGjNWWcaHNguntrRUBq8","kid":"#,
        ClaimsError::Invalid,
      ),
      (
        r#""kid":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg""#,
        r#""kid":"s4EHiPy3sorcUBc8KQqDLgKEGjNWWcaHNguntrRUBq8""#,
        ClaimsError::Invalid,
      ),
      (
        "5Wg\"}",
        "5Wg\",\"x5t#S256\":\"SWUfF2F-tjzRC20k5rDRoD3RPZVWCUPgJRw2OBQ56zs\"}",
        ClaimsError::Invalid,
      ),
    ] {
      let json = ACCESS.replace(from, to);
      assert_ne!(json, ACCESS, "{from}");
      assert_eq!(AccessTokenClaims::from_json(json.as_bytes()), Err(error), "{from}");
    }
  }
}
