//! Sudo token claims: the direct form (section "Sudo token, direct form") and the exchange form
//! (section "Sudo token for the exchange").

use super::{
  ClaimsError, Confirmation, LifetimeError, SUDO_TOKEN_MAX_LIFETIME, Subject, check_htm, check_htu, check_lifetime,
  check_scope, impl_claims, non_empty, opt_confirmation, subject,
};
use crate::digest::ContentDigest;
use crate::header::JwsHeader;
use crate::json::{Object, ObjectWriter};
use crate::origin::is_https_origin;
use crate::typ::TokenType;

/// What a sudo token authorizes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SudoRequest {
  /// The direct form: exactly one HTTP request.
  Direct {
    /// The request method.
    htm: String,
    /// The request URI, without query or fragment.
    htu: String,
    /// The `Content-Digest` of the request body, when it has one.
    content_digest: Option<ContentDigest>,
  },
  /// The exchange form: the scopes requested from the issuer, for one resource server.
  Exchange {
    /// Space-separated scopes.
    scope: String,
    /// The resource server the access token is for: its serialized HTTPS origin, which the
    /// exchange request's `resource` parameter must equal byte for byte.
    resource: String,
  },
}

/// The claims of a sudo token.
///
/// Serialized in the order `sub`, `aud`, `iat`, `exp`, `jti`, then `htm`, `htu`,
/// `content_digest` for the direct form or `scope`, `resource` for the exchange form, then `cnf`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SudoClaims {
  /// The GitHub account; must equal the enrollment's.
  pub sub: Subject,
  /// The privileged service's origin, or the issuer's token endpoint for an exchange.
  pub aud: String,
  /// Time of minting, in seconds since the epoch.
  pub iat: u64,
  /// Expiry, in seconds since the epoch.
  pub exp: u64,
  /// The token's unique identifier; the server accepts each once.
  pub jti: String,
  /// The request or scopes the token authorizes.
  pub request: SudoRequest,
  /// The mTLS binding, `x5t#S256`, if any. A sudo token cannot carry `jkt`.
  pub cnf: Option<Confirmation>,
}

impl SudoClaims {
  /// Checks `exp - iat` against [`SUDO_TOKEN_MAX_LIFETIME`].
  ///
  /// # Errors
  ///
  /// As [`check_lifetime`].
  pub const fn check_lifetime(&self) -> Result<(), LifetimeError> {
    check_lifetime(self.iat, self.exp, SUDO_TOKEN_MAX_LIFETIME)
  }

  fn from_object(object: &Object) -> Result<Self, ClaimsError> {
    let direct = ["htm", "htu", "content_digest"]
      .iter()
      .any(|name| object.contains(name));
    let exchange = object.contains("scope") || object.contains("resource");
    let request = match (direct, exchange) {
      (true, false) => SudoRequest::Direct {
        htm: object.str("htm")?.to_owned(),
        htu: object.str("htu")?.to_owned(),
        content_digest: object
          .opt_str("content_digest")?
          .map(str::parse)
          .transpose()
          .map_err(|_| ClaimsError::Invalid)?,
      },
      (false, true) => SudoRequest::Exchange {
        scope: object.str("scope")?.to_owned(),
        resource: object.str("resource")?.to_owned(),
      },
      // Neither form, or both at once.
      (false, false) => return Err(ClaimsError::Missing),
      (true, true) => return Err(ClaimsError::Invalid),
    };
    Ok(Self {
      sub: subject(object, "sub")?,
      aud: object.str("aud")?.to_owned(),
      iat: object.uint("iat")?,
      exp: object.uint("exp")?,
      jti: object.str("jti")?.to_owned(),
      request,
      cnf: opt_confirmation(object)?,
    })
  }

  fn validate(&self) -> Result<(), ClaimsError> {
    non_empty(&self.aud)?;
    non_empty(&self.jti)?;
    match &self.request {
      SudoRequest::Direct { htm, htu, .. } => {
        check_htm(htm)?;
        check_htu(htu)?;
      }
      SudoRequest::Exchange { scope, resource } => {
        check_scope(scope)?;
        if !is_https_origin(resource) {
          return Err(ClaimsError::Invalid);
        }
      }
    }
    if matches!(self.cnf, Some(Confirmation::Jkt(_))) {
      return Err(ClaimsError::Invalid);
    }
    Ok(())
  }

  fn writer(&self) -> ObjectWriter {
    let mut w = ObjectWriter::new()
      .str("sub", &self.sub.to_string())
      .str("aud", &self.aud)
      .uint("iat", self.iat)
      .uint("exp", self.exp)
      .str("jti", &self.jti);
    w = match &self.request {
      SudoRequest::Direct {
        htm,
        htu,
        content_digest,
      } => w
        .str("htm", htm)
        .str("htu", htu)
        .opt_str("content_digest", content_digest.map(|d| d.to_string()).as_deref()),
      SudoRequest::Exchange { scope, resource } => w.str("scope", scope).str("resource", resource),
    };
    if let Some(cnf) = &self.cnf {
      w = w.object("cnf", cnf.writer());
    }
    w
  }
}

impl_claims!(SudoClaims, TokenType::Sudo, JwsHeader);

#[cfg(test)]
mod tests {
  use super::*;
  use crate::claims::Claims;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const DIRECT: &str = r#"{"sub":"github:171284","aud":"https://admin.elide.cloud","iat":1797019740,"exp":1797019800,"jti":"e78b7901d00e1d34529b4b6e74ce4f17","htm":"POST","htu":"https://admin.elide.cloud/v1/cache/purge","content_digest":"sha-512=:fcSxdCGgB90A9t9CxcF5+qzjV1+/NppAd+xVFgRE921Pu9IBZhBreN6FLjoG5UrCbbzW3V//b+c9zJyVkqHrsA==:"}"#;
  const EXCHANGE: &str = r#"{"sub":"github:171284","aud":"https://auth.elide.cloud/token","iat":1797019740,"exp":1797019800,"jti":"8028b6b49edc2c194aa48a6aff48ca14","scope":"admin:cache.purge","resource":"https://admin.elide.cloud"}"#;

  #[test]
  fn both_forms_round_trip() {
    let direct = SudoClaims::from_json(DIRECT.as_bytes()).unwrap();
    assert!(matches!(
      direct.request,
      SudoRequest::Direct {
        content_digest: Some(_),
        ..
      }
    ));
    assert_eq!(direct.to_json().unwrap(), DIRECT);
    assert_eq!(direct.check_lifetime(), Ok(()));
    let exchange = SudoClaims::from_json(EXCHANGE.as_bytes()).unwrap();
    assert!(matches!(exchange.request, SudoRequest::Exchange { .. }));
    assert_eq!(exchange.to_json().unwrap(), EXCHANGE);
    let bodyless = DIRECT.split(r#","content_digest""#).next().unwrap().to_owned() + "}";
    let bodyless = SudoClaims::from_json(bodyless.as_bytes()).unwrap();
    assert!(matches!(
      bodyless.request,
      SudoRequest::Direct {
        content_digest: None,
        ..
      }
    ));
  }

  #[test]
  fn rejections() {
    for (json, error) in [
      (DIRECT.replace(r#""exp""#, r#""scope":"a","exp""#), ClaimsError::Invalid),
      (
        EXCHANGE.replace(r#""exp""#, r#""htm":"GET","exp""#),
        ClaimsError::Invalid,
      ),
      (
        EXCHANGE.replace(r#","scope":"admin:cache.purge""#, ""),
        ClaimsError::Missing,
      ),
      // The exchange form needs `resource`, as a serialized HTTPS origin; the direct form, bound
      // to one request by `htm` and `htu`, must not carry it.
      (
        EXCHANGE.replace(r#","resource":"https://admin.elide.cloud""#, ""),
        ClaimsError::Missing,
      ),
      (
        EXCHANGE.replace("https://admin.elide.cloud", "https://admin.elide.cloud/"),
        ClaimsError::Invalid,
      ),
      (
        EXCHANGE.replace("https://admin.elide.cloud", "http://admin.elide.cloud"),
        ClaimsError::Invalid,
      ),
      (
        DIRECT.replace(r#""exp""#, r#""resource":"https://admin.elide.cloud","exp""#),
        ClaimsError::Invalid,
      ),
      (DIRECT.replace(r#""htm":"POST","#, ""), ClaimsError::Missing),
      (DIRECT.replace("purge", "purge?force=1"), ClaimsError::Invalid),
      (DIRECT.replace(r#""POST""#, r#""PO ST""#), ClaimsError::Invalid),
      (DIRECT.replace("sha-512=:", "sha-256=:"), ClaimsError::Invalid),
      (EXCHANGE.replace("admin:cache.purge", ""), ClaimsError::Invalid),
      (
        DIRECT.replace('}', r#","cnf":{"jkt":"s4EHiPy3sorcUBc8KQqDLgKEGjNWWcaHNguntrRUBq8"}}"#),
        ClaimsError::Invalid,
      ),
    ] {
      assert_eq!(SudoClaims::from_json(json.as_bytes()), Err(error), "{json}");
    }
    let mtls = DIRECT.replace(
      '}',
      r#","cnf":{"x5t#S256":"SWUfF2F-tjzRC20k5rDRoD3RPZVWCUPgJRw2OBQ56zs"}}"#,
    );
    let mtls = SudoClaims::from_json(mtls.as_bytes()).unwrap();
    assert!(mtls.cnf.is_some());
  }
}
