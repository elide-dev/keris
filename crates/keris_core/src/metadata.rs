//! OAuth authorization server metadata (RFC 8414) as the issuer publishes it (section "Server key
//! publication profile, Discovery"): the one fixed entry point from which clients and servers
//! discover every other location.

use crate::json::{self, Json, ObjectWriter};
use crate::origin::is_https_origin;

/// Where the metadata is served, under the issuer's origin (RFC 8414 section 3).
pub const METADATA_PATH: &str = "/.well-known/oauth-authorization-server";

/// The token exchange grant type (RFC 8693 section 2.1), which `grant_types_supported` must list.
pub const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// The largest metadata document accepted. The members this profile defines take a few hundred
/// bytes; the margin is for members other deployments add.
pub const MAX_METADATA_BYTES: usize = 16 * 1024;

/// The longest URL accepted in a member.
const MAX_URL_LEN: usize = 2048;

/// Why metadata was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MetadataError {
  /// The document exceeds [`MAX_METADATA_BYTES`].
  #[error("metadata exceeds the size limit")]
  TooLarge,
  /// Not a JSON object, a required member missing or of the wrong type, a URL that is not an
  /// HTTPS URL, or no token exchange grant.
  #[error("malformed metadata")]
  Malformed,
  /// `issuer` is not the issuer the metadata was fetched for (RFC 8414 section 3.3).
  #[error("metadata names another issuer")]
  Issuer,
}

/// The issuer's metadata: its identifier and the locations this profile needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerMetadata {
  issuer: String,
  token_endpoint: String,
  jwks_uri: String,
  signed_jwks_uri: String,
  enrollment_endpoint: String,
}

impl ServerMetadata {
  /// The metadata for `issuer`, an HTTPS origin such as `https://auth.elide.cloud` (it is compared
  /// byte for byte with `iss`), and its four locations, each an HTTPS URL with no fragment.
  ///
  /// # Errors
  ///
  /// Returns [`MetadataError::Malformed`] when `issuer` is not a serialized HTTPS origin or a
  /// location is not an HTTPS URL.
  pub fn new(
    issuer: &str,
    token_endpoint: &str,
    jwks_uri: &str,
    signed_jwks_uri: &str,
    enrollment_endpoint: &str,
  ) -> Result<Self, MetadataError> {
    let urls = [token_endpoint, jwks_uri, signed_jwks_uri, enrollment_endpoint];
    if !is_https_origin(issuer) || !urls.iter().all(|url| is_https_url(url)) {
      return Err(MetadataError::Malformed);
    }
    Ok(Self {
      issuer: issuer.to_owned(),
      token_endpoint: token_endpoint.to_owned(),
      jwks_uri: jwks_uri.to_owned(),
      signed_jwks_uri: signed_jwks_uri.to_owned(),
      enrollment_endpoint: enrollment_endpoint.to_owned(),
    })
  }

  /// Reads metadata fetched from `issuer`'s [`METADATA_PATH`]: within [`MAX_METADATA_BYTES`], a
  /// JSON object with unique member names, `issuer` equal to `issuer` byte for byte, the four
  /// locations as HTTPS URLs, and `grant_types_supported` listing the token exchange grant.
  /// Members this profile does not use are ignored (RFC 8414 section 3.2).
  ///
  /// # Errors
  ///
  /// Returns [`MetadataError::TooLarge`], [`MetadataError::Issuer`] for metadata of another
  /// issuer, and [`MetadataError::Malformed`] for anything else.
  pub fn from_json(json: &[u8], issuer: &str) -> Result<Self, MetadataError> {
    if json.len() > MAX_METADATA_BYTES {
      return Err(MetadataError::TooLarge);
    }
    let object = json::parse_object(json).map_err(|_| MetadataError::Malformed)?;
    let member = |name| object.str(name).map_err(|_| MetadataError::Malformed);
    if member("issuer")?.as_bytes() != issuer.as_bytes() {
      return Err(MetadataError::Issuer);
    }
    let grants = object
      .array("grant_types_supported")
      .map_err(|_| MetadataError::Malformed)?;
    let mut exchange = false;
    for grant in grants {
      let Json::String(grant) = grant else {
        return Err(MetadataError::Malformed);
      };
      exchange |= grant == TOKEN_EXCHANGE_GRANT_TYPE;
    }
    if !exchange {
      return Err(MetadataError::Malformed);
    }
    Self::new(
      issuer,
      member("token_endpoint")?,
      member("jwks_uri")?,
      member("signed_jwks_uri")?,
      member("enrollment_endpoint")?,
    )
  }

  /// The metadata document, compactly, members in this order: `issuer`, `token_endpoint`,
  /// `jwks_uri`, `signed_jwks_uri`, `enrollment_endpoint`, `grant_types_supported` (the token
  /// exchange grant alone), `response_types_supported` (empty: the issuer has no authorization
  /// endpoint, but RFC 8414 requires the member), and `token_endpoint_auth_methods_supported`
  /// (`none`: the sudo token is the credential, and the RFC 8414 default would claim client
  /// secrets).
  #[must_use]
  pub fn to_json(&self) -> String {
    ObjectWriter::new()
      .str("issuer", &self.issuer)
      .str("token_endpoint", &self.token_endpoint)
      .str("jwks_uri", &self.jwks_uri)
      .str("signed_jwks_uri", &self.signed_jwks_uri)
      .str("enrollment_endpoint", &self.enrollment_endpoint)
      .strs("grant_types_supported", [TOKEN_EXCHANGE_GRANT_TYPE])
      .strs("response_types_supported", [])
      .strs("token_endpoint_auth_methods_supported", ["none"])
      .finish()
  }

  /// The issuer identifier.
  #[must_use]
  pub fn issuer(&self) -> &str {
    &self.issuer
  }

  /// The token endpoint, for the exchange.
  #[must_use]
  pub fn token_endpoint(&self) -> &str {
    &self.token_endpoint
  }

  /// The plain JWK Set, for tooling: never trusted alone.
  #[must_use]
  pub fn jwks_uri(&self) -> &str {
    &self.jwks_uri
  }

  /// The signed key set.
  #[must_use]
  pub fn signed_jwks_uri(&self) -> &str {
    &self.signed_jwks_uri
  }

  /// The enrollment endpoint, an Elide extension.
  #[must_use]
  pub fn enrollment_endpoint(&self) -> &str {
    &self.enrollment_endpoint
  }
}

/// An HTTPS URL as a location in the metadata: a serialized HTTPS origin, then an absolute path
/// and an optional query of visible ASCII, with no fragment.
fn is_https_url(url: &str) -> bool {
  let Some(rest) = url.strip_prefix("https://") else {
    return false;
  };
  let Some((authority, path)) = rest.split_once('/') else {
    return false;
  };
  url.len() <= MAX_URL_LEN
    && is_https_origin(&format!("https://{authority}"))
    && path.bytes().all(|b| {
      b.is_ascii_graphic() && !matches!(b, b'#' | b'"' | b'\\' | b'<' | b'>' | b'`' | b'{' | b'}' | b'|' | b'^')
    })
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const ISSUER: &str = "https://auth.elide.cloud";

  fn metadata() -> ServerMetadata {
    ServerMetadata::new(
      ISSUER,
      "https://auth.elide.cloud/token",
      "https://auth.elide.cloud/.well-known/jwks.json",
      "https://auth.elide.cloud/.well-known/signed-jwks.json",
      "https://auth.elide.cloud/enroll",
    )
    .unwrap()
  }

  #[test]
  fn writes_and_reads_the_issuer_metadata() {
    let json = metadata().to_json();
    assert_eq!(
      json,
      r#"{"issuer":"https://auth.elide.cloud","token_endpoint":"https://auth.elide.cloud/token","jwks_uri":"https://auth.elide.cloud/.well-known/jwks.json","signed_jwks_uri":"https://auth.elide.cloud/.well-known/signed-jwks.json","enrollment_endpoint":"https://auth.elide.cloud/enroll","grant_types_supported":["urn:ietf:params:oauth:grant-type:token-exchange"],"response_types_supported":[],"token_endpoint_auth_methods_supported":["none"]}"#
    );
    assert_eq!(ServerMetadata::from_json(json.as_bytes(), ISSUER), Ok(metadata()));
    let read = metadata();
    assert_eq!(
      (read.issuer(), read.token_endpoint(), read.jwks_uri()),
      (
        ISSUER,
        "https://auth.elide.cloud/token",
        "https://auth.elide.cloud/.well-known/jwks.json"
      )
    );
    assert_eq!(
      read.signed_jwks_uri(),
      "https://auth.elide.cloud/.well-known/signed-jwks.json"
    );
    assert_eq!(read.enrollment_endpoint(), "https://auth.elide.cloud/enroll");
    // Other members, and other grants beside the exchange, are ignored.
    let extra = json.replacen(
      r#""grant_types_supported":["#,
      r#""scopes_supported":["x"],"grant_types_supported":["client_credentials","#,
      1,
    );
    assert_eq!(ServerMetadata::from_json(extra.as_bytes(), ISSUER), Ok(metadata()));
  }

  #[test]
  fn refuses_metadata_it_cannot_trust() {
    let json = metadata().to_json();
    assert_eq!(
      ServerMetadata::from_json(json.as_bytes(), "https://evil.example"),
      Err(MetadataError::Issuer)
    );
    assert_eq!(
      ServerMetadata::from_json(&vec![b' '; MAX_METADATA_BYTES + 1], ISSUER),
      Err(MetadataError::TooLarge)
    );
    for (from, to) in [
      (r#""issuer""#, r#""issuer":"x","issuer""#),
      (
        r#""https://auth.elide.cloud/token""#,
        r#""http://auth.elide.cloud/token""#,
      ),
      (
        r#""https://auth.elide.cloud/token""#,
        r#""https://auth.elide.cloud/token#x""#,
      ),
      (r#""https://auth.elide.cloud/token""#, r#""https://auth.elide.cloud""#),
      (
        r#""https://auth.elide.cloud/enroll""#,
        r#""https://Auth.elide.cloud/enroll""#,
      ),
      (
        r#""https://auth.elide.cloud/enroll""#,
        r#""https://auth.elide.cloud/en roll""#,
      ),
      (r#""https://auth.elide.cloud/enroll""#, "1"),
      (r#","enrollment_endpoint":"https://auth.elide.cloud/enroll""#, ""),
      (
        r#""urn:ietf:params:oauth:grant-type:token-exchange""#,
        r#""client_credentials""#,
      ),
      (r#""urn:ietf:params:oauth:grant-type:token-exchange""#, "1"),
      (
        r#"["urn:ietf:params:oauth:grant-type:token-exchange"]"#,
        r#""urn:ietf:params:oauth:grant-type:token-exchange""#,
      ),
    ] {
      let bad = json.replacen(from, to, 1);
      assert_ne!(bad, json, "{from}");
      assert_eq!(
        ServerMetadata::from_json(bad.as_bytes(), ISSUER),
        Err(MetadataError::Malformed),
        "{to}"
      );
    }
    assert_eq!(ServerMetadata::from_json(b"[]", ISSUER), Err(MetadataError::Malformed));
    for issuer in [
      "https://auth.elide.cloud/",
      "auth.elide.cloud",
      "https://auth.elide.cloud/tenant",
    ] {
      assert_eq!(
        ServerMetadata::new(issuer, "https://a/t", "https://a/j", "https://a/s", "https://a/e"),
        Err(MetadataError::Malformed),
        "{issuer}"
      );
    }
    let long = format!("https://a/{}", "p".repeat(MAX_URL_LEN));
    assert_eq!(
      ServerMetadata::new(ISSUER, &long, "https://a/j", "https://a/s", "https://a/e"),
      Err(MetadataError::Malformed)
    );
    assert!(
      ServerMetadata::new(
        ISSUER,
        "https://a:8443/t?x=1",
        "https://a/j",
        "https://a/s",
        "https://a/e"
      )
      .is_ok()
    );
  }
}
