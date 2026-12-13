//! The token exchange (section "Token exchange profile"): a sudo token in its exchange form,
//! posted to the token endpoint as an OAuth 2.0 Token Exchange request (RFC 8693), exchanged for
//! a single-use access token bound to the enrollment's device key.
//!
//! The steps of section "Exchange", in types:
//!
//! 1. [`ExchangeRequest::parse_form`]: the form body. Look up the enrollment by
//!    [`ExchangeRequest::sudo_kid`].
//! 2. [`ExchangeRequest::verify`] (step 3) gives a [`PendingExchange`]: record its replay key
//!    with an insert-if-absent (step 4), then [`PendingExchange::consumed`].
//! 3. [`VerifiedExchange::grant`] (step 5): what the policy allows at the requested `resource`
//!    and grants the account. Every requested scope must be in both, or nothing is issued.
//! 4. [`GrantedExchange::access_token`] (step 6) gives an [`UnsignedAccessToken`] to sign with
//!    the issuer key, then [`IssuedExchange::response`] is the token endpoint's JSON.
//!
//! [`token_endpoint_error`] maps a refusal to the status and OAuth error code to answer with.

use core::fmt;

use keris_core::claims::{ACCESS_TOKEN_MAX_LIFETIME, AccessTokenClaims, Claims as _, SudoClaims, SudoRequest};
use keris_core::{
  Algorithm, CompositeKeyId, ES384_SIGNATURE_LEN, JwsHeader, KeyRole, Kid, ML_DSA_87_SIGNATURE_LEN,
  ProtectedHeader as _, ServerKeyId, Subject, TokenType, base64url,
};
use keris_verifier::{Context, PinnedKey, ReplayKey, SudoToken, Unconsumed, VerifyError};

use crate::{IssueError, IssuerSigner, SigningRandomness};

/// The token exchange grant type (RFC 8693 section 2.1).
pub const GRANT_TYPE: &str = keris_core::TOKEN_EXCHANGE_GRANT_TYPE;

/// The `subject_token_type` of a sudo token: a JWT (RFC 8693 section 3).
pub const SUBJECT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";

/// The `issued_token_type` of the response, and the only `requested_token_type` accepted.
pub const ISSUED_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

/// The largest form body accepted: a sudo token of at most 12 KB, percent-encoded only where the
/// form needs it, and the other parameters.
pub const MAX_EXCHANGE_BODY_BYTES: usize = 16 * 1024;

/// The fewest random bytes in an access token's `jti`: 128 bits, as for every other token.
pub const MIN_ACCESS_TOKEN_JTI_BYTES: usize = 16;

/// The most random bytes accepted in an access token's `jti`.
pub const MAX_ACCESS_TOKEN_JTI_BYTES: usize = 64;

/// The parameters of a token exchange request (RFC 8693 section 2.1), from its
/// `application/x-www-form-urlencoded` body.
#[derive(Clone, PartialEq, Eq)]
pub struct ExchangeRequest {
  subject_token: String,
  scope: String,
  resource: String,
}

impl ExchangeRequest {
  /// Parses the form body strictly:
  ///
  /// - at most [`MAX_EXCHANGE_BODY_BYTES`], `name=value` pairs joined by `&`, `+` and
  ///   `%XX` decoded, UTF-8 after decoding;
  /// - no parameter more than once (RFC 6749 section 3.2), and a parameter with an empty value
  ///   treated as absent; parameters this profile does not define are ignored;
  /// - `grant_type` [`GRANT_TYPE`]; `subject_token` and `scope` present; `subject_token_type`
  ///   [`SUBJECT_TOKEN_TYPE`]; `requested_token_type`, if present, [`ISSUED_TOKEN_TYPE`]; no
  ///   `actor_token` or `actor_token_type`, since this profile has no delegation;
  /// - `resource` exactly once (RFC 8707), an HTTPS origin in its serialized form, as
  ///   [`keris_core::is_https_origin`] checks: it becomes the access token's `aud`, which is
  ///   compared byte for byte. No `audience`: this profile names the target with `resource` only.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::GrantType`] for another grant type, [`IssueError::Scope`] for a
  /// `scope` that is malformed or lists a scope twice, [`IssueError::Target`] for a `resource`
  /// that is missing, repeated or not an origin, or an `audience`, and [`IssueError::Request`]
  /// for anything else.
  pub fn parse_form(body: &[u8]) -> Result<Self, IssueError> {
    if body.is_empty() || body.len() > MAX_EXCHANGE_BODY_BYTES {
      return Err(IssueError::Request);
    }
    let mut params: Vec<(String, String)> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let (mut resources, mut audience) = (0usize, false);
    for pair in body.split(|byte| *byte == b'&') {
      let separator = pair.iter().position(|byte| *byte == b'=').ok_or(IssueError::Request)?;
      let (name, value) = pair.split_at(separator);
      let name = form_decode(name)?;
      let value = form_decode(value.get(1..).unwrap_or_default())?;
      if name.is_empty() {
        return Err(IssueError::Request);
      }
      // `resource` may repeat in RFC 8707; an access token has one `aud`, so here it may not, and
      // a repeat is the target's error rather than the request's.
      match name.as_str() {
        "resource" => resources = resources.saturating_add(1),
        "audience" => audience = true,
        _ if names.contains(&name) => return Err(IssueError::Request),
        _ => names.push(name.clone()),
      }
      if !value.is_empty() {
        params.push((name, value));
      }
    }
    let get = |name: &str| {
      params
        .iter()
        .find(|(seen, _)| seen == name)
        .map(|(_, value)| value.as_str())
    };
    match get("grant_type") {
      Some(GRANT_TYPE) => {}
      Some(_) => return Err(IssueError::GrantType),
      None => return Err(IssueError::Request),
    }
    let token_type_ok = get("subject_token_type") == Some(SUBJECT_TOKEN_TYPE);
    let requested_ok = get("requested_token_type").is_none_or(|requested| requested == ISSUED_TOKEN_TYPE);
    let delegation = get("actor_token").is_some() || get("actor_token_type").is_some();
    let (Some(subject_token), Some(scope)) = (get("subject_token"), get("scope")) else {
      return Err(IssueError::Request);
    };
    if !token_type_ok || !requested_ok || delegation {
      return Err(IssueError::Request);
    }
    // A scope token outside RFC 6749's grammar, or one listed twice, is `invalid_scope` (RFC 6749
    // section 5.2: "malformed").
    keris_core::claims::check_scope(scope).map_err(|_| IssueError::Scope)?;
    let resource = get("resource").filter(|resource| resources == 1 && keris_core::is_https_origin(resource));
    let (Some(resource), false) = (resource, audience) else {
      return Err(IssueError::Target);
    };
    Ok(Self {
      subject_token: subject_token.to_owned(),
      scope: scope.to_owned(),
      resource: resource.to_owned(),
    })
  }

  /// The sudo token's key ID, **unverified**, to look up the enrollment in the pin store.
  ///
  /// # Errors
  ///
  /// As [`SudoToken::parse`].
  pub fn sudo_kid(&self) -> Result<CompositeKeyId, IssueError> {
    Ok(*SudoToken::parse(&self.subject_token)?.kid())
  }

  /// The `scope` parameter: space-separated scopes.
  #[must_use]
  pub fn scope(&self) -> &str {
    &self.scope
  }

  /// The `resource` parameter: the origin of the resource server the client asks a token for.
  #[must_use]
  pub fn resource(&self) -> &str {
    &self.resource
  }

  /// Verifies the sudo token (step 3 of section "Exchange"), with `context` naming the token
  /// endpoint as the audience: every check of the direct form against the pinned sudo key except
  /// the request binding, the exchange form, and that the `scope` and `resource` parameters are
  /// the token's `scope` and `resource` claims byte for byte. A token approved for another
  /// resource server fails here, before a [`PendingExchange`] exists, so its `jti` is not spent.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::Verify`] with the error of the first check that fails:
  /// [`VerifyError::Request`] for a `scope` or `resource` that differs from the token's.
  pub fn verify(
    &self,
    enrollment: &ExchangeEnrollment<'_>,
    context: &Context<'_>,
  ) -> Result<PendingExchange, IssueError> {
    let token = SudoToken::parse(&self.subject_token)?;
    let sudo = token.verify_exchange(&enrollment.sudo_pin, context, &self.scope, &self.resource)?;
    Ok(PendingExchange {
      sudo,
      device_kid: enrollment.device_kid,
      login: enrollment.login.map(str::to_owned),
      resource: self.resource.clone(),
      now: context.now(),
    })
  }
}

impl fmt::Debug for ExchangeRequest {
  /// Shows the parameters but not the token.
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ExchangeRequest")
      .field("scope", &self.scope)
      .field("resource", &self.resource)
      .finish_non_exhaustive()
  }
}

/// Decodes one `application/x-www-form-urlencoded` name or value: `+` is a space and `%XX` a
/// byte, and the result must be UTF-8.
fn form_decode(encoded: &[u8]) -> Result<String, IssueError> {
  let mut bytes = Vec::with_capacity(encoded.len());
  let mut rest = encoded;
  while let Some((&byte, tail)) = rest.split_first() {
    rest = tail;
    match byte {
      b'+' => bytes.push(b' '),
      b'%' => {
        let (Some(high), Some(low)) = (rest.first().and_then(hex), rest.get(1).and_then(hex)) else {
          return Err(IssueError::Request);
        };
        bytes.push(high << 4 | low);
        rest = rest.get(2..).unwrap_or_default();
      }
      _ => bytes.push(byte),
    }
  }
  String::from_utf8(bytes).map_err(|_| IssueError::Request)
}

fn hex(digit: &u8) -> Option<u8> {
  char::from(*digit)
    .to_digit(16)
    .and_then(|value| u8::try_from(value).ok())
}

/// The enrollment the sudo token's key belongs to, as the pin store holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExchangeEnrollment<'a> {
  sudo_pin: PinnedKey<'a>,
  device_kid: CompositeKeyId,
  login: Option<&'a str>,
}

impl<'a> ExchangeEnrollment<'a> {
  /// The enrollment: `sudo_pin`, the sudo key's pin looked up by [`ExchangeRequest::sudo_kid`]
  /// (it must be live); `device_kid`, the `dk:` key ID of the same enrollment's device key, which
  /// the access token is bound to; and `login`, the login stored with the pin, carried as
  /// `preferred_username` for display.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::DeviceKey`] when `device_kid` is not a device key ID.
  pub fn new(sudo_pin: PinnedKey<'a>, device_kid: CompositeKeyId, login: Option<&'a str>) -> Result<Self, IssueError> {
    if device_kid.role() != KeyRole::Device {
      return Err(IssueError::DeviceKey);
    }
    Ok(Self {
      sudo_pin,
      device_kid,
      login,
    })
  }
}

/// An exchange whose sudo token verified, waiting for its single-use check. Record
/// [`PendingExchange::replay_key`] with an insert-if-absent operation, then pass whether it was
/// fresh to [`PendingExchange::consumed`].
#[must_use = "an exchange is verified only once the sudo token's jti has been recorded"]
pub struct PendingExchange {
  sudo: Unconsumed<SudoClaims>,
  device_kid: CompositeKeyId,
  login: Option<String>,
  resource: String,
  now: u64,
}

impl PendingExchange {
  /// What to record: the sudo token's `jti`, until its `exp` plus 60 seconds (step 4).
  #[must_use]
  pub fn replay_key(&self) -> ReplayKey<'_> {
    self.sudo.replay_key()
  }

  /// Finishes verification with the outcome of the insert-if-absent: `true` when the `jti` was
  /// not recorded before.
  ///
  /// # Errors
  ///
  /// Returns [`VerifyError::Replay`] when it was.
  pub fn consumed(self, was_fresh: bool) -> Result<VerifiedExchange, IssueError> {
    let (_, claims) = self.sudo.consumed(was_fresh)?.into_parts();
    let SudoRequest::Exchange { scope, .. } = claims.request else {
      return Err(VerifyError::Request.into());
    };
    Ok(VerifiedExchange {
      sub: claims.sub,
      scope,
      device_kid: self.device_kid,
      login: self.login,
      resource: self.resource,
      now: self.now,
    })
  }
}

impl fmt::Debug for PendingExchange {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PendingExchange")
      .field("replay_key", &self.replay_key())
      .finish_non_exhaustive()
  }
}

/// The policy's answer for one exchange (step 5), looked up by [`VerifiedExchange::resource`] and
/// [`VerifiedExchange::sub`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant<'a> {
  /// Every scope the policy allows at the requested resource server: empty for an origin the
  /// issuer does not issue tokens for.
  pub resource_scopes: &'a [&'a str],
  /// Every scope the account holds a role for. Roles come from the GitHub organization and team
  /// membership refreshed at the daily recheck.
  pub account_scopes: &'a [&'a str],
}

/// A verified, fresh exchange: the account and the scopes it asks for. Decide policy from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedExchange {
  sub: Subject,
  scope: String,
  device_kid: CompositeKeyId,
  login: Option<String>,
  resource: String,
  now: u64,
}

impl VerifiedExchange {
  /// The GitHub account.
  #[must_use]
  pub const fn sub(&self) -> Subject {
    self.sub
  }

  /// The requested scopes, as the sudo token lists them.
  pub fn requested_scopes(&self) -> impl Iterator<Item = &str> {
    self.scope.split(' ')
  }

  /// The resource server's origin, which the user approved in the sudo token's `resource` claim
  /// and the client named in the `resource` parameter, and which becomes the access token's `aud`.
  #[must_use]
  pub fn resource(&self) -> &str {
    &self.resource
  }

  /// Applies the policy's decision: every requested scope must be allowed at the resource and
  /// granted to the account, or nothing is issued (section "Exchange": not even in part).
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::TargetRefused`] when a requested scope is not allowed at the resource
  /// (or the issuer does not serve it at all), and [`IssueError::Scope`] when the account holds
  /// no role for one.
  pub fn grant(self, grant: &Grant<'_>) -> Result<GrantedExchange, IssueError> {
    if !self
      .requested_scopes()
      .all(|scope| grant.resource_scopes.contains(&scope))
    {
      return Err(IssueError::TargetRefused);
    }
    if !self
      .requested_scopes()
      .all(|scope| grant.account_scopes.contains(&scope))
    {
      return Err(IssueError::Scope);
    }
    Ok(GrantedExchange { exchange: self })
  }
}

/// An exchange the policy granted in full.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantedExchange {
  exchange: VerifiedExchange,
}

impl GrantedExchange {
  /// Builds the access token (step 6 and section "Access token"): issued by `iss` at the time of
  /// the verification context, living `lifetime` seconds (at most 60), with a `jti` of
  /// `jti_random` (16 to 64 bytes from the CSPRNG, as lowercase hex), signed by the issuer key
  /// `kid`, for the requested resource as `aud`, bound by `cnf.kid` and `client_id` to the
  /// enrollment's device key, and carrying the requested scopes as the sudo token listed them.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::AccessToken`] for a zero lifetime or one over 60 seconds, a `jti` of
  /// the wrong length, or a claim the access token profile does not allow.
  pub fn access_token(
    self,
    iss: &str,
    lifetime: u64,
    jti_random: &[u8],
    kid: ServerKeyId,
  ) -> Result<UnsignedAccessToken, IssueError> {
    if lifetime == 0
      || lifetime > ACCESS_TOKEN_MAX_LIFETIME
      || !(MIN_ACCESS_TOKEN_JTI_BYTES..=MAX_ACCESS_TOKEN_JTI_BYTES).contains(&jti_random.len())
    {
      return Err(IssueError::AccessToken);
    }
    let iat = self.exchange.now;
    let claims = AccessTokenClaims {
      iss: iss.to_owned(),
      sub: self.exchange.sub,
      preferred_username: self.exchange.login,
      aud: self.exchange.resource,
      client_id: self.exchange.device_kid,
      iat,
      exp: iat.checked_add(lifetime).ok_or(IssueError::AccessToken)?,
      jti: jti_random.iter().map(|byte| format!("{byte:02x}")).collect(),
      scope: self.exchange.scope,
      cnf_kid: self.exchange.device_kid,
    };
    let header = JwsHeader::new(
      TokenType::AccessToken,
      Algorithm::Es384MlDsa87,
      Kid::Server(kid.clone()),
    )
    .map_err(|_| IssueError::AccessToken)?;
    let payload = claims.encode().map_err(|_| IssueError::AccessToken)?;
    Ok(UnsignedAccessToken {
      signing_input: format!("{}.{payload}", header.encode()),
      kid,
      claims,
    })
  }
}

/// An access token waiting for the issuer key's signature.
#[derive(Clone, PartialEq, Eq)]
pub struct UnsignedAccessToken {
  signing_input: String,
  kid: ServerKeyId,
  claims: AccessTokenClaims,
}

impl UnsignedAccessToken {
  /// The JWS signing input both halves sign.
  #[must_use]
  pub fn signing_input(&self) -> &[u8] {
    self.signing_input.as_bytes()
  }

  /// The ML-DSA context string: the `typ`, `at+jwt`.
  #[must_use]
  pub const fn ml_dsa_context(&self) -> &'static [u8] {
    TokenType::AccessToken.ml_dsa_context()
  }

  /// The issuer key that must sign.
  #[must_use]
  pub const fn kid(&self) -> &ServerKeyId {
    &self.kid
  }

  /// The claims.
  #[must_use]
  pub const fn claims(&self) -> &AccessTokenClaims {
    &self.claims
  }

  /// Finishes the token with the composite signature: ECDSA P-384 R || S, then ML-DSA-87.
  ///
  /// The signature's shape is checked here, not its validity: check a new issuer key once, by
  /// verifying a token it signed against the published key set, before putting it into service.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::AccessToken`] for a signature of the wrong length, or a token over
  /// the size limit.
  pub fn finish(self, signature: &[u8]) -> Result<IssuedExchange, IssueError> {
    if signature.len() != ES384_SIGNATURE_LEN.saturating_add(ML_DSA_87_SIGNATURE_LEN) {
      return Err(IssueError::AccessToken);
    }
    let token = format!("{}.{}", self.signing_input, base64url::encode(signature));
    if token.len() > TokenType::AccessToken.max_bytes() {
      return Err(IssueError::AccessToken);
    }
    Ok(IssuedExchange {
      token,
      claims: self.claims,
    })
  }

  /// Signs with `signer`, hedged with `randomness`, and finishes.
  ///
  /// # Errors
  ///
  /// Returns [`IssueError::AccessToken`] when the signer's `kid` is not the token's,
  /// [`IssueError::Signer`] when it fails, and the errors of [`UnsignedAccessToken::finish`].
  pub fn sign_with<S: IssuerSigner + ?Sized>(
    self,
    signer: &S,
    randomness: SigningRandomness,
  ) -> Result<IssuedExchange, IssueError> {
    if signer.kid() != self.kid {
      return Err(IssueError::AccessToken);
    }
    let signature = signer.sign(self.signing_input(), self.ml_dsa_context(), randomness)?;
    self.finish(&signature)
  }
}

impl fmt::Debug for UnsignedAccessToken {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("UnsignedAccessToken")
      .field("kid", &self.kid)
      .field("claims", &self.claims)
      .finish_non_exhaustive()
  }
}

/// A signed access token, ready to return.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedExchange {
  token: String,
  claims: AccessTokenClaims,
}

impl IssuedExchange {
  /// The access token.
  #[must_use]
  pub fn access_token(&self) -> &str {
    &self.token
  }

  /// Its claims.
  #[must_use]
  pub const fn claims(&self) -> &AccessTokenClaims {
    &self.claims
  }

  /// The token endpoint's response body (RFC 8693 section 2.2.1), members in the order of the
  /// specification's example: `access_token`, `issued_token_type`, `token_type` (`Bearer`),
  /// `expires_in`, `scope`. Send it with `Cache-Control: no-store`.
  #[must_use]
  pub fn response(&self) -> String {
    let expires_in = self.claims.exp.saturating_sub(self.claims.iat);
    format!(
      r#"{{"access_token":"{}","issued_token_type":"{ISSUED_TOKEN_TYPE}","token_type":"Bearer","expires_in":{expires_in},"scope":"{}"}}"#,
      self.token, self.claims.scope
    )
  }
}

impl fmt::Debug for IssuedExchange {
  /// Shows the claims but not the token.
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("IssuedExchange")
      .field("claims", &self.claims)
      .finish_non_exhaustive()
  }
}

/// How the token endpoint answers a refusal: the HTTP status and the OAuth error code (RFC 6749
/// section 5.2; RFC 8693 section 2.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenEndpointError {
  /// The HTTP status.
  pub status: u16,
  /// The `error` member.
  pub error: &'static str,
}

impl TokenEndpointError {
  /// The response body: the `error` member alone, with no description, so it never says which
  /// check failed (section "Failure handling").
  #[must_use]
  pub fn body(&self) -> String {
    format!(r#"{{"error":"{}"}}"#, self.error)
  }
}

/// The answer to an exchange refused with `error` (section "Exchange"). The token endpoint is an
/// OAuth endpoint, so every refusal is `400` (RFC 6749 section 5.2), never the `401` or `403`
/// that section "Failure handling" gives resource requests:
///
/// - `invalid_request` for a request that cannot be read, and `unsupported_grant_type` for
///   another grant;
/// - `invalid_target` (RFC 8707 section 2) for a `resource` that is missing, repeated, not an
///   origin, or not allowed for every requested scope, and for an `audience`;
/// - `invalid_grant` for a sudo token that does not verify, has expired, was used before, or was
///   made for other scopes or another resource server, whatever the check;
/// - `invalid_scope` for a scope the account holds no role for.
///
/// The issuer's own failures are `500` with `server_error`.
#[must_use]
pub const fn token_endpoint_error(error: &IssueError) -> TokenEndpointError {
  let (status, error) = match error {
    IssueError::GrantType => (400, "unsupported_grant_type"),
    IssueError::Request => (400, "invalid_request"),
    IssueError::Target | IssueError::TargetRefused => (400, "invalid_target"),
    IssueError::Verify(_) => (400, "invalid_grant"),
    IssueError::Scope => (400, "invalid_scope"),
    // The issuer's own failure: no client error code fits.
    _ => (500, "server_error"),
  };
  TokenEndpointError { status, error }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const TOKEN: &str = "eyJh.eyJz.c2ln";

  fn form(extra: &str) -> String {
    format!(
      "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token={TOKEN}\
       &subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt&scope=admin%3Acache.purge\
       &resource=https%3A%2F%2Fadmin.elide.cloud{extra}"
    )
  }

  fn parse(body: &str) -> Result<ExchangeRequest, IssueError> {
    ExchangeRequest::parse_form(body.as_bytes())
  }

  #[test]
  fn parses_the_example_request() {
    let request = parse(&form("")).unwrap();
    assert_eq!(request.subject_token, TOKEN);
    assert_eq!(request.scope(), "admin:cache.purge");
    assert_eq!(request.resource(), "https://admin.elide.cloud");
    // Unknown parameters are ignored, in any order; `+` is a space; an unencoded `:` and `/` are
    // read as themselves; the requested type may be named.
    let reordered = "ignored=1&resource=https://localhost:8443&scope=a+b%20c&subject_token_type=urn:ietf:params:oauth:token-type:jwt\
                     &subject_token=eyJh.eyJz.c2ln&grant_type=urn:ietf:params:oauth:grant-type:token-exchange\
                     &requested_token_type=urn:ietf:params:oauth:token-type:access_token";
    let two = parse(reordered).unwrap();
    assert_eq!((two.scope(), two.resource()), ("a b c", "https://localhost:8443"));
    assert!(!format!("{request:?}").contains(TOKEN));
  }

  #[test]
  fn refuses_anything_else() {
    let request = |body: &str| parse(body).err();
    for body in [
      String::new(),
      form("&scope=x"),
      form("").replace("&scope=admin%3Acache.purge", "&scope=&scope=admin%3Acache.purge"),
      form("&subject_token=x"),
      form("&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange"),
      form("&actor_token=x"),
      form("&actor_token_type=x"),
      form("&requested_token_type=urn:ietf:params:oauth:token-type:jwt"),
      form("&novalue"),
      form("&=x"),
      form("&x=%"),
      form("&x=%4"),
      form("&x=%zz"),
      form("&x=%ff"),
      form("").replace("&scope=admin%3Acache.purge", ""),
      form("").replace("&scope=admin%3Acache.purge", "&scope="),
      form("").replace(&format!("subject_token={TOKEN}"), "subject_token="),
      form("").replace("token-type%3Ajwt", "token-type%3Aaccess_token"),
      form("").replace(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&",
        "",
      ),
      format!("{}&x={}", form(""), "a".repeat(MAX_EXCHANGE_BODY_BYTES)),
    ] {
      assert!(
        matches!(request(&body), Some(IssueError::Request)),
        "{body:.120}: {:?}",
        request(&body)
      );
    }
    assert!(matches!(
      request(&form("").replace("token-exchange", "jwt-bearer")),
      Some(IssueError::GrantType)
    ));
    // A malformed scope, or one listed twice.
    for scope in ["a+a", "a++b", "%22"] {
      let body = form("").replace("admin%3Acache.purge", scope);
      assert!(matches!(request(&body), Some(IssueError::Scope)), "{scope}");
    }
    // The target: exactly one `resource`, a serialized HTTPS origin, and no `audience`.
    let without = form("").replace("&resource=https%3A%2F%2Fadmin.elide.cloud", "");
    for body in [
      without.clone(),
      format!("{without}&resource="),
      form("&resource=https%3A%2F%2Fadmin.elide.cloud"),
      form("&resource="),
      form("&audience=https%3A%2F%2Fadmin.elide.cloud"),
      form("&audience="),
      format!("{without}&resource=https%3A%2F%2Fadmin.elide.cloud%2F"),
      format!("{without}&resource=https%3A%2F%2Fadmin.elide.cloud%2Fv1"),
      format!("{without}&resource=https%3A%2F%2Fadmin.elide.cloud%23x"),
      format!("{without}&resource=https%3A%2F%2FAdmin.elide.cloud"),
      format!("{without}&resource=https%3A%2F%2Fadmin.elide.cloud%3A443"),
      format!("{without}&resource=http%3A%2F%2Fadmin.elide.cloud"),
      format!("{without}&resource=urn%3Aelide%3Aadmin"),
    ] {
      assert!(matches!(request(&body), Some(IssueError::Target)), "{body:.400}");
    }
  }

  #[test]
  fn refusals_map_to_oauth_errors_that_name_no_check() {
    let answer = |error: IssueError| token_endpoint_error(&error);
    assert_eq!(
      answer(IssueError::Verify(VerifyError::Signature)),
      TokenEndpointError {
        status: 400,
        error: "invalid_grant"
      }
    );
    assert_eq!(
      answer(IssueError::Verify(VerifyError::Replay)),
      answer(IssueError::Verify(VerifyError::UnknownKey))
    );
    assert_eq!(answer(IssueError::Request).status, 400);
    assert_eq!(answer(IssueError::GrantType).error, "unsupported_grant_type");
    assert_eq!(
      answer(IssueError::Target),
      TokenEndpointError {
        status: 400,
        error: "invalid_target"
      }
    );
    assert_eq!(answer(IssueError::TargetRefused), answer(IssueError::Target));
    assert_eq!(answer(IssueError::Scope).status, 400);
    assert_eq!(answer(IssueError::DeviceKey).status, 500);
    assert_eq!(answer(IssueError::AccessToken).status, 500);
    assert_eq!(answer(IssueError::Scope).body(), r#"{"error":"invalid_scope"}"#);
  }
}
