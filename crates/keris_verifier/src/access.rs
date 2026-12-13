//! Access tokens and the HTTP message signature that accompanies each one (section "Token
//! exchange profile", "Using the access token" and "Verification").
//!
//! Verification takes three calls, so both key lookups can be the caller's:
//!
//! 1. [`AccessToken::parse`]: size, framing, `typ`, `alg`, the `kid` form and the claims'
//!    structure (step 1). [`AccessToken::kid`] names the issuer key.
//! 2. [`AccessToken::verify`] with a [`VerifiedKeySet`]: the issuer signature and the claims
//!    (steps 2 to 4). [`IssuedAccessToken::device_kid`] then names the device key to look up in
//!    the pin store.
//! 3. [`IssuedAccessToken::verify_request`] with that [`PinnedKey`] and the [`SignedRequest`]:
//!    the HTTP message signature and `Content-Digest` (steps 5 to 11). The result is
//!    [`Unconsumed`]: step 12, the `jti` record, comes last, and step 13, the scope, is the
//!    caller's authorization decision.

use keris_core::claims::{ACCESS_TOKEN_MAX_LIFETIME, AccessTokenClaims, MAX_CLOCK_SKEW};
use keris_core::{
  CompositeKeyId, ContentDigest, HTTPSIG_CONTEXT, HttpMessage, KeyRole, Kid, ParamValue, SIGNATURE_TAG, ServerKeyId,
  SignatureParams, Unverified, parse_signature, parse_signature_input, signature_base,
};

use crate::context::{Context, PinnedKey};
use crate::state::Unconsumed;
use crate::token::decode;
use crate::{VerifiedKeySet, VerifyError, composite};

/// The components every access-token request signature must cover (section "Using the access
/// token"), and the one it must also cover when the request has a body.
const REQUIRED_COMPONENTS: [&str; 3] = ["@method", "@target-uri", "authorization"];
const BODY_COMPONENT: &str = "content-digest";

/// The signature parameters accepted. `alg` must be omitted; any other is refused.
const ALLOWED_PARAMS: [&str; 5] = ["created", "keyid", "tag", "nonce", "expires"];

/// An access token whose header and claims parsed. **Nothing in it is verified.** It exposes
/// only the issuer key ID to look up.
pub struct AccessToken<'a> {
  raw: &'a str,
  token: Unverified<'a, AccessTokenClaims>,
  kid: ServerKeyId,
}

impl<'a> AccessToken<'a> {
  /// Parses an access token: size, framing, `typ` `at+jwt`, `alg` `ES384+ML-DSA-87`, a server
  /// key ID in `kid`, forbidden header parameters, and the claims' structure (step 1 of section
  /// "Token exchange profile, Verification").
  ///
  /// # Errors
  ///
  /// Returns [`VerifyError::TooLarge`], [`VerifyError::TypeMismatch`],
  /// [`VerifyError::Algorithm`], [`VerifyError::UnknownKey`] for a `kid` that is not a server
  /// key ID, or [`VerifyError::Malformed`].
  pub fn parse(token: &'a str) -> Result<Self, VerifyError> {
    let decoded = decode::<AccessTokenClaims>(crate::framed(token)?)?;
    let Kid::Server(kid) = decoded.header().kid() else {
      return Err(VerifyError::UnknownKey);
    };
    let kid = kid.clone();
    Ok(Self {
      raw: token,
      token: decoded,
      kid,
    })
  }

  /// The issuer key ID to look up in the verified key set.
  #[must_use]
  pub const fn kid(&self) -> &ServerKeyId {
    &self.kid
  }

  /// Verifies the issuer signature with the key `kid` names in `key_set`, then `iss`, `aud`,
  /// `iat` and `exp` with [`MAX_CLOCK_SKEW`] and the 60-second lifetime, and that `client_id`
  /// equals `cnf.kid` (steps 2 to 4). `issuer` is the issuer identifier `iss` must equal byte
  /// for byte, such as `https://auth.elide.cloud`.
  ///
  /// # Errors
  ///
  /// Returns [`VerifyError::UnknownKey`] when `key_set` has no issuer key `kid` or is past its
  /// `exp`, [`VerifyError::Signature`], [`VerifyError::Issuer`], [`VerifyError::Audience`],
  /// [`VerifyError::Time`], or [`VerifyError::Binding`] when `client_id` is not `cnf.kid`.
  pub fn verify(
    self,
    key_set: &VerifiedKeySet,
    issuer: &str,
    context: &Context<'_>,
  ) -> Result<IssuedAccessToken<'a>, VerifyError> {
    if context.now() > key_set.exp().saturating_add(MAX_CLOCK_SKEW) {
      return Err(VerifyError::UnknownKey);
    }
    let key = key_set.issuer_key(&self.kid).ok_or(VerifyError::UnknownKey)?;
    composite::verify(
      key,
      self.token.alg(),
      self.token.signing_input().as_bytes(),
      self.token.signature(),
      keris_core::TokenType::AccessToken.ml_dsa_context(),
      context.ml_dsa(),
    )?;
    let (header, claims, _) = self.token.into_parts();
    if claims.iss.as_bytes() != issuer.as_bytes() {
      return Err(VerifyError::Issuer);
    }
    context.check_audience(&claims.aud)?;
    context.check_time(claims.iat, claims.exp, ACCESS_TOKEN_MAX_LIFETIME)?;
    if claims.client_id != claims.cnf_kid || claims.cnf_kid.role() != KeyRole::Device {
      return Err(VerifyError::Binding);
    }
    Ok(IssuedAccessToken {
      raw: self.raw,
      header,
      claims,
    })
  }
}

/// An access token whose issuer signature and claims verified, still to be checked against the
/// request it arrived with. Its claims cannot be read yet; [`IssuedAccessToken::device_kid`]
/// names the key to look up in the pin store.
pub struct IssuedAccessToken<'a> {
  raw: &'a str,
  header: keris_core::JwsHeader,
  claims: AccessTokenClaims,
}

impl IssuedAccessToken<'_> {
  /// The device key the token is bound to, `cnf.kid`: look it up in the pin store.
  #[must_use]
  pub const fn device_kid(&self) -> &CompositeKeyId {
    &self.claims.cnf_kid
  }

  /// Verifies the request's HTTP message signature (RFC 9421) by the pinned device key, and its
  /// `Content-Digest` (steps 5 to 11 of section "Token exchange profile, Verification"), in
  /// that order:
  ///
  /// 5. The one `Signature-Input` member tagged `vnd.elide.cloud`, and the `Signature` member
  ///    with its label.
  /// 6. `keyid` is `cnf.kid`.
  /// 7. The pin is that key, live, and enrolled to the token's `sub`.
  /// 8. It covers `@method`, `@target-uri`, `authorization` and, with a body,
  ///    `content-digest`; its parameters are `created` (within [`MAX_CLOCK_SKEW`] of `now`),
  ///    `keyid`, `tag`, and optionally `expires` (not passed) and `nonce`, which must equal
  ///    `nonce` when the server demanded one (`Accept-Signature`); `alg` is absent.
  /// 9. `Authorization` is one field carrying this token under `Bearer`.
  /// 10. Both parts verify, the ML-DSA part with the context `vnd.elide.cloud#httpsig`.
  /// 11. `Content-Digest` is the body's, or absent without a body.
  ///
  /// Step 12, the single-use check, is the caller's, through [`Unconsumed`].
  ///
  /// # Errors
  ///
  /// Returns [`VerifyError::Binding`] when `keyid` is not `cnf.kid`,
  /// [`VerifyError::UnknownKey`] when the pin is not that key or is expired or revoked,
  /// [`VerifyError::Subject`], [`VerifyError::HttpSignature`] for any other signature problem,
  /// and [`VerifyError::Request`] when `Authorization` does not carry this token or the body
  /// does not match `Content-Digest`.
  pub fn verify_request(
    self,
    pin: &PinnedKey<'_>,
    request: &SignedRequest<'_>,
    context: &Context<'_>,
    nonce: Option<&str>,
  ) -> Result<Unconsumed<AccessTokenClaims>, VerifyError> {
    let (label, params) = our_signature(request)?;
    let signature = request_signature(request, &label)?;
    let keyid = params.string_param("keyid").ok_or(VerifyError::HttpSignature)?;
    if keyid != self.claims.cnf_kid.to_string() {
      return Err(VerifyError::Binding);
    }
    pin.check(&self.claims.cnf_kid, KeyRole::Device, context.now())?;
    if self.claims.sub != pin.sub {
      return Err(VerifyError::Subject);
    }
    check_params(&params, request.body.is_some(), context.now(), nonce)?;
    check_authorization(request, self.raw)?;
    let base = signature_base(
      &HttpMessage {
        method: request.method,
        target_uri: request.target_uri,
        headers: request.headers,
      },
      &params,
    )
    .map_err(|_| VerifyError::HttpSignature)?;
    composite::verify(
      pin.key,
      pin.key.alg(),
      base.as_bytes(),
      &signature,
      HTTPSIG_CONTEXT.as_bytes(),
      context.ml_dsa(),
    )
    .map_err(|error| match error {
      VerifyError::Signature => VerifyError::HttpSignature,
      other => other,
    })?;
    check_digest(request)?;
    let (jti, exp) = (self.claims.jti.clone(), self.claims.exp);
    Ok(Unconsumed::new(self.header, self.claims, &jti, exp))
  }
}

/// The parts of a request an access token's HTTP message signature is checked against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedRequest<'a> {
  /// The method, as received.
  pub method: &'a str,
  /// The absolute target URI, `https://authority/path?query`, as the client addressed it.
  pub target_uri: &'a str,
  /// Every header field line, name and value, in message order: at least `Authorization`,
  /// `Signature-Input`, `Signature` and, with a body, `Content-Digest`.
  pub headers: &'a [(&'a str, &'a str)],
  /// The body, if the request has one (even an empty one).
  pub body: Option<&'a [u8]>,
}

impl SignedRequest<'_> {
  /// Every field line named `name`, compared without regard to case.
  fn field(&self, name: &str) -> Vec<&str> {
    self
      .headers
      .iter()
      .filter(|(field, _)| field.eq_ignore_ascii_case(name))
      .map(|(_, value)| *value)
      .collect()
  }
}

/// The one `Signature-Input` member tagged `vnd.elide.cloud`, with its label.
fn our_signature(request: &SignedRequest<'_>) -> Result<(String, SignatureParams), VerifyError> {
  let lines = request.field("signature-input");
  let mut ours = parse_signature_input(&lines)
    .map_err(|_| VerifyError::HttpSignature)?
    .into_iter()
    .filter(|(_, params)| params.string_param("tag") == Some(SIGNATURE_TAG));
  match (ours.next(), ours.next()) {
    (Some(signature), None) => Ok(signature),
    _ => Err(VerifyError::HttpSignature),
  }
}

/// The `Signature` member labelled `label`.
fn request_signature(request: &SignedRequest<'_>, label: &str) -> Result<Vec<u8>, VerifyError> {
  let lines = request.field("signature");
  parse_signature(&lines)
    .map_err(|_| VerifyError::HttpSignature)?
    .into_iter()
    .find(|(member, _)| member == label)
    .map(|(_, signature)| signature)
    .ok_or(VerifyError::HttpSignature)
}

/// Covered components, parameter names and types, `created`, `expires` and `nonce`.
fn check_params(params: &SignatureParams, has_body: bool, now: u64, nonce: Option<&str>) -> Result<(), VerifyError> {
  let covers = |name: &str| params.components().iter().any(|component| component == name);
  if !REQUIRED_COMPONENTS.iter().all(|name| covers(name)) || (has_body && !covers(BODY_COMPONENT)) {
    return Err(VerifyError::HttpSignature);
  }
  let typed = params.params().iter().all(|(name, value)| {
    ALLOWED_PARAMS.contains(&name.as_str())
      && matches!(
        (name.as_str(), value),
        ("created" | "expires", ParamValue::Integer(_)) | ("keyid" | "tag" | "nonce", ParamValue::String(_))
      )
  });
  if !typed {
    return Err(VerifyError::HttpSignature);
  }
  let created = params
    .integer_param("created")
    .and_then(|created| u64::try_from(created).ok())
    .ok_or(VerifyError::HttpSignature)?;
  if created.abs_diff(now) > MAX_CLOCK_SKEW {
    return Err(VerifyError::HttpSignature);
  }
  if let Some(expires) = params.integer_param("expires")
    && u64::try_from(expires).map_or(true, |expires| now > expires.saturating_add(MAX_CLOCK_SKEW))
  {
    return Err(VerifyError::HttpSignature);
  }
  if let Some(expected) = nonce
    && params.string_param("nonce") != Some(expected)
  {
    return Err(VerifyError::HttpSignature);
  }
  Ok(())
}

/// Exactly one `Authorization` field, `Bearer` and this token.
fn check_authorization(request: &SignedRequest<'_>, token: &str) -> Result<(), VerifyError> {
  let [value] = request.field("authorization")[..] else {
    return Err(VerifyError::Request);
  };
  let carried = value
    .split_once(' ')
    .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
    .map(|(_, credentials)| credentials.trim_matches(' '));
  if carried == Some(token) {
    Ok(())
  } else {
    Err(VerifyError::Request)
  }
}

/// With a body, exactly one `Content-Digest` field, `sha-512` of the body; without one, none.
fn check_digest(request: &SignedRequest<'_>) -> Result<(), VerifyError> {
  let fields = request.field("content-digest");
  match (request.body, &fields[..]) {
    (None, []) => Ok(()),
    (Some(body), [value]) if value.parse::<ContentDigest>() == Ok(ContentDigest::of(body)) => Ok(()),
    _ => Err(VerifyError::Request),
  }
}

impl core::fmt::Debug for AccessToken<'_> {
  /// Shows only the `kid`: nothing else is verified.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("AccessToken")
      .field("kid", &self.kid)
      .finish_non_exhaustive()
  }
}

impl core::fmt::Debug for IssuedAccessToken<'_> {
  /// Shows only the device key ID: the claims are not readable until the request verifies.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("IssuedAccessToken")
      .field("device_kid", &self.claims.cnf_kid)
      .finish_non_exhaustive()
  }
}
