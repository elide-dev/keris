//! Tokens signed by an enrolled composite key: the device token (section "Device token") and
//! the sudo token in its direct form (section "Sudo token, direct form") and its exchange form
//! (section "Sudo token for the exchange").

use keris_core::claims::{Claims, DEVICE_TOKEN_MAX_LIFETIME, DeviceClaims, SudoClaims, SudoRequest};
use keris_core::{
  CompositeKeyId, ContentDigest, DecodeError, HeaderError, KeyRole, Kid, Unverified, decode_unverified,
};

use crate::context::{Context, HttpRequest, PinnedKey};
use crate::mtls::check_binding;
use crate::state::Unconsumed;
use crate::{VerifyError, composite};

/// Decodes a framed token as a `C` token, without verifying it: size for the type, `typ`, the
/// `alg` allowlist, the `kid` form, forbidden header parameters and the claims' structure.
pub(crate) fn decode<C: Claims>(compact: keris_core::Compact<'_>) -> Result<Unverified<'_, C>, VerifyError> {
  decode_unverified::<C>(&compact).map_err(|error| match error {
    DecodeError::TooLarge => VerifyError::TooLarge,
    DecodeError::Header(HeaderError::Type) => VerifyError::TypeMismatch,
    DecodeError::Header(HeaderError::Algorithm) => VerifyError::Algorithm,
    // A `kid` of the wrong form or role for this `typ`.
    DecodeError::Header(HeaderError::KeyId) => VerifyError::UnknownKey,
    _ => VerifyError::Malformed,
  })
}

/// A device or sudo token whose header and claims parsed. **Nothing in it is verified.**
///
/// It exposes only what the caller needs to look the key up: [`CompositeToken::kid`]. Verify
/// it with the pinned key to read anything else.
pub struct CompositeToken<'a, C: Claims> {
  token: Unverified<'a, C>,
  kid: CompositeKeyId,
}

/// A device token, parsed and not verified.
pub type DeviceToken<'a> = CompositeToken<'a, DeviceClaims>;
/// A sudo token, parsed and not verified.
pub type SudoToken<'a> = CompositeToken<'a, SudoClaims>;

impl<'a, C: Claims<Header = keris_core::JwsHeader>> CompositeToken<'a, C> {
  fn parse_as(token: &'a str, role: KeyRole) -> Result<Self, VerifyError> {
    let token = decode::<C>(crate::framed(token)?)?;
    let Kid::Composite(kid) = token.header().kid() else {
      return Err(VerifyError::Malformed);
    };
    if kid.role() != role {
      return Err(VerifyError::UnknownKey);
    }
    let kid = *kid;
    Ok(Self { token, kid })
  }

  /// The key ID to look up in the pin store.
  #[must_use]
  pub const fn kid(&self) -> &CompositeKeyId {
    &self.kid
  }

  /// Steps shared by device and sudo tokens: the pin, the signature with the `typ` as ML-DSA
  /// context, `sub`, and the time window.
  fn check_signed(&self, pin: &PinnedKey<'_>, context: &Context<'_>, role: KeyRole) -> Result<(), VerifyError> {
    pin.check(&self.kid, role, context.now())?;
    composite::verify(
      pin.key,
      self.token.alg(),
      self.token.signing_input().as_bytes(),
      self.token.signature(),
      C::TOKEN_TYPE.ml_dsa_context(),
      context.ml_dsa(),
    )
  }
}

impl<'a> DeviceToken<'a> {
  /// Parses a device token: size, framing, `typ`, the `alg` allowlist, forbidden header
  /// parameters, and the claims' structure (steps 1 to 3 of section "Device token,
  /// Verification").
  ///
  /// # Errors
  ///
  /// Returns [`VerifyError::TooLarge`], [`VerifyError::TypeMismatch`],
  /// [`VerifyError::Algorithm`] or [`VerifyError::Malformed`], and [`VerifyError::UnknownKey`]
  /// when `kid` is not a device key ID.
  pub fn parse(token: &'a str) -> Result<Self, VerifyError> {
    Self::parse_as(token, KeyRole::Device)
  }

  /// Verifies the token against the key pinned for [`CompositeToken::kid`] (steps 4 to 10).
  /// Step 11, the single-use check, is the caller's: see [`Unconsumed`].
  ///
  /// A token bound to a client certificate (`cnf.x5t#S256`) needs that certificate in the
  /// [`Context`], with the pinned P-256 key (section "mTLS binding profile"). Such a token may
  /// be reused: [`Unconsumed::into_reusable`] then finishes without a `jti` record.
  ///
  /// # Errors
  ///
  /// Returns the [`VerifyError`] of the first check that fails.
  pub fn verify(self, pin: &PinnedKey<'_>, context: &Context<'_>) -> Result<Unconsumed<DeviceClaims>, VerifyError> {
    self.check_signed(pin, context, KeyRole::Device)?;
    let (header, claims, _) = self.token.into_parts();
    if claims.sub != pin.sub {
      return Err(VerifyError::Subject);
    }
    context.check_audience(&claims.aud)?;
    context.check_time(claims.iat, claims.exp, DEVICE_TOKEN_MAX_LIFETIME)?;
    let bound = check_binding(claims.cnf.as_ref(), context, Some(pin.key.ec()))?;
    let (jti, exp) = (claims.jti.clone(), claims.exp);
    let token = Unconsumed::new(header, claims, &jti, exp);
    Ok(if bound { token.mark_reusable() } else { token })
  }
}

impl<'a> SudoToken<'a> {
  /// Parses a sudo token, as [`DeviceToken::parse`] does a device token.
  ///
  /// # Errors
  ///
  /// As [`DeviceToken::parse`], with [`VerifyError::UnknownKey`] when `kid` is not a sudo key ID.
  pub fn parse(token: &'a str) -> Result<Self, VerifyError> {
    Self::parse_as(token, KeyRole::Sudo)
  }

  /// Verifies a sudo token in its direct form against the pinned sudo key and the request it
  /// arrived with (steps 2 to 8 of section "Sudo token, direct form, Verification"). Step 9,
  /// the single-use check, is the caller's, through [`Unconsumed`], and so is step 10, the
  /// authorization decision. A sudo token bound to a client certificate stays single-use.
  ///
  /// # Errors
  ///
  /// Returns the [`VerifyError`] of the first check that fails: [`VerifyError::Request`] when
  /// the token is in the exchange form, or does not match the request's method, URI or body.
  pub fn verify(
    self,
    pin: &PinnedKey<'_>,
    context: &Context<'_>,
    request: &HttpRequest<'_>,
  ) -> Result<Unconsumed<SudoClaims>, VerifyError> {
    self.check_signed(pin, context, KeyRole::Sudo)?;
    let (header, claims, _) = self.token.into_parts();
    if claims.sub != pin.sub {
      return Err(VerifyError::Subject);
    }
    context.check_audience(&claims.aud)?;
    context.check_time(claims.iat, claims.exp, keris_core::claims::SUDO_TOKEN_MAX_LIFETIME)?;
    check_binding(claims.cnf.as_ref(), context, Some(pin.key.ec()))?;
    let SudoRequest::Direct {
      htm,
      htu,
      content_digest,
    } = &claims.request
    else {
      return Err(VerifyError::Request);
    };
    check_request(htm, htu, content_digest.as_ref(), request)?;
    let (jti, exp) = (claims.jti.clone(), claims.exp);
    Ok(Unconsumed::new(header, claims, &jti, exp))
  }
}

impl SudoToken<'_> {
  /// Verifies a sudo token in its exchange form, as the issuer's token endpoint receives it
  /// (step 3 of section "Exchange"): the checks of the direct form against the pinned sudo key,
  /// with the token endpoint as the audience, and in place of the request binding, that the token
  /// is in the exchange form and that `scope` and `resource`, the request's parameters, are byte
  /// for byte the token's `scope` and `resource` claims. The single-use check (step 4) is the
  /// caller's, through [`Unconsumed`], and so is the policy check (step 5).
  ///
  /// # Errors
  ///
  /// Returns the [`VerifyError`] of the first check that fails: [`VerifyError::Request`] when
  /// the token is in the direct form, or its `scope` differs from `scope` or its `resource` from
  /// `resource`.
  pub fn verify_exchange(
    self,
    pin: &PinnedKey<'_>,
    context: &Context<'_>,
    scope: &str,
    resource: &str,
  ) -> Result<Unconsumed<SudoClaims>, VerifyError> {
    self.check_signed(pin, context, KeyRole::Sudo)?;
    let (header, claims, _) = self.token.into_parts();
    if claims.sub != pin.sub {
      return Err(VerifyError::Subject);
    }
    context.check_audience(&claims.aud)?;
    context.check_time(claims.iat, claims.exp, keris_core::claims::SUDO_TOKEN_MAX_LIFETIME)?;
    check_binding(claims.cnf.as_ref(), context, Some(pin.key.ec()))?;
    let SudoRequest::Exchange {
      scope: claimed_scope,
      resource: claimed_resource,
    } = &claims.request
    else {
      return Err(VerifyError::Request);
    };
    // What the user approved is what is issued: the same scopes, for the same resource server.
    if claimed_scope.as_bytes() != scope.as_bytes() || claimed_resource.as_bytes() != resource.as_bytes() {
      return Err(VerifyError::Request);
    }
    let (jti, exp) = (claims.jti.clone(), claims.exp);
    Ok(Unconsumed::new(header, claims, &jti, exp))
  }
}

/// `htm` and `htu` must be the request's method and URI, the request must carry no query
/// string, and a body must have a `Content-Digest` equal to both the body's and the claim.
fn check_request(
  htm: &str,
  htu: &str,
  claimed: Option<&ContentDigest>,
  request: &HttpRequest<'_>,
) -> Result<(), VerifyError> {
  if htm != request.method || htu != request.target_uri || request.target_uri.contains(['?', '#']) {
    return Err(VerifyError::Request);
  }
  let header = request
    .content_digest
    .map(str::parse::<ContentDigest>)
    .transpose()
    .map_err(|_| VerifyError::Request)?;
  match (request.body, header, claimed) {
    (None, None, None) => Ok(()),
    (Some(body), Some(header), Some(claimed)) if header == *claimed && ContentDigest::of(body) == header => Ok(()),
    _ => Err(VerifyError::Request),
  }
}

impl<C: Claims> core::fmt::Debug for CompositeToken<'_, C> {
  /// Shows only the `kid`: nothing else is verified.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("CompositeToken")
      .field("kid", &self.kid)
      .finish_non_exhaustive()
  }
}
