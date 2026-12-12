//! Sudo tokens: the direct form (section "Sudo token, direct form") and the exchange form
//! (section "Sudo token for the exchange").

use keris_core::claims::{SUDO_TOKEN_MAX_LIFETIME, SudoClaims, SudoRequest};
use keris_core::{
  Algorithm, ClaimsError, CompositeKeyId, Confirmation, ContentDigest, KeyRole, Kid, Subject, TokenType,
  certificate_thumbprint,
};

use crate::common::{encode, expiry, header};
use crate::{Jti, MintError, UnsignedCompositeToken};

/// Builds a sudo token, tier 4, for the sudo key to sign with user presence.
///
/// The lifetime defaults to its limit, 60 seconds. The token is single use: mint a new one for
/// every request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SudoTokenBuilder {
  claims: SudoClaims,
  lifetime: u64,
  digest_on_exchange: bool,
}

impl SudoTokenBuilder {
  /// Starts a direct-form token authorizing one request, `htm` on `htu`, at the privileged
  /// service `aud`. `htu` must have no query and no fragment.
  #[must_use]
  pub fn direct(
    sub: Subject,
    aud: impl Into<String>,
    iat: u64,
    jti: Jti,
    htm: impl Into<String>,
    htu: impl Into<String>,
  ) -> Self {
    Self::with_request(
      sub,
      aud.into(),
      iat,
      jti,
      SudoRequest::Direct {
        htm: htm.into(),
        htu: htu.into(),
        content_digest: None,
      },
    )
  }

  /// Starts an exchange-form token requesting `scope` from the issuer's token endpoint `aud`, for
  /// the resource server whose serialized HTTPS origin is `resource` (`https://host` or
  /// `https://host:port`, lowercase, no path). Write the request with
  /// [`crate::exchange_request_body`], which takes `scope` and `resource` from the token.
  #[must_use]
  pub fn exchange(
    sub: Subject,
    aud: impl Into<String>,
    iat: u64,
    jti: Jti,
    scope: impl Into<String>,
    resource: impl Into<String>,
  ) -> Self {
    Self::with_request(
      sub,
      aud.into(),
      iat,
      jti,
      SudoRequest::Exchange {
        scope: scope.into(),
        resource: resource.into(),
      },
    )
  }

  fn with_request(sub: Subject, aud: String, iat: u64, jti: Jti, request: SudoRequest) -> Self {
    Self {
      claims: SudoClaims {
        sub,
        aud,
        iat,
        exp: iat,
        jti: jti.as_str().to_owned(),
        request,
        cnf: None,
      },
      lifetime: SUDO_TOKEN_MAX_LIFETIME,
      digest_on_exchange: false,
    }
  }

  /// Sets `exp - iat`, in seconds.
  #[must_use]
  pub const fn lifetime(mut self, seconds: u64) -> Self {
    self.lifetime = seconds;
    self
  }

  /// Sets `content_digest` to the request's `Content-Digest` value. Only the direct form has
  /// one; on the exchange form, [`Self::build`] fails.
  #[must_use]
  pub fn content_digest(mut self, digest: ContentDigest) -> Self {
    match &mut self.claims.request {
      SudoRequest::Direct { content_digest, .. } => *content_digest = Some(digest),
      SudoRequest::Exchange { .. } => self.digest_on_exchange = true,
    }
    self
  }

  /// Sets `content_digest` from the request body. Send the same value as the request's
  /// `Content-Digest` header: [`ContentDigest::of`] the body, displayed.
  #[must_use]
  pub fn body(self, body: &[u8]) -> Self {
    self.content_digest(ContentDigest::of(body))
  }

  /// Binds the token to a TLS client certificate through `cnf["x5t#S256"]`.
  #[must_use]
  pub fn mtls_bound(mut self, certificate_der: &[u8]) -> Self {
    self.claims.cnf = Some(Confirmation::X5tS256(certificate_thumbprint(certificate_der)));
    self
  }

  /// Builds the unsigned token for the sudo key `kid`, whose pinned algorithm is `alg`.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::KeyRole`] when `kid` is not a sudo key, [`MintError::Header`] when
  /// `alg` is not a composite, [`MintError::Lifetime`] when the lifetime is zero or over 60
  /// seconds, and [`MintError::Claims`] for an empty claim, an invalid method, a `htu` with a
  /// query or fragment, a malformed scope, a `resource` that is not a serialized HTTPS origin,
  /// or a content digest on the exchange form.
  pub fn build(self, alg: Algorithm, kid: CompositeKeyId) -> Result<UnsignedCompositeToken, MintError> {
    if kid.role() != KeyRole::Sudo {
      return Err(MintError::KeyRole);
    }
    if self.digest_on_exchange {
      return Err(MintError::Claims(ClaimsError::Invalid));
    }
    let mut claims = self.claims;
    claims.exp = expiry(claims.iat, self.lifetime)?;
    claims.check_lifetime()?;
    let header = header(TokenType::Sudo, alg, Kid::Composite(kid))?;
    Ok(UnsignedCompositeToken::new(
      TokenType::Sudo,
      alg,
      kid,
      encode(&header, &claims)?,
    ))
  }
}
