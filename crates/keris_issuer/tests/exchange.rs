//! The token exchange end to end: the committed exchange-form sudo token posted in the form
//! `keris_minter` writes, the access token built with the vector's values (whose signing
//! input matches the committed access token byte for byte), signed by the vector issuer key, and
//! verified by `keris_verifier` with the request signature `keris_minter` makes for it; then every
//! step that must refuse.
//!
//! Every test here signs or verifies ML-DSA, which under Miri takes minutes, so they run natively
//! and on WASM only.

use keris_core::HttpMessage;
use keris_core::{CompositePublicKey, KeyRole, MlDsa87PublicJwk, RootKey, Subject, TokenType, base64url};
use keris_issuer::software::SoftwareIssuerKey;
use keris_issuer::{
  ExchangeEnrollment, ExchangeRequest, Grant, IssueError, IssuedExchange, SigningRandomness, VerifiedExchange,
  token_endpoint_error,
};
use keris_minter::software::SoftwareCompositeKey;
use keris_minter::{Jti, RequestSignatureBuilder, SudoTokenBuilder, exchange_request_body};
use keris_verifier::{
  AccessToken, Context, KeySetDocument, PinnedKey, RootKeys, SignedRequest, VerifiedKeySet, VerifyError,
};
use serde_json::Value;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const VECTORS: &str = include_str!("../../../vectors/elide-cloud-token-vectors.json");
const IAT: u64 = 1_797_019_740;
const NOW: u64 = IAT + 5;
const ISSUER: &str = "https://auth.elide.cloud";
const TOKEN_ENDPOINT: &str = "https://auth.elide.cloud/token";
const ADMIN: &str = "https://admin.elide.cloud";
const PURGE: &str = "https://admin.elide.cloud/v1/cache/purge";
const SCOPE: &str = "admin:cache.purge";
const BODY: &[u8] = br#"{"project":"elide-dev/elide","prefix":"ci/"}"#;

/// Fixtures that may fail loudly, as tests may (`clippy.toml` allows it only in test code).
#[cfg(test)]
mod support {
  use super::*;

  pub(super) fn vectors() -> &'static Value {
    static PARSED: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| serde_json::from_str(VECTORS).unwrap());
    &PARSED
  }

  pub(super) fn text(pointer: &str) -> &'static str {
    vectors().pointer(pointer).and_then(Value::as_str).unwrap()
  }

  pub(super) fn sub() -> Subject {
    Subject::github(171_284).unwrap()
  }

  pub(super) fn public(name: &str) -> CompositePublicKey {
    let json = vectors()["enrollment_statement"]["payload"]["keys"][name].to_string();
    CompositePublicKey::from_json(json.as_bytes()).unwrap()
  }

  pub(super) fn pin(key: &CompositePublicKey) -> PinnedKey<'_> {
    PinnedKey {
      key,
      sub: sub(),
      expires_at: IAT + 86_400,
      revoked: false,
    }
  }

  pub(super) fn enrollment(sudo: &CompositePublicKey) -> ExchangeEnrollment<'_> {
    ExchangeEnrollment::new(pin(sudo), public("dk").kid(KeyRole::Device), Some("sgammon")).unwrap()
  }

  /// A form posting `token` with any `scope` and `resource` parameters, to test the issuer's
  /// refusals: `keris_minter::exchange_request_body` takes both from the token, so it cannot
  /// write a mismatched request.
  pub(super) fn form_for(token: &str, scope: &str, resource: &str) -> String {
    let encode = |value: &str| {
      value
        .bytes()
        .map(|byte| {
          if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            char::from(byte).to_string()
          } else {
            format!("%{byte:02X}")
          }
        })
        .collect::<String>()
    };
    format!(
      "grant_type={}&subject_token={token}&subject_token_type={}&scope={}&resource={}",
      encode("urn:ietf:params:oauth:grant-type:token-exchange"),
      encode("urn:ietf:params:oauth:token-type:jwt"),
      encode(scope),
      encode(resource)
    )
  }

  /// [`form_for`] the admin service.
  pub(super) fn form(token: &str, scope: &str) -> String {
    form_for(token, scope, ADMIN)
  }

  /// An exchange-form sudo token for `resource`, signed by the vector sudo key.
  pub(super) fn exchange_token_for(aud: &str, resource: &str, jti: u8) -> String {
    let sudo_key = SoftwareCompositeKey::vector_key(KeyRole::Sudo).unwrap();
    SudoTokenBuilder::exchange(
      sub(),
      aud,
      IAT,
      Jti::from_random_bytes(&[jti; 16]).unwrap(),
      SCOPE,
      resource,
    )
    .build(sudo_key.public_key().alg(), sudo_key.public_key().kid(KeyRole::Sudo))
    .unwrap()
    .sign_with(&sudo_key)
    .unwrap()
  }

  /// What the policy says for the vector account at the admin service: it serves purges and
  /// one other scope, and the account holds both.
  pub(super) const POLICY: Grant<'static> = Grant {
    resource_scopes: &["admin:other", SCOPE],
    account_scopes: &["admin:other", SCOPE, "cache:read"],
  };

  pub(super) fn exchange_token() -> &'static str {
    text("/token_exchange/exchange_sudo_token/token")
  }

  pub(super) fn context(now: u64) -> Context<'static> {
    Context::new(now, TOKEN_ENDPOINT)
  }

  /// The vector exchange, verified and fresh.
  pub(super) fn verified() -> VerifiedExchange {
    let request = ExchangeRequest::parse_form(form(exchange_token(), SCOPE).as_bytes()).unwrap();
    let sudo = public("sk");
    request
      .verify(&enrollment(&sudo), &context(NOW))
      .unwrap()
      .consumed(true)
      .unwrap()
  }

  pub(super) fn issuer_key() -> SoftwareIssuerKey {
    let secret = |name: &str| base64url::decode(text(&format!("/server_key_set/private_keys/{name}"))).unwrap();
    SoftwareIssuerKey::from_secrets(
      "srv-sig-2026-12".parse().unwrap(),
      &secret("issuer_es384_d").try_into().unwrap(),
      &secret("issuer_ml_dsa_87_seed").try_into().unwrap(),
    )
    .unwrap()
  }

  /// The vector key set, verified against the vector roots as a client would.
  pub(super) fn key_set() -> VerifiedKeySet {
    let roots = &vectors()["server_key_set"]["root_keys"];
    let es = keris_core::EcPublicJwk::from_json(roots["es384"].to_string().as_bytes()).unwrap();
    let ml = MlDsa87PublicJwk::from_json(roots["ml_dsa_87"].to_string().as_bytes()).unwrap();
    let roots = RootKeys::new([RootKey::es384(es).unwrap(), RootKey::MlDsa87(ml)]).unwrap();
    KeySetDocument::parse(text("/server_key_set/signed_key_set").as_bytes())
      .unwrap()
      .verify(&roots, NOW, None)
      .unwrap()
  }

  pub(super) fn jti_bytes() -> Vec<u8> {
    let hex = text("/token_exchange/access_token/payload/jti").as_bytes();
    hex
      .chunks(2)
      .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
      .collect()
  }

  pub(super) fn issued_with(randomness: SigningRandomness) -> IssuedExchange {
    verified()
      .grant(&POLICY)
      .unwrap()
      .access_token(ISSUER, 60, &[7; 16], "srv-sig-2026-12".parse().unwrap())
      .unwrap()
      .sign_with(&issuer_key(), randomness)
      .unwrap()
  }

  pub(super) fn signature(issued: &IssuedExchange) -> Vec<u8> {
    let (_, signature) = issued.access_token().rsplit_once('.').unwrap();
    base64url::decode(signature).unwrap()
  }
}

use support::*;

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA under Miri takes minutes per operation; tested natively and on WASM"
)]
fn the_vector_exchange_issues_a_token_the_resource_server_accepts() {
  // The client writes the request from the token itself.
  let body = exchange_request_body(exchange_token()).unwrap();
  assert_eq!(body, form(exchange_token(), SCOPE));
  let request = ExchangeRequest::parse_form(body.as_bytes()).unwrap();
  let sudo = public("sk");
  assert_eq!(request.sudo_kid().unwrap(), sudo.kid(KeyRole::Sudo));
  let pending = request.verify(&enrollment(&sudo), &context(NOW)).unwrap();
  let replay = pending.replay_key();
  assert_eq!(
    (replay.typ, replay.jti, replay.record_until),
    (TokenType::Sudo, "8028b6b49edc2c194aa48a6aff48ca14", IAT + 60 + 60)
  );
  let verified = pending.consumed(true).unwrap();
  assert_eq!(verified.sub(), sub());
  assert_eq!(verified.requested_scopes().collect::<Vec<_>>(), [SCOPE]);
  assert_eq!(verified.resource(), ADMIN);

  // The policy grants more than was asked; only what was asked is issued, for the resource
  // the client named.
  let unsigned = verified
    .grant(&POLICY)
    .unwrap()
    .access_token(ISSUER, 60, &jti_bytes(), "srv-sig-2026-12".parse().unwrap())
    .unwrap();
  let vector = text("/token_exchange/access_token/token");
  let (vector_input, _) = vector.rsplit_once('.').unwrap();
  assert_eq!(unsigned.signing_input(), vector_input.as_bytes());
  assert_eq!(unsigned.ml_dsa_context(), b"at+jwt");
  assert_eq!(unsigned.claims().scope, SCOPE);
  let issued = unsigned
    .sign_with(&issuer_key(), SigningRandomness::new([1; 32]))
    .unwrap();

  // The token endpoint's response, as in the specification's example.
  let response: Value = serde_json::from_str(&issued.response()).unwrap();
  assert_eq!(response["access_token"], issued.access_token());
  assert_eq!(
    response["issued_token_type"],
    "urn:ietf:params:oauth:token-type:access_token"
  );
  assert_eq!(response["token_type"], "Bearer");
  assert_eq!(response["expires_in"], 60);
  assert_eq!(response["scope"], SCOPE);
  assert!(
    issued
      .response()
      .starts_with(r#"{"access_token":"eyJ0eXAiOiJhdCtqd3Qi"#)
  );
  assert!(!format!("{issued:?}").contains(issued.access_token()));

  // The resource server verifies it, with the request the device key signs for it.
  let token = issued.access_token();
  let authorization = format!("Bearer {token}");
  let digest = keris_core::ContentDigest::of(BODY).to_string();
  let unsigned_lines = [
    ("Authorization", authorization.as_str()),
    ("Content-Digest", digest.as_str()),
  ];
  let message = HttpMessage {
    method: "POST",
    target_uri: PURGE,
    headers: &unsigned_lines,
  };
  let device = SoftwareCompositeKey::vector_key(KeyRole::Device).unwrap();
  let signed = RequestSignatureBuilder::new(NOW + 1)
    .build(
      &device.public_key().kid(KeyRole::Device),
      device.public_key().alg(),
      &message,
    )
    .unwrap()
    .sign_with(&device)
    .unwrap();
  let lines = [
    ("Authorization", authorization.as_str()),
    ("Content-Digest", digest.as_str()),
    ("Signature-Input", signed.signature_input.as_str()),
    ("Signature", signed.signature.as_str()),
  ];
  let request = SignedRequest {
    method: "POST",
    target_uri: PURGE,
    headers: &lines,
    body: Some(BODY),
  };
  let at_admin = Context::new(NOW + 1, ADMIN);
  let device_key = public("dk");
  let claims = AccessToken::parse(token)
    .unwrap()
    .verify(&key_set(), ISSUER, &at_admin)
    .unwrap()
    .verify_request(&pin(&device_key), &request, &at_admin, None)
    .unwrap()
    .consumed(true)
    .unwrap()
    .into_parts()
    .1;
  assert_eq!(claims.scope, SCOPE);
  assert_eq!(claims.preferred_username.as_deref(), Some("sgammon"));
  assert_eq!(claims.cnf_kid, device_key.kid(KeyRole::Device));
}

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA under Miri takes minutes per operation; tested natively and on WASM"
)]
fn the_sudo_token_must_verify_once_for_exactly_this_scope() {
  let sudo = public("sk");
  let verify = |body: &str, now: u64| -> Result<_, IssueError> {
    ExchangeRequest::parse_form(body.as_bytes())?.verify(&enrollment(&sudo), &context(now))
  };
  // The `scope` parameter must be the token's `scope` claim exactly.
  for scope in ["admin:cache", "admin:cache.purge admin:other"] {
    assert!(
      matches!(
        verify(&form(exchange_token(), scope), NOW),
        Err(IssueError::Verify(VerifyError::Request))
      ),
      "{scope}"
    );
  }
  // Lapsed; replayed.
  assert!(matches!(
    verify(&form(exchange_token(), SCOPE), IAT + 121),
    Err(IssueError::Verify(VerifyError::Time))
  ));
  let replayed = verify(&form(exchange_token(), SCOPE), NOW).unwrap().consumed(false);
  assert!(matches!(replayed, Err(IssueError::Verify(VerifyError::Replay))));
  // The direct form, a device token, or a sudo token for another audience.
  for token in [text("/tier4_sudo_token/token"), text("/tier3_device_token/token")] {
    assert!(matches!(verify(&form(token, SCOPE), NOW), Err(IssueError::Verify(_))));
  }
  let elsewhere = exchange_token_for(ADMIN, ADMIN, 4);
  assert!(matches!(
    verify(&form(&elsewhere, SCOPE), NOW),
    Err(IssueError::Verify(VerifyError::Audience))
  ));
  // A sudo pin that is not live, or another enrollment's key.
  let revoked = ExchangeEnrollment::new(
    PinnedKey {
      revoked: true,
      ..pin(&sudo)
    },
    public("dk").kid(KeyRole::Device),
    None,
  )
  .unwrap();
  // The access token is bound to a device key: an enrollment naming any other is refused when
  // it is built.
  assert!(matches!(
    ExchangeEnrollment::new(pin(&sudo), sudo.kid(KeyRole::Sudo), None),
    Err(IssueError::DeviceKey)
  ));
  let request = ExchangeRequest::parse_form(form(exchange_token(), SCOPE).as_bytes()).unwrap();
  assert!(matches!(
    request.verify(&revoked, &context(NOW)),
    Err(IssueError::Verify(VerifyError::UnknownKey))
  ));
  let device = public("dk");
  assert!(matches!(
    request.verify(&enrollment(&device), &context(NOW)),
    Err(IssueError::Verify(VerifyError::UnknownKey))
  ));
  assert_eq!(
    token_endpoint_error(&request.verify(&revoked, &context(NOW)).unwrap_err()).status,
    400
  );
}

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA under Miri takes minutes per operation; tested natively and on WASM"
)]
fn an_approval_for_one_resource_server_is_not_one_for_another() {
  // The vector token was approved for the admin service. Exchanged for the cache service, which
  // the policy also serves, it is refused as `invalid_grant` before a `PendingExchange` exists,
  // so its `jti` is never recorded and the approved exchange still goes through.
  let sudo = public("sk");
  let mut recorded = std::collections::HashSet::new();
  let mut exchange = |resource: &str| -> Result<VerifiedExchange, IssueError> {
    let pending = ExchangeRequest::parse_form(form_for(exchange_token(), SCOPE, resource).as_bytes())?
      .verify(&enrollment(&sudo), &context(NOW))?;
    let fresh = recorded.insert(pending.replay_key().jti.to_owned());
    pending.consumed(fresh)
  };
  for resource in [
    "https://cache.elide.cloud",
    "https://admin.elide.cloud:8443",
    "https://staging.admin.elide.cloud",
  ] {
    let refused = exchange(resource).unwrap_err();
    assert!(
      matches!(refused, IssueError::Verify(VerifyError::Request)),
      "{resource}"
    );
    assert_eq!(
      token_endpoint_error(&refused),
      keris_issuer::TokenEndpointError {
        status: 400,
        error: "invalid_grant"
      }
    );
  }
  assert_eq!(exchange(ADMIN).unwrap().resource(), ADMIN);
  // Once used, it is spent for every resource.
  assert!(matches!(exchange(ADMIN), Err(IssueError::Verify(VerifyError::Replay))));
}

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA under Miri takes minutes per operation; tested natively and on WASM"
)]
fn nothing_is_issued_beyond_the_policy() {
  // The account holds no role for the scope: `invalid_scope`.
  for scopes in [&[][..], &["admin:other"], &["admin:cache"], &["ADMIN:cache.purge"]] {
    let refused = verified().grant(&Grant {
      account_scopes: scopes,
      ..POLICY
    });
    assert!(matches!(refused, Err(IssueError::Scope)), "{scopes:?}");
    assert_eq!(token_endpoint_error(&refused.unwrap_err()).error, "invalid_scope");
  }
  // The resource does not serve the scope, or the issuer does not serve the resource at all:
  // `invalid_target`, even where the account holds the role elsewhere.
  for scopes in [&[][..], &["cache:read"], &["admin:cache"]] {
    let refused = verified().grant(&Grant {
      resource_scopes: scopes,
      ..POLICY
    });
    assert!(matches!(refused, Err(IssueError::TargetRefused)), "{scopes:?}");
    assert_eq!(
      token_endpoint_error(&refused.unwrap_err()),
      keris_issuer::TokenEndpointError {
        status: 400,
        error: "invalid_target"
      }
    );
  }
  // The `aud` is the `resource` the user approved and the client named, whichever it was.
  let sudo = public("sk");
  let cache = "https://cache.elide.cloud";
  let body = exchange_request_body(&exchange_token_for(TOKEN_ENDPOINT, cache, 5)).unwrap();
  let unsigned = ExchangeRequest::parse_form(body.as_bytes())
    .unwrap()
    .verify(&enrollment(&sudo), &context(NOW))
    .unwrap()
    .consumed(true)
    .unwrap()
    .grant(&POLICY)
    .unwrap()
    .access_token(ISSUER, 60, &[7; 16], "srv-sig-2026-12".parse().unwrap())
    .unwrap();
  assert_eq!(unsigned.claims().aud, cache);
}

#[test]
#[cfg_attr(
  miri,
  ignore = "ML-DSA under Miri takes minutes per operation; tested natively and on WASM"
)]
fn the_access_token_keeps_to_its_profile() {
  let granted = || verified().grant(&POLICY).unwrap();
  let kid = || "srv-sig-2026-12".parse().unwrap();
  for (lifetime, jti) in [(0, 16), (61, 16), (60, 15), (60, 65)] {
    assert!(
      matches!(
        granted().access_token(ISSUER, lifetime, &vec![7; jti], kid()),
        Err(IssueError::AccessToken)
      ),
      "{lifetime} {jti}"
    );
  }
  assert!(matches!(
    granted().access_token("", 60, &[7; 16], kid()),
    Err(IssueError::AccessToken)
  ));
  let unsigned = granted().access_token(ISSUER, 30, &[7; 16], kid()).unwrap();
  assert_eq!(unsigned.claims().exp - unsigned.claims().iat, 30);
  assert_eq!(unsigned.claims().jti, "07".repeat(16));
  assert_eq!(unsigned.claims().client_id, unsigned.claims().cnf_kid);
  // Only the key the header names may sign, and only a composite signature of the right length
  // finishes it.
  let other = SoftwareIssuerKey::from_secrets("srv-sig-other".parse().unwrap(), &[9; 48], &[9; 32]).unwrap();
  assert!(matches!(
    unsigned.clone().sign_with(&other, SigningRandomness::new([1; 32])),
    Err(IssueError::AccessToken)
  ));
  assert!(matches!(
    unsigned.clone().finish(&[0; 96]),
    Err(IssueError::AccessToken)
  ));
  let issued = unsigned
    .sign_with(&issuer_key(), SigningRandomness::new([1; 32]))
    .unwrap();
  assert_eq!(issued.claims().scope, SCOPE);
  // The same claims signed with other randomness: the ECDSA half is deterministic, the ML-DSA
  // half hedged.
  let again = issued_with(SigningRandomness::new([2; 32]));
  let first = issued_with(SigningRandomness::new([1; 32]));
  let (first, again) = (signature(&first), signature(&again));
  assert_eq!(first[..96], again[..96]);
  assert_ne!(first[96..], again[96..]);
}
