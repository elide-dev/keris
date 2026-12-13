//! Access tokens and their request signatures (section "Token exchange profile") against the
//! committed vectors, which an independent Python implementation made: the vector verifies, the
//! minter's request signature verifies, and each mutation fails with the error the check order
//! gives.
//!
//! Every test that signs or verifies is ignored under Miri, where one ES384 or ML-DSA-87
//! operation takes minutes; the parsers and the signature base stay under Miri.
#![cfg(feature = "access")]

use keris_core::claims::{AccessTokenClaims, Claims};
use keris_core::{
  CompositePublicKey, HttpMessage, IssuerKey, KeyRole, KeySet, ROOT_ML_DSA_CONTEXT, RootKey, ServerKeyId,
  SignatureParams, SignedKeySet, Subject, TokenType, base64url, signature_base, signature_field, signature_input_field,
};
use keris_minter::software::SoftwareCompositeKey;
use keris_minter::{CompositeSigner, RequestSignatureBuilder};
use keris_verifier::{
  AccessToken, Context, KeySetDocument, MlDsaBackend, PinnedKey, RootKeys, SignedRequest, Unconsumed, VerifiedKeySet,
  VerifyError,
};
use ml_dsa::{ExpandedSigningKey, MlDsa87};
use serde_json::Value;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const VECTORS: &str = include_str!("../../../vectors/elide-cloud-token-vectors.json");
const IAT: u64 = 1_797_019_740;
/// The request's `created`, and the verifier's clock in these tests.
const NOW: u64 = IAT + 10;
const ISSUER: &str = "https://auth.elide.cloud";
const ADMIN: &str = "https://admin.elide.cloud";
const PURGE: &str = "https://admin.elide.cloud/v1/cache/purge";
const BODY: &[u8] = br#"{"project":"elide-dev/elide","prefix":"ci/"}"#;
const DIGEST: &str =
  "sha-512=:fcSxdCGgB90A9t9CxcF5+qzjV1+/NppAd+xVFgRE921Pu9IBZhBreN6FLjoG5UrCbbzW3V//b+c9zJyVkqHrsA==:";

/// Fixtures that may fail loudly, as tests may (`clippy.toml` allows it only in test code).
#[cfg(test)]
mod support {
  use super::*;

  /// One top-level member of the vector file, parsed on first use and kept for the process. Each
  /// test parses only the members it reads: serde_json takes tens of seconds over all 157 KB under
  /// Miri. The file is written with two-space indentation, so a top-level member is the text from
  /// its `\n  "name": ` line to the next line that starts a top-level member.
  pub(super) fn vector(name: &str) -> &'static Value {
    static PARSED: std::sync::Mutex<Vec<(String, &'static Value)>> = std::sync::Mutex::new(Vec::new());
    let mut parsed = PARSED.lock().unwrap();
    if let Some((_, value)) = parsed.iter().find(|(parsed, _)| parsed == name) {
      return value;
    }
    let (_, rest) = VECTORS.split_once(&format!("\n  \"{name}\": ")).unwrap();
    let text = rest
      .split_once("\n  \"")
      .map_or_else(|| rest.rsplit_once("\n}").unwrap().0, |(member, _)| member);
    let value: &'static Value = Box::leak(Box::new(
      serde_json::from_str(text.trim_end().trim_end_matches(',')).unwrap(),
    ));
    parsed.push((name.to_owned(), value));
    value
  }

  pub(super) fn text(pointer: &str) -> &'static str {
    let (name, rest) = pointer.trim_start_matches('/').split_once('/').unwrap();
    vector(name)
      .pointer(&format!("/{rest}"))
      .and_then(Value::as_str)
      .unwrap()
  }

  pub(super) fn bytes(pointer: &str) -> Vec<u8> {
    base64url::decode(text(pointer)).unwrap()
  }

  pub(super) fn access_token() -> &'static str {
    text("/token_exchange/access_token/token")
  }

  pub(super) fn sub() -> Subject {
    Subject::github(171_284).unwrap()
  }

  pub(super) fn device() -> SoftwareCompositeKey {
    SoftwareCompositeKey::vector_key(KeyRole::Device).unwrap()
  }

  pub(super) fn pin(key: &CompositePublicKey) -> PinnedKey<'_> {
    PinnedKey {
      key,
      sub: sub(),
      expires_at: IAT + 86_400,
      revoked: false,
    }
  }

  pub(super) fn root_keys() -> (p384::ecdsa::SigningKey, ExpandedSigningKey<MlDsa87>) {
    let ec = p384::ecdsa::SigningKey::from_slice(&bytes("/server_key_set/private_keys/root_es384_d")).unwrap();
    let seed: [u8; 32] = bytes("/server_key_set/private_keys/root_ml_dsa_87_seed")
      .try_into()
      .unwrap();
    (ec, ExpandedSigningKey::<MlDsa87>::from_seed(&seed.into()))
  }

  pub(super) fn issuer_keys() -> (p384::ecdsa::SigningKey, ExpandedSigningKey<MlDsa87>) {
    let ec = p384::ecdsa::SigningKey::from_slice(&bytes("/server_key_set/private_keys/issuer_es384_d")).unwrap();
    let seed: [u8; 32] = bytes("/server_key_set/private_keys/issuer_ml_dsa_87_seed")
      .try_into()
      .unwrap();
    (ec, ExpandedSigningKey::<MlDsa87>::from_seed(&seed.into()))
  }

  pub(super) fn roots() -> RootKeys {
    let es384 = vector("server_key_set")["root_keys"]["es384"].to_string();
    let ml_dsa = vector("server_key_set")["root_keys"]["ml_dsa_87"].to_string();
    RootKeys::new([
      RootKey::Es384(keris_core::EcPublicJwk::from_json(es384.as_bytes()).unwrap()),
      RootKey::MlDsa87(keris_core::MlDsa87PublicJwk::from_json(ml_dsa.as_bytes()).unwrap()),
    ])
    .unwrap()
  }

  /// The vector key set, verified.
  pub(super) fn key_set() -> VerifiedKeySet {
    KeySetDocument::parse(text("/server_key_set/signed_key_set").as_bytes())
      .unwrap()
      .verify(&roots(), NOW, None)
      .unwrap()
  }

  /// `set` signed by the vector root keys: what an issuer's offline signing step produces.
  pub(super) fn sign_key_set(set: &KeySet) -> String {
    use p384::ecdsa::signature::Signer as _;
    let (ec, pq) = root_keys();
    let payload = base64url::encode(set.to_json().as_bytes());
    let es384_root = RootKey::es384(
      keris_core::EcPublicJwk::from_json(vector("server_key_set")["root_keys"]["es384"].to_string().as_bytes())
        .unwrap(),
    )
    .unwrap();
    let ml_dsa_root = RootKey::MlDsa87(
      keris_core::MlDsa87PublicJwk::from_json(
        vector("server_key_set")["root_keys"]["ml_dsa_87"]
          .to_string()
          .as_bytes(),
      )
      .unwrap(),
    );
    let es_protected = base64url::encode(es384_root.protected_header().as_bytes());
    let ml_protected = base64url::encode(ml_dsa_root.protected_header().as_bytes());
    let es_signature: p384::ecdsa::Signature = ec.sign(format!("{es_protected}.{payload}").as_bytes());
    let ml_signature = pq
      .sign_deterministic(format!("{ml_protected}.{payload}").as_bytes(), ROOT_ML_DSA_CONTEXT)
      .unwrap();
    SignedKeySet::serialize(
      &payload,
      &[
        (&es_protected, &base64url::encode(&es_signature.to_bytes())),
        (&ml_protected, &base64url::encode(ml_signature.encode().as_slice())),
      ],
    )
  }

  /// The vector's access token claims, edited and signed by the vector issuer key under `kid`.
  pub(super) fn mint(kid: &str, edit: impl FnOnce(&mut AccessTokenClaims)) -> String {
    use p384::ecdsa::signature::Signer as _;
    let mut claims = AccessTokenClaims::from_json(
      vector("token_exchange")["access_token"]["payload"]
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    edit(&mut claims);
    let header = format!(r#"{{"typ":"at+jwt","alg":"ES384+ML-DSA-87","kid":"{kid}"}}"#);
    let input = format!(
      "{}.{}",
      base64url::encode(header.as_bytes()),
      base64url::encode(claims.to_json().unwrap().as_bytes())
    );
    let (ec, pq) = issuer_keys();
    let ecdsa: p384::ecdsa::Signature = ec.sign(input.as_bytes());
    let ml_dsa = pq
      .sign_deterministic(input.as_bytes(), TokenType::AccessToken.ml_dsa_context())
      .unwrap();
    let signature = [ecdsa.to_bytes().as_slice(), ml_dsa.encode().as_slice()].concat();
    format!("{input}.{}", base64url::encode(&signature))
  }

  /// A request's header field lines, owned.
  #[derive(Clone)]
  pub(super) struct Headers(pub(super) Vec<(String, String)>);

  impl Headers {
    /// `Host`, `Authorization` for `token`, `Content-Type` and, with a body, `Content-Digest`.
    pub(super) fn unsigned(token: &str, body: bool) -> Self {
      let mut lines = vec![
        ("Host".to_owned(), "admin.elide.cloud".to_owned()),
        ("Authorization".to_owned(), format!("Bearer {token}")),
        ("Content-Type".to_owned(), "application/json".to_owned()),
      ];
      if body {
        lines.push(("Content-Digest".to_owned(), DIGEST.to_owned()));
      }
      Self(lines)
    }

    pub(super) fn lines(&self) -> Vec<(&str, &str)> {
      self
        .0
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
    }

    pub(super) fn with(mut self, name: &str, value: &str) -> Self {
      self.0.push((name.to_owned(), value.to_owned()));
      self
    }

    pub(super) fn without(mut self, name: &str) -> Self {
      self.0.retain(|(field, _)| !field.eq_ignore_ascii_case(name));
      self
    }

    pub(super) fn replace(self, name: &str, value: &str) -> Self {
      self.without(name).with(name, value)
    }

    /// Signs these lines for `POST` to `uri` with the device key, under `label` with `params`.
    pub(super) fn signed(self, uri: &str, label: &str, params: &SignatureParams) -> Self {
      let lines = self.lines();
      let message = HttpMessage {
        method: "POST",
        target_uri: uri,
        headers: &lines,
      };
      let base = signature_base(&message, params).unwrap();
      let signature = device()
        .sign(base.as_bytes(), keris_core::HTTPSIG_CONTEXT.as_bytes())
        .unwrap();
      let input = signature_input_field(label, params).unwrap();
      let field = signature_field(label, &signature).unwrap();
      self.with("Signature-Input", &input).with("Signature", &field)
    }
  }

  /// The parameters the specification requires, for the vector device key.
  pub(super) fn params(components: &[&str], created: i64) -> SignatureParams {
    SignatureParams::new(components.iter().copied())
      .integer("created", created)
      .string("keyid", &device().kid().to_string())
      .string("tag", "vnd.elide.cloud")
  }

  /// [`NOW`] as a Structured Fields Integer.
  pub(super) fn now() -> i64 {
    i64::try_from(NOW).unwrap()
  }

  pub(super) const COVERED: [&str; 4] = ["@method", "@target-uri", "authorization", "content-digest"];

  /// A correctly signed request for `token`, with the body.
  pub(super) fn signed_request(token: &str) -> Headers {
    Headers::unsigned(token, true).signed(PURGE, "sig1", &params(&COVERED, now()))
  }

  pub(super) fn verify_with(
    token: &str,
    headers: &Headers,
    body: Option<&[u8]>,
    key_set: &VerifiedKeySet,
    pin: &PinnedKey<'_>,
    context: &Context<'_>,
    nonce: Option<&str>,
  ) -> Result<Unconsumed<AccessTokenClaims>, VerifyError> {
    let lines = headers.lines();
    let request = SignedRequest {
      method: "POST",
      target_uri: PURGE,
      headers: &lines,
      body,
    };
    AccessToken::parse(token)?
      .verify(key_set, ISSUER, context)?
      .verify_request(pin, &request, context, nonce)
  }
}

use support::*;

#[test]
fn the_vector_base_is_rebuilt_exactly() {
  let request = &vector("token_exchange")["request"];
  let field = |name: &str| request[name].as_str().unwrap();
  let lines = [
    ("Authorization", field("authorization")),
    ("Content-Digest", field("content_digest")),
  ];
  let message = HttpMessage {
    method: field("method"),
    target_uri: field("target_uri"),
    headers: &lines,
  };
  let (label, params) = keris_core::parse_signature_input(&[field("signature_input")])
    .unwrap()
    .remove(0);
  assert_eq!(label, "sig1");
  assert_eq!(signature_base(&message, &params).unwrap(), field("signature_base"));
  // The minter builds the same base and `Signature-Input`.
  let kid = text("/device_key/kid").parse().unwrap();
  let unsigned = RequestSignatureBuilder::new(NOW)
    .build(&kid, keris_core::Algorithm::Es256MlDsa87, &message)
    .unwrap();
  assert_eq!(unsigned.signature_base(), field("signature_base").as_bytes());
  assert_eq!(unsigned.signature_input(), field("signature_input"));
  assert_eq!(field("authorization"), format!("Bearer {}", access_token()));
  assert_eq!(field("content_digest"), DIGEST);
  // The token parses, and names the vector issuer key.
  let token = AccessToken::parse(access_token()).unwrap();
  assert_eq!(token.kid().to_string(), "srv-sig-2026-12");
}

#[test]
fn parse_refuses_other_tokens() {
  assert_eq!(
    AccessToken::parse(text("/tier3_device_token/token")).unwrap_err(),
    VerifyError::TypeMismatch
  );
  assert_eq!(AccessToken::parse("a.b").unwrap_err(), VerifyError::Malformed);
  let (header, rest) = access_token().split_once('.').unwrap();
  let swap = |from: &str, to: &str| {
    let json = String::from_utf8(base64url::decode(header).unwrap()).unwrap();
    format!("{}.{rest}", base64url::encode(json.replacen(from, to, 1).as_bytes()))
  };
  assert_eq!(
    AccessToken::parse(&swap("ES384+ML-DSA-87", "ES256+ML-DSA-87")).unwrap_err(),
    VerifyError::Algorithm
  );
  assert_eq!(
    AccessToken::parse(&swap(
      "srv-sig-2026-12",
      "dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg"
    ))
    .unwrap_err(),
    VerifyError::UnknownKey
  );
}

mod signed {
  // A glob import of the parent would make `test` ambiguous in a JS host; name it here too.
  use super::*;
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  #[cfg_attr(
    miri,
    ignore = "ES384 and ML-DSA under Miri take minutes per operation; cryptographic backends are tested natively and on WASM"
  )]
  fn the_vector_request_verifies_with_every_backend() {
    let request = &vector("token_exchange")["request"];
    let field = |name: &str| request[name].as_str().unwrap();
    let headers = Headers::unsigned(access_token(), true)
      .with("Signature-Input", field("signature_input"))
      .with("Signature", field("signature"));
    let device = device();
    let key_set = key_set();
    for &backend in MlDsaBackend::ALL {
      let context = Context::new(NOW, ADMIN).with_ml_dsa(backend);
      let unconsumed = verify_with(
        access_token(),
        &headers,
        Some(BODY),
        &key_set,
        &pin(device.public_key()),
        &context,
        None,
      )
      .unwrap();
      let replay = unconsumed.replay_key();
      assert_eq!(replay.typ, TokenType::AccessToken);
      assert_eq!(replay.record_until, IAT + 65 + 60);
      let verified = unconsumed.consumed(true).unwrap();
      assert_eq!(verified.claims().scope, "admin:cache.purge");
      assert_eq!(verified.claims().cnf_kid, device.kid());
    }
    // The second use is the caller's to refuse, through the `jti` record.
    let again = verify_with(
      access_token(),
      &headers,
      Some(BODY),
      &key_set,
      &pin(device.public_key()),
      &Context::new(NOW, ADMIN),
      None,
    )
    .unwrap();
    assert_eq!(again.consumed(false).unwrap_err(), VerifyError::Replay);
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "ES384 and ML-DSA under Miri take minutes per operation; cryptographic backends are tested natively and on WASM"
  )]
  fn the_minter_signs_what_the_verifier_accepts() {
    let device = device();
    let key_set = key_set();
    let context = Context::new(NOW, ADMIN);
    for (body, nonce) in [(Some(BODY), None), (None, None), (Some(BODY), Some("n-0S6_WzA2Mj"))] {
      let unsigned = Headers::unsigned(access_token(), body.is_some());
      let lines = unsigned.lines();
      let message = HttpMessage {
        method: "POST",
        target_uri: PURGE,
        headers: &lines,
      };
      let mut builder = RequestSignatureBuilder::new(NOW);
      if let Some(nonce) = nonce {
        builder = builder.nonce(nonce);
      }
      let signature = builder
        .build(&device.kid(), device.alg(), &message)
        .unwrap()
        .sign_with(&device)
        .unwrap();
      let headers = unsigned
        .clone()
        .with("Signature-Input", &signature.signature_input)
        .with("Signature", &signature.signature);
      let result = verify_with(
        access_token(),
        &headers,
        body,
        &key_set,
        &pin(device.public_key()),
        &context,
        nonce,
      );
      assert!(result.is_ok(), "{body:?} {nonce:?}: {result:?}");
    }
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "ES384 and ML-DSA under Miri take minutes per operation; cryptographic backends are tested natively and on WASM"
  )]
  fn the_issuer_side_is_checked() {
    let device = device();
    let key_set = key_set();
    let pin = pin(device.public_key());
    let check = |token: &str, now: u64| {
      let headers = signed_request(token);
      verify_with(
        token,
        &headers,
        Some(BODY),
        &key_set,
        &pin,
        &Context::new(now, ADMIN),
        None,
      )
      .map(|_| ())
    };
    // A token minted here verifies like the vector.
    assert_eq!(check(&mint("srv-sig-2026-12", |_| {}), NOW), Ok(()));
    let other: keris_core::CompositeKeyId = "dk:melX--GU1RhCBKqF7mIhFLBBI10YOzZvHWur4NmD_No".parse().unwrap();
    for (edit, error) in [
      (
        Box::new(|c: &mut AccessTokenClaims| c.iss = "https://evil.example".to_owned())
          as Box<dyn Fn(&mut AccessTokenClaims)>,
        VerifyError::Issuer,
      ),
      (
        Box::new(|c| c.aud = "https://cache.elide.cloud".to_owned()),
        VerifyError::Audience,
      ),
      (Box::new(|c| c.exp = c.iat + 61), VerifyError::Time),
      (Box::new(|c| c.iat = NOW + 61), VerifyError::Time),
      (Box::new(move |c| c.client_id = other), VerifyError::Binding),
      (Box::new(move |c| c.cnf_kid = other), VerifyError::Binding),
    ] {
      assert_eq!(check(&mint("srv-sig-2026-12", edit), NOW), Err(error));
    }
    // Expired by more than the skew.
    assert_eq!(check(access_token(), IAT + 65 + 61), Err(VerifyError::Time));
    // An issuer key the set does not hold.
    assert_eq!(
      check(&mint("srv-sig-2027-03", |_| {}), NOW),
      Err(VerifyError::UnknownKey)
    );
    // A key set past its `exp` is not used.
    let set_exp = key_set.exp();
    assert_eq!(check(access_token(), set_exp + 61), Err(VerifyError::UnknownKey));
    // Either signature part flipped.
    for index in [0, 96 + 10] {
      let (input, signature) = access_token().rsplit_once('.').unwrap();
      let mut signature = base64url::decode(signature).unwrap();
      signature[index] ^= 1;
      let token = format!("{input}.{}", base64url::encode(&signature));
      assert_eq!(check(&token, NOW), Err(VerifyError::Signature), "{index}");
    }
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "ES384 and ML-DSA under Miri take minutes per operation; cryptographic backends are tested natively and on WASM"
  )]
  fn a_rotated_key_set_signed_here_verifies() {
    // The issuer key under a new `kid`, in a set the vector roots sign: rotation, as the
    // issuer's offline step would publish it.
    let current = key_set();
    let next: ServerKeyId = "srv-sig-2027-03".parse().unwrap();
    let issuer = current.issuer_keys()[0].key().clone();
    let set = KeySet::new(
      IAT,
      IAT + 86_400,
      vec![current.issuer_keys()[0].clone(), IssuerKey::new(next, issuer).unwrap()],
      Vec::new(),
    )
    .unwrap();
    let document = sign_key_set(&set);
    let rotated = KeySetDocument::parse(document.as_bytes())
      .unwrap()
      .verify(&roots(), NOW, Some(current.iat()))
      .unwrap();
    let device = device();
    let token = mint("srv-sig-2027-03", |_| {});
    let headers = signed_request(&token);
    let context = Context::new(NOW, ADMIN);
    assert!(
      verify_with(
        &token,
        &headers,
        Some(BODY),
        &rotated,
        &pin(device.public_key()),
        &context,
        None
      )
      .is_ok()
    );
    // The current set does not know the new key.
    assert_eq!(
      verify_with(
        &token,
        &headers,
        Some(BODY),
        &current,
        &pin(device.public_key()),
        &context,
        None
      )
      .unwrap_err(),
      VerifyError::UnknownKey
    );
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "ES384 and ML-DSA under Miri take minutes per operation; cryptographic backends are tested natively and on WASM"
  )]
  fn the_request_signature_is_checked() {
    let device = device();
    let key_set = key_set();
    let token = access_token();
    let pin = pin(device.public_key());
    let context = Context::new(NOW, ADMIN);
    let check = |headers: &Headers, body: Option<&[u8]>, nonce: Option<&str>| {
      verify_with(token, headers, body, &key_set, &pin, &context, nonce).map(|_| ())
    };
    let good = signed_request(token);
    assert_eq!(check(&good, Some(BODY), None), Ok(()));
    let now = now();
    let sign = |headers: Headers, params: &SignatureParams| headers.signed(PURGE, "sig1", params);
    let unsigned = || Headers::unsigned(token, true);
    for (headers, body, nonce, error, what) in [
      // Which signature: exactly one with this specification's tag.
      (unsigned(), Some(BODY), None, VerifyError::HttpSignature, "no signature"),
      (
        good.clone().without("Signature"),
        Some(BODY),
        None,
        VerifyError::HttpSignature,
        "no Signature field",
      ),
      (
        sign(unsigned(), &params(&COVERED, now)).signed(PURGE, "sig2", &params(&COVERED, now)),
        Some(BODY),
        None,
        VerifyError::HttpSignature,
        "two tagged signatures",
      ),
      (
        sign(
          unsigned(),
          &SignatureParams::new(COVERED)
            .integer("created", now)
            .string("keyid", &device.kid().to_string())
            .string("tag", "other"),
        ),
        Some(BODY),
        None,
        VerifyError::HttpSignature,
        "another tag",
      ),
      (
        good.clone().replace("Signature-Input", "sig1=(\"@method\";sf)"),
        Some(BODY),
        None,
        VerifyError::HttpSignature,
        "unsupported structured field",
      ),
      // `keyid`, the pin and the subject.
      (
        sign(
          unsigned(),
          &SignatureParams::new(COVERED)
            .integer("created", now)
            .string("keyid", "dk:melX--GU1RhCBKqF7mIhFLBBI10YOzZvHWur4NmD_No")
            .string("tag", "vnd.elide.cloud"),
        ),
        Some(BODY),
        None,
        VerifyError::Binding,
        "keyid of another key",
      ),
      // Components and parameters.
      (
        sign(unsigned(), &params(&COVERED[..3], now)),
        Some(BODY),
        None,
        VerifyError::HttpSignature,
        "content-digest not covered",
      ),
      (
        sign(unsigned(), &params(&["@method", "@target-uri", "content-digest"], now)),
        Some(BODY),
        None,
        VerifyError::HttpSignature,
        "authorization not covered",
      ),
      (
        sign(unsigned(), &params(&COVERED, now - 61)),
        Some(BODY),
        None,
        VerifyError::HttpSignature,
        "created too old",
      ),
      (
        sign(unsigned(), &params(&COVERED, now + 61)),
        Some(BODY),
        None,
        VerifyError::HttpSignature,
        "created in the future",
      ),
      (
        sign(unsigned(), &params(&COVERED, now).string("alg", "ecdsa-p256-sha256")),
        Some(BODY),
        None,
        VerifyError::HttpSignature,
        "alg present",
      ),
      (
        sign(unsigned(), &params(&COVERED, now).string("extra", "x")),
        Some(BODY),
        None,
        VerifyError::HttpSignature,
        "unknown parameter",
      ),
      (
        sign(unsigned(), &params(&COVERED, now).integer("expires", now - 61)),
        Some(BODY),
        None,
        VerifyError::HttpSignature,
        "expired",
      ),
      (
        good.clone(),
        Some(BODY),
        Some("n-0S6_WzA2Mj"),
        VerifyError::HttpSignature,
        "nonce missing",
      ),
      (
        sign(unsigned(), &params(&COVERED, now).string("nonce", "other")),
        Some(BODY),
        Some("n-0S6_WzA2Mj"),
        VerifyError::HttpSignature,
        "another nonce",
      ),
      // The signature itself.
      (
        good.clone().replace("Authorization", &format!("bearer {token}")),
        Some(BODY),
        None,
        VerifyError::HttpSignature,
        "covered field changed",
      ),
      (
        good.clone().replace("Signature", "sig1=:AAAA:"),
        Some(BODY),
        None,
        VerifyError::HttpSignature,
        "signature of the wrong length",
      ),
      // `Authorization` and the body.
      (
        sign(Headers::unsigned("other.token.value", true), &params(&COVERED, now)),
        Some(BODY),
        None,
        VerifyError::Request,
        "Authorization carries another token",
      ),
      (
        sign(unsigned().with("Authorization", "Bearer x"), &params(&COVERED, now)),
        Some(BODY),
        None,
        VerifyError::Request,
        "two Authorization fields",
      ),
      (good.clone(), Some(b"{}"), None, VerifyError::Request, "body changed"),
      (
        sign(Headers::unsigned(token, true), &params(&COVERED[..3], now)),
        None,
        None,
        VerifyError::Request,
        "Content-Digest without a body",
      ),
    ] {
      assert_eq!(check(&headers, body, nonce), Err(error), "{what}");
    }
    // A pin that is not live, or another account's.
    let revoked = PinnedKey { revoked: true, ..pin };
    let expired = PinnedKey { expires_at: NOW, ..pin };
    let other = PinnedKey {
      sub: Subject::github(1).unwrap(),
      ..pin
    };
    for (pin, error) in [
      (revoked, VerifyError::UnknownKey),
      (expired, VerifyError::UnknownKey),
      (other, VerifyError::Subject),
    ] {
      assert_eq!(
        verify_with(token, &good, Some(BODY), &key_set, &pin, &context, None).unwrap_err(),
        error
      );
    }
    // The scheme is case-insensitive; the label is the signer's choice.
    let lower = sign(
      Headers::unsigned(token, true).replace("Authorization", &format!("bearer {token}")),
      &params(&COVERED, now),
    );
    assert_eq!(check(&lower, Some(BODY), None), Ok(()));
    let labelled = Headers::unsigned(token, true).signed(PURGE, "elide", &params(&COVERED, now));
    assert_eq!(check(&labelled, Some(BODY), None), Ok(()));
    // Another application's signature beside ours is ignored.
    let beside = good.signed(
      PURGE,
      "proxy",
      &SignatureParams::new(["@method"])
        .integer("created", now)
        .string("keyid", "proxy-key"),
    );
    assert_eq!(check(&beside, Some(BODY), None), Ok(()));
  }
}
