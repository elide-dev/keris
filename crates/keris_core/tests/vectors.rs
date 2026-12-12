//! The committed specification vectors, as the first interoperability check.

use base64ct::{Base64, Encoding};
use keris_core::claims::{
  AccessTokenClaims, DeviceClaims, DpopProofClaims, EnrollmentClaims, SshClaims, SudoClaims, SudoRequest,
};
use keris_core::{
  Algorithm, Claims, Compact, CompositePublicKey, Confirmation, ContentDigest, ENCAPSULATED_KEY_LEN, EcPublicJwk,
  EncryptedPayload, EnrollmentResponse, KeyRole, Kid, MAX_TOKEN_BYTES, MlDsa87PublicJwk, Namespace,
  PLAINTEXT_PADDING_BLOCK, ProtectedHeader, SshPublicKey, SshSig, TokenType, ath, check_plaintext, decode_unverified,
  peek_type, x5t_s256,
};
use serde_json::Value;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

// Compiled in, so the test also runs under Miri's filesystem isolation.
const VECTORS: &str = include_str!("../../../vectors/elide-cloud-token-vectors.json");

/// Helpers that may fail loudly, as tests may (`clippy.toml` allows it only in test code).
#[cfg(test)]
mod support {
  use super::*;

  pub(super) fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
  }

  /// An object holding only the named top-level members of the vector file, each parsed from its
  /// own text: under Miri, parsing the whole 157 KB file costs about 15 s on CI.
  pub(super) fn members(names: &[&str]) -> Value {
    let mut object = serde_json::Map::new();
    for &name in names {
      let (_, rest) = VECTORS.split_once(&format!("\n  \"{name}\": ")).unwrap();
      let text = rest
        .split_once("\n  \"")
        .map_or_else(|| rest.rsplit_once("\n}").unwrap().0, |(member, _)| member);
      let value = serde_json::from_str(text.trim_end().trim_end_matches(',')).unwrap();
      object.insert(name.to_owned(), value);
    }
    Value::Object(object)
  }

  pub(super) fn tokens(value: &Value, path: &str, out: &mut Vec<(String, String)>) {
    let Value::Object(map) = value else { return };
    for (key, child) in map {
      match child {
        Value::String(token) if key == "token" => out.push((path.to_owned(), token.clone())),
        _ => tokens(child, &format!("{path}/{key}"), out),
      }
    }
  }

  pub(super) fn token<'a>(vectors: &'a Value, pointer: &str) -> &'a str {
    vectors
      .pointer(&format!("{pointer}/token"))
      .and_then(Value::as_str)
      .unwrap()
  }

  pub(super) fn text<'a>(vectors: &'a Value, pointer: &str) -> &'a str {
    vectors.pointer(pointer).and_then(Value::as_str).unwrap()
  }

  pub(super) fn composite_key(vectors: &Value, pointer: &str) -> CompositePublicKey {
    let ec = EcPublicJwk::from_json(
      vectors
        .pointer(&format!("{pointer}/ec"))
        .unwrap()
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let pq = MlDsa87PublicJwk::from_json(
      vectors
        .pointer(&format!("{pointer}/pq"))
        .unwrap()
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    CompositePublicKey::new(Algorithm::Es256MlDsa87, ec, pq).unwrap()
  }

  /// Decodes a vector token as `C`, and checks that the typed header and claims re-encode to
  /// exactly the original segments, and agree with the vector's decoded `header` and `payload`.
  pub(super) fn round_trip<C: Claims>(vectors: &Value, pointer: &str) -> (C::Header, C, Vec<u8>) {
    let token = token(vectors, pointer);
    let compact = Compact::split(token).unwrap();
    assert_eq!(peek_type(&compact), Ok(C::TOKEN_TYPE), "{pointer}");
    let decoded = decode_unverified::<C>(&compact).unwrap_or_else(|e| panic!("{pointer}: {e}"));
    assert_eq!(decoded.header().encode(), compact.header(), "{pointer} header");
    assert_eq!(
      decoded.claims().encode().unwrap(),
      compact.payload(),
      "{pointer} payload"
    );
    let header: Value = serde_json::from_str(&decoded.header().to_json()).unwrap();
    assert_eq!(
      &header,
      vectors.pointer(&format!("{pointer}/header")).unwrap(),
      "{pointer} header"
    );
    let payload: Value = serde_json::from_str(&decoded.claims().to_json().unwrap()).unwrap();
    assert_eq!(
      &payload,
      vectors.pointer(&format!("{pointer}/payload")).unwrap(),
      "{pointer} payload"
    );
    decoded.into_parts()
  }
}

use support::{composite_key, members, round_trip, text, token, tokens, vectors};

#[test]
fn every_vector_token_is_well_framed() {
  let mut found = Vec::new();
  tokens(&vectors(), "", &mut found);
  // Nine, plus an SSH token for each of the six other SSH key types, two FIDO tokens without
  // user presence, and the token exchange's sudo token and access token.
  assert_eq!(found.len(), 19, "the vector file holds nineteen tokens and proofs");
  for (path, token) in found {
    assert!(token.len() <= MAX_TOKEN_BYTES, "{path} is over the size limit");
    let compact = Compact::split(&token).unwrap_or_else(|error| panic!("{path}: {error}"));
    assert_eq!(format!("{}.{}", compact.signing_input(), compact.signature()), token);
  }
}

#[test]
fn every_vector_token_round_trips_through_its_types() {
  // Under Miri, only the small tokens: each composite token costs 30 to 50 s there on CI, and each
  // already round-trips under Miri in one test of its own (the device token in
  // `mtls_thumbprint_recomputes`, the sudo token in `content_digest_recomputes_from_the_body`, the
  // `epy` device token in `the_epy_vector_has_the_layout_the_spec_requires`), while
  // `claims::enrollment::tests::round_trips` covers the enrollment claims.
  let v = if cfg!(miri) {
    members(&["tier1_ssh_token", "tier2_dpop", "ssh_key_types"])
  } else {
    vectors()
  };
  let (_, ssh, _) = round_trip::<SshClaims>(&v, "/tier1_ssh_token");
  assert_eq!(ssh.check_lifetime(), Ok(()));
  assert_eq!(ssh.cnf, None);
  let (_, bound, _) = round_trip::<SshClaims>(&v, "/tier2_dpop/bound_ssh_token");
  assert_eq!(bound.max_lifetime(), 86_400);
  assert_eq!(bound.check_lifetime(), Ok(()));
  round_trip::<DpopProofClaims>(&v, "/tier2_dpop/proof");
  if !cfg!(miri) {
    let (_, enrollment, _) = round_trip::<EnrollmentClaims>(&v, "/enrollment_statement");
    assert_eq!(enrollment.check_lifetime(), Ok(()));
    for pointer in [
      "/enrollment_pop_device_token",
      "/tier3_device_token",
      "/mtls/bound_device_token",
    ] {
      let (_, device, _) = round_trip::<DeviceClaims>(&v, pointer);
      assert_eq!(device.check_lifetime(), Ok(()), "{pointer}");
    }
    let (_, sudo, _) = round_trip::<SudoClaims>(&v, "/tier4_sudo_token");
    assert_eq!(sudo.check_lifetime(), Ok(()));
    let (_, exchange, _) = round_trip::<SudoClaims>(&v, "/token_exchange/exchange_sudo_token");
    assert_eq!(exchange.check_lifetime(), Ok(()));
    let (header, access, _) = round_trip::<AccessTokenClaims>(&v, "/token_exchange/access_token");
    assert_eq!(access.check_lifetime(), Ok(()));
    assert_eq!(access.client_id, access.cnf_kid);
    assert_eq!(header.kid().to_string(), "srv-sig-2026-12");
  }
  // One SSH token per other SSH key type; its key parses, matches `kid` and `alg`, and is the
  // SSHSIG's key. Every key parses under Miri; the token round trip there is for one ECDSA and one
  // FIDO key, since the six tokens share the SSHSIG path.
  let types = v.pointer("/ssh_key_types").and_then(Value::as_object).unwrap();
  for (alg, vector) in types.iter().filter(|(name, _)| *name != "no_user_presence") {
    let key: SshPublicKey = vector["public_key"].as_str().unwrap().parse().unwrap();
    assert_eq!(key.algorithm().as_str(), alg.as_str());
    assert_eq!(key.fingerprint().to_string(), vector["fingerprint"].as_str().unwrap());
    if cfg!(miri) && !["SSHSIG-ECDSA-P256", "SSHSIG-SK-ED25519"].contains(&alg.as_str()) {
      continue;
    }
    let (header, claims, signature) = round_trip::<SshClaims>(&v, &format!("/ssh_key_types/{alg}"));
    assert_eq!(claims.check_lifetime(), Ok(()), "{alg}");
    assert_eq!(header.alg().as_str(), alg.as_str());
    assert_eq!(key.algorithm(), header.alg(), "{alg}");
    assert_eq!(*header.kid(), Kid::Ssh(key.fingerprint()), "{alg}");
    assert_eq!(SshSig::parse(&signature).unwrap().public_key(), &key, "{alg}");
  }
  assert_eq!(types.len(), 7);
}

#[test]
fn the_epy_vector_has_the_layout_the_spec_requires() {
  let v = members(&["epy"]);
  let (_, device, _) = round_trip::<DeviceClaims>(&v, "/epy/device_token");
  let value = device.epy.unwrap();
  assert_eq!(value, text(&v, "/epy/epy"));
  let parts = EncryptedPayload::parse(&value).unwrap();
  let header = parts.header().unwrap();
  // The header is bound to the outer token, and re-encodes to the exact aad.
  assert_eq!(header.sub, device.sub);
  assert_eq!(header.jti, device.jti);
  assert_eq!(header.cnf_kid.to_string(), text(&v, "/epy/device_token/header/kid"));
  assert_eq!(header.aad().unwrap().as_bytes(), parts.aad());
  assert_eq!(header.psk_id, text(&v, "/epy/psk_id"));
  assert_eq!(header.psk_id_bytes().unwrap().len(), 16);
  assert_eq!(parts.encapsulated_key().unwrap().len(), ENCAPSULATED_KEY_LEN);
  // 64 bytes of padded plaintext and a 16-byte AES-GCM tag.
  assert_eq!(parts.ciphertext().unwrap().len(), 64 + 16);
  let plaintext = text(&v, "/epy/plaintext");
  assert_eq!(plaintext.len() % PLAINTEXT_PADDING_BLOCK, 0);
  assert!(check_plaintext(plaintext.as_bytes()).is_ok());
}

#[test]
#[cfg_attr(
  miri,
  ignore = "repeats the 12 KB enrollment round trip, which takes minutes under Miri; the parsers run there in `every_vector_token_round_trips_through_its_types` and `enrollment_response::tests`"
)]
fn the_epy_enrollment_response_delivers_the_vector_secret() {
  let v = vectors();
  let response = text(&v, "/epy/enrollment_response");
  let parsed = EnrollmentResponse::from_json(response.as_bytes()).unwrap();
  // It names the keys and account the enrollment statement enrolled.
  let (_, statement, _) = round_trip::<EnrollmentClaims>(&v, "/enrollment_statement");
  let dk = statement.keys.dk.kid(KeyRole::Device);
  let sk = statement.keys.sk.kid(KeyRole::Sudo);
  assert_eq!(parsed.check(&statement.sub, &dk, &sk, statement.iat), Ok(()));
  assert_eq!(parsed.dk.to_string(), text(&v, "/epy/header/cnf/kid"));
  assert_eq!(parsed.preferred_username, statement.preferred_username);
  let secret = parsed.into_secret().unwrap();
  assert_eq!(secret.psk_id(), text(&v, "/epy/psk_id"));
  assert_eq!(secret.psk_id(), text(&v, "/epy/header/psk_id"));
  assert_eq!(
    keris_core::base64url::encode(secret.secret().expose()),
    text(&v, "/epy/device_secret")
  );
}

#[test]
#[cfg_attr(
  miri,
  ignore = "decodes all seventeen tokens six times over, which takes minutes under Miri; `token::tests::the_expected_type_is_enforced` covers the refusal there"
)]
fn vector_tokens_are_refused_as_any_other_type() {
  let v = vectors();
  let mut found = Vec::new();
  tokens(&v, "", &mut found);
  for (path, token) in found {
    let compact = Compact::split(&token).unwrap();
    let typ = peek_type(&compact).unwrap();
    let accepted = [
      (TokenType::Ssh, decode_unverified::<SshClaims>(&compact).is_ok()),
      (
        TokenType::Enrollment,
        decode_unverified::<EnrollmentClaims>(&compact).is_ok(),
      ),
      (TokenType::Device, decode_unverified::<DeviceClaims>(&compact).is_ok()),
      (TokenType::Sudo, decode_unverified::<SudoClaims>(&compact).is_ok()),
      (
        TokenType::DpopProof,
        decode_unverified::<DpopProofClaims>(&compact).is_ok(),
      ),
      (
        TokenType::AccessToken,
        decode_unverified::<AccessTokenClaims>(&compact).is_ok(),
      ),
    ];
    for (as_type, ok) in accepted {
      assert_eq!(ok, as_type == typ, "{path} as {as_type}");
    }
  }
}

#[test]
#[cfg_attr(
  miri,
  ignore = "parses the ML-DSA-87 keys six times and repeats the enrollment round trip, which takes minutes under Miri; the parsers run there in `every_vector_token_round_trips_through_its_types`"
)]
fn key_ids_recompute_from_the_public_keys() {
  let v = vectors();
  for (pointer, role) in [("/device_key", KeyRole::Device), ("/sudo_key", KeyRole::Sudo)] {
    let key = composite_key(&v, pointer);
    assert_eq!(
      key.kid(role).to_string(),
      text(&v, &format!("{pointer}/kid")),
      "{pointer}"
    );
  }
  // The enrollment statement carries the same keys, and its device token is signed by `dk`.
  let (_, enrollment, _) = round_trip::<EnrollmentClaims>(&v, "/enrollment_statement");
  assert_eq!(enrollment.keys.dk, composite_key(&v, "/device_key"));
  assert_eq!(enrollment.keys.sk, composite_key(&v, "/sudo_key"));
  let (header, _, _) = round_trip::<DeviceClaims>(&v, "/enrollment_pop_device_token");
  assert_eq!(header.kid(), &Kid::Composite(enrollment.keys.dk.kid(KeyRole::Device)));
  let (header, _, _) = round_trip::<SudoClaims>(&v, "/tier4_sudo_token");
  assert_eq!(header.kid(), &Kid::Composite(enrollment.keys.sk.kid(KeyRole::Sudo)));
}

#[test]
fn ssh_fingerprint_and_sshsig_signatures() {
  // Under Miri, without the 10.5 KB enrollment statement, about 50 s there on CI: the two SSH
  // tokens take the same SSHSIG path, and `sshsig` unit tests cover the `enroll` namespace.
  let v = if cfg!(miri) {
    members(&["ssh_public_key", "ssh_fingerprint", "tier1_ssh_token", "tier2_dpop"])
  } else {
    vectors()
  };
  let key = SshPublicKey::from_openssh(text(&v, "/ssh_public_key")).unwrap();
  assert_eq!(key.fingerprint().to_string(), text(&v, "/ssh_fingerprint"));
  assert_eq!(key.algorithm(), Algorithm::SshsigEd25519);

  let check = |pointer: &str, namespace: Namespace, typ: TokenType| {
    let compact = Compact::split(token(&v, pointer)).unwrap();
    let sig = match typ {
      TokenType::Ssh => decode_unverified::<SshClaims>(&compact).unwrap().sshsig(),
      _ => decode_unverified::<EnrollmentClaims>(&compact).unwrap().sshsig(),
    }
    .unwrap_or_else(|e| panic!("{pointer}: {e}"));
    assert_eq!(sig.namespace(), namespace, "{pointer}");
    assert_eq!(sig.hash_algorithm(), "sha512");
    assert_eq!(sig.public_key(), &key);
    assert_eq!(sig.signature().algorithm(), b"ssh-ed25519");
    assert_eq!(sig.signature().signature().len(), 64);
    // Re-encoding reproduces the signature bytes exactly.
    let raw = keris_core::base64url::decode(compact.signature()).unwrap();
    assert_eq!(sig.to_bytes(), raw);
  };
  check("/tier1_ssh_token", Namespace::Jwt, TokenType::Ssh);
  check("/tier2_dpop/bound_ssh_token", Namespace::Jwt, TokenType::Ssh);
  if !cfg!(miri) {
    check("/enrollment_statement", Namespace::Enroll, TokenType::Enrollment);
  }
}

#[test]
fn composite_signatures_split_by_algorithm() {
  let v = if cfg!(miri) {
    members(&["tier3_device_token", "tier4_sudo_token"])
  } else {
    vectors()
  };
  // Under Miri, one token of each type: the other two device tokens split the same way.
  let tokens: &[&str] = if cfg!(miri) {
    &["/tier3_device_token", "/tier4_sudo_token"]
  } else {
    &[
      "/enrollment_pop_device_token",
      "/tier3_device_token",
      "/tier4_sudo_token",
      "/mtls/bound_device_token",
    ]
  };
  for &pointer in tokens {
    let compact = Compact::split(token(&v, pointer)).unwrap();
    let typ = peek_type(&compact).unwrap();
    let (ecdsa, ml_dsa) = match typ {
      TokenType::Sudo => {
        let t = decode_unverified::<SudoClaims>(&compact).unwrap();
        let s = t.composite_signature().unwrap();
        (s.ecdsa().len(), s.ml_dsa().len())
      }
      _ => {
        let t = decode_unverified::<DeviceClaims>(&compact).unwrap();
        let s = t.composite_signature().unwrap();
        (s.ecdsa().len(), s.ml_dsa().len())
      }
    };
    assert_eq!((ecdsa, ml_dsa), (64, 4627), "{pointer}");
  }
}

#[test]
fn dpop_binding_values_recompute() {
  let v = members(&["tier2_dpop"]);
  let bound_token = token(&v, "/tier2_dpop/bound_ssh_token");
  let (_, bound, _) = round_trip::<SshClaims>(&v, "/tier2_dpop/bound_ssh_token");
  let (header, proof, signature) = round_trip::<DpopProofClaims>(&v, "/tier2_dpop/proof");
  let Some(Confirmation::Jkt(jkt)) = bound.cnf else {
    panic!("bound token has no cnf.jkt")
  };
  assert_eq!(header.jwk().thumbprint(), jkt);
  assert_eq!(
    header.jwk().jkt(),
    text(&v, "/tier2_dpop/bound_ssh_token/payload/cnf/jkt")
  );
  assert_eq!(proof.ath, ath(bound_token));
  assert_eq!(signature.len(), 64, "an ES256 signature is fixed-width R || S");
}

#[test]
fn mtls_thumbprint_recomputes() {
  let v = members(&["mtls"]);
  let der = Base64::decode_vec(text(&v, "/mtls/certificate_der_base64")).unwrap();
  let x5t = x5t_s256(&der);
  assert_eq!(x5t, text(&v, "/mtls/x5t#S256"));
  let (_, claims, _) = round_trip::<DeviceClaims>(&v, "/mtls/bound_device_token");
  assert_eq!(claims.cnf.map(|c| c.encoded()), Some(x5t));
  assert!(matches!(claims.cnf, Some(Confirmation::X5tS256(_))));
}

#[test]
fn content_digest_recomputes_from_the_body() {
  let v = members(&["tier4_request", "tier4_sudo_token"]);
  let digest = ContentDigest::of(text(&v, "/tier4_request/body").as_bytes());
  assert_eq!(digest.to_string(), text(&v, "/tier4_request/content_digest"));
  let (_, sudo, _) = round_trip::<SudoClaims>(&v, "/tier4_sudo_token");
  let SudoRequest::Direct { content_digest, .. } = sudo.request else {
    panic!("not the direct form")
  };
  assert_eq!(content_digest, Some(digest));
}
