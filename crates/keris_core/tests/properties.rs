//! Property tests: round trips for every encoder, and "never panics" for every parser.

use keris_core::claims::{AccessTokenClaims, DeviceClaims, DpopProofClaims, EnrollmentClaims, SshClaims, SudoClaims};
use keris_core::{
  Algorithm, Claims, Compact, CompositeSignature, ContentDigest, DpopHeader, EncryptedPayload, EpyHeader, FramingError,
  JwsHeader, Kid, MAX_TOKEN_BYTES, Namespace, ProtectedHeader, SshPublicKey, SshSig, SshSignature, Subject, TokenType,
  base64url, check_plaintext, decode_unverified, peek_type,
};
use proptest::prelude::*;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

/// The proptest configuration.
///
/// Under Miri, the case count is set here: Miri isolates the interpreted program from the host
/// environment, so `PROPTEST_CASES` never reaches it, and proptest's default of 256 cases made
/// each property test take minutes. Shrinking is off there too, since a failure under Miri is
/// reproduced natively. Miri and WASM have no filesystem by default, so failure seeds are only
/// persisted in native runs.
fn config() -> ProptestConfig {
  if cfg!(miri) {
    ProptestConfig {
      cases: MIRI_CASES,
      max_shrink_iters: 0,
      failure_persistence: None,
      ..ProptestConfig::default()
    }
  } else if cfg!(target_family = "wasm") {
    ProptestConfig {
      failure_persistence: None,
      ..ProptestConfig::default()
    }
  } else {
    ProptestConfig::default()
  }
}

/// Cases per property under Miri: enough to walk each parser's paths with arbitrary bytes, which
/// is what Miri checks for undefined behaviour; breadth comes from the native runs and fuzzing.
const MIRI_CASES: u32 = 8;

// Strategies are built from collections, not regular expressions: compiling a regex strategy
// takes minutes under Miri.
const BASE64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn text(alphabet: &'static [u8], len: std::ops::Range<usize>) -> impl Strategy<Value = String> {
  proptest::collection::vec(proptest::sample::select(alphabet), len)
    .prop_map(|bytes| bytes.into_iter().map(char::from).collect())
}

fn segment() -> impl Strategy<Value = String> {
  // Miri interprets every instruction, so it gets short segments; native runs get long ones.
  text(BASE64URL, if cfg!(miri) { 1..24 } else { 1..512 })
}

fn any_text() -> impl Strategy<Value = String> {
  proptest::collection::vec(any::<char>(), 0..64).prop_map(String::from_iter)
}

fn foreign_char() -> impl Strategy<Value = char> {
  any::<char>().prop_filter("outside the token alphabet", |c| {
    !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
  })
}

proptest! {
  #![proptest_config(config())]

  #[test]
  fn split_never_panics(token in any_text()) {
    let _ = Compact::split(&token);
  }

  #[test]
  fn well_framed_tokens_round_trip(header in segment(), payload in segment(), signature in segment()) {
    let token = format!("{header}.{payload}.{signature}");
    let compact = Compact::split(&token).unwrap();
    prop_assert_eq!(compact.header(), &header);
    prop_assert_eq!(compact.payload(), &payload);
    prop_assert_eq!(compact.signature(), &signature);
    prop_assert_eq!(compact.signing_input(), format!("{header}.{payload}"));
  }

  #[test]
  fn accepted_tokens_are_within_the_limit_and_alphabet(token in text(b"Aa0_-=+. ...", 0..64)) {
    if let Ok(compact) = Compact::split(&token) {
      prop_assert!(token.len() <= MAX_TOKEN_BYTES);
      prop_assert_eq!(Compact::split_enrollment(&token), Ok(compact));
      prop_assert_eq!(token.matches('.').count(), 2);
      prop_assert!(token.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')));
    }
  }

  #[test]
  fn a_foreign_character_is_always_rejected(header in segment(), payload in segment(), signature in segment(), foreign in foreign_char()) {
    let token = format!("{header}.{payload}{foreign}.{signature}");
    prop_assert_eq!(Compact::split(&token), Err(FramingError::Alphabet));
  }

  #[test]
  fn typ_parsing_never_panics_and_is_exact(value in any_text()) {
    if let Ok(parsed) = value.parse::<TokenType>() {
      prop_assert_eq!(parsed.as_str(), value);
    }
  }
}

fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
  proptest::collection::vec(any::<u8>(), 0..if cfg!(miri) { max.min(32) } else { max })
}

/// Text made of JSON punctuation, member names this crate looks for, and values, so that the
/// JSON parsers see mostly well-formed but wrong input rather than only syntax errors.
fn jsonish() -> impl Strategy<Value = String> {
  const PIECES: &[&str] = &[
    "{",
    "}",
    "[",
    "]",
    ",",
    ":",
    "\"",
    "\"typ\"",
    "\"alg\"",
    "\"kid\"",
    "\"jwk\"",
    "\"sub\"",
    "\"aud\"",
    "\"iat\"",
    "\"exp\"",
    "\"jti\"",
    "\"cnf\"",
    "\"jkt\"",
    "\"x5t#S256\"",
    "\"htm\"",
    "\"htu\"",
    "\"scope\"",
    "\"keys\"",
    "\"dk\"",
    "\"sk\"",
    "\"ec\"",
    "\"pq\"",
    "\"kty\"",
    "\"crv\"",
    "\"x\"",
    "\"y\"",
    "\"pub\"",
    "\"psk_id\"",
    "\"vnd.elide.cloud+jwt\"",
    "\"dpop+jwt\"",
    "\"ES256\"",
    "\"ES256+ML-DSA-87\"",
    "\"github:1\"",
    "\"EC\"",
    "\"P-256\"",
    "\"AKP\"",
    "\"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg\"",
    "0",
    "1",
    "-1",
    "1.5",
    "1e3",
    "18446744073709551616",
    "true",
    "null",
    "\"\\u0000\"",
    "\"\\ud800\"",
    " ",
  ];
  proptest::collection::vec(proptest::sample::select(PIECES), 0..if cfg!(miri) { 8 } else { 48 })
    .prop_map(|pieces| pieces.concat())
}

fn ssh_string(value: &[u8]) -> Vec<u8> {
  let mut out = u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes().to_vec();
  out.extend(value);
  out
}

proptest! {
  #![proptest_config(config())]

  #[test]
  fn base64url_round_trips(data in bytes(256)) {
    let text = base64url::encode(&data);
    prop_assert!(text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    prop_assert_eq!(base64url::decode(&text).unwrap(), data);
  }

  #[test]
  fn base64url_accepts_one_encoding_only(text in text(b"Aa9-_=+/Q", 0..16)) {
    // Whatever decodes must re-encode to exactly the input: no padding, no stray bits.
    if let Ok(data) = base64url::decode(&text) {
      prop_assert_eq!(base64url::encode(&data), text);
    }
  }

  #[test]

  #[cfg_attr(miri, ignore = "4.7 KB random inputs take minutes per case under Miri; `composite::tests::splits_and_joins` runs there")]
  fn composite_split_and_join_round_trip(signature in proptest::collection::vec(any::<u8>(), 4690..=4724)) {
    for alg in [Algorithm::Es256MlDsa87, Algorithm::Es384MlDsa87] {
      match CompositeSignature::split(alg, &signature) {
        Ok(split) => {
          prop_assert_eq!(Some(signature.len()), alg.composite_signature_len());
          prop_assert_eq!(split.to_bytes(), signature.clone());
          prop_assert_eq!(CompositeSignature::new(alg, split.ecdsa(), split.ml_dsa()), Ok(split));
        }
        Err(_) => prop_assert_ne!(Some(signature.len()), alg.composite_signature_len()),
      }
    }
  }

  #[test]
  fn sshsig_round_trips(key in proptest::array::uniform32(any::<u8>()), sig in proptest::collection::vec(any::<u8>(), 64), enroll in any::<bool>()) {
    let blob = [ssh_string(b"ssh-ed25519"), ssh_string(&key)].concat();
    let public_key = SshPublicKey::from_blob(&blob).unwrap();
    let signature = SshSignature::from_blob(&[ssh_string(b"ssh-ed25519"), ssh_string(&sig)].concat()).unwrap();
    let namespace = if enroll { Namespace::Enroll } else { Namespace::Jwt };
    let sshsig = SshSig::new(public_key, namespace, signature).unwrap();
    let bytes = sshsig.to_bytes();
    let parsed = SshSig::parse(&bytes).unwrap();
    prop_assert_eq!(parsed.to_bytes(), bytes);
    prop_assert_eq!(parsed, sshsig);
  }

  #[test]
  fn binary_parsers_never_panic(data in bytes(512)) {
    let _ = SshSig::parse(&data);
    let _ = SshPublicKey::from_blob(&data);
    let _ = SshSignature::from_blob(&data);
    let _ = check_plaintext(&data);
    let _ = EpyHeader::from_json(&data);
    for alg in Algorithm::ALL {
      let _ = CompositeSignature::split(alg, &data);
    }
  }

  #[test]
  fn sshsig_parse_never_panics_on_near_valid_input(prefix in 0usize..64, garbage in bytes(64)) {
    // A valid SSHSIG prefix followed by garbage reaches every field parser.
    let blob = [ssh_string(b"ssh-ed25519"), ssh_string(&[1; 32])].concat();
    let sig = [ssh_string(b"ssh-ed25519"), ssh_string(&[2; 64])].concat();
    let valid = [&b"SSHSIG\0\0\0\x01"[..], &ssh_string(&blob), &ssh_string(b"jwt@elide.cloud"), &ssh_string(b""), &ssh_string(b"sha512"), &ssh_string(&sig)].concat();
    let mut data = valid[..prefix.min(valid.len())].to_vec();
    data.extend(garbage);
    let _ = SshSig::parse(&data);
  }

  #[test]
  fn json_parsers_never_panic(json in jsonish()) {
    let json = json.as_bytes();
    for typ in TokenType::ALL {
      let _ = JwsHeader::from_json_as(json, typ);
      let _ = DpopHeader::from_json_as(json, typ);
    }
    let _ = SshClaims::from_json(json);
    let _ = EnrollmentClaims::from_json(json);
    let _ = DeviceClaims::from_json(json);
    let _ = SudoClaims::from_json(json);
    let _ = DpopProofClaims::from_json(json);
    let _ = AccessTokenClaims::from_json(json);
    let _ = EpyHeader::from_json(json);
    let _ = check_plaintext(json);
    let _ = keris_core::EcPublicJwk::from_json(json);
    let _ = keris_core::MlDsa87PublicJwk::from_json(json);
    let _ = keris_core::CompositePublicKey::from_json(json);
  }

  #[test]
  fn text_parsers_never_panic(value in any_text()) {
    let _ = base64url::decode(&value);
    let _ = value.parse::<Kid>();
    let _ = value.parse::<Subject>();
    let _ = value.parse::<ContentDigest>();
    let _ = value.parse::<Algorithm>();
    let _ = SshPublicKey::from_openssh(&value);
    if let Ok(epy) = EncryptedPayload::parse(&value) {
      let _ = epy.header();
      let _ = epy.encapsulated_key();
      let _ = epy.ciphertext();
    }
  }

  #[test]
  fn kid_parsing_is_exact(value in any_text()) {
    if let Ok(kid) = value.parse::<Kid>() {
      prop_assert_eq!(kid.to_string(), value);
    }
  }

  #[test]
  fn decode_unverified_never_panics(header in jsonish(), payload in jsonish(), signature in segment()) {
    let token = format!("{}.{}.{signature}", base64url::encode(header.as_bytes()), base64url::encode(payload.as_bytes()));
    if let Ok(compact) = Compact::split(&token) {
      let _ = peek_type(&compact);
      let _ = decode_unverified::<SshClaims>(&compact).map(|t| t.sshsig());
      let _ = decode_unverified::<EnrollmentClaims>(&compact).map(|t| t.sshsig());
      let _ = decode_unverified::<DeviceClaims>(&compact).map(|t| t.composite_signature().is_ok());
      let _ = decode_unverified::<SudoClaims>(&compact).map(|t| t.composite_signature().is_ok());
      let _ = decode_unverified::<DpopProofClaims>(&compact);
      let _ = decode_unverified::<AccessTokenClaims>(&compact);
    }
  }

  #[test]
  fn accepted_claims_re_encode_and_re_parse(json in jsonish()) {
    // Anything accepted serializes, and the serialization parses back to the same value.
    if let Ok(claims) = DeviceClaims::from_json(json.as_bytes()) {
      let again = claims.to_json().unwrap();
      prop_assert_eq!(DeviceClaims::from_json(again.as_bytes()).unwrap(), claims);
    }
    if let Ok(header) = JwsHeader::from_json_as(json.as_bytes(), TokenType::Device) {
      prop_assert_eq!(JwsHeader::from_json_as(header.to_json().as_bytes(), TokenType::Device).unwrap(), header);
    }
  }
}
