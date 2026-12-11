//! Property tests for the compact JWS framing.

use keris_core::{Compact, FramingError, MAX_TOKEN_BYTES, TokenType};
use proptest::prelude::*;
// In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

/// Miri and WASM have no filesystem by default, so failure seeds are only persisted in native runs.
fn config() -> ProptestConfig {
  if cfg!(any(miri, target_family = "wasm")) {
    ProptestConfig {
      failure_persistence: None,
      ..ProptestConfig::default()
    }
  } else {
    ProptestConfig::default()
  }
}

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
    if Compact::split(&token).is_ok() {
      prop_assert!(token.len() <= MAX_TOKEN_BYTES);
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
