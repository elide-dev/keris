#![no_main]

use keris_core::TokenType;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  let Ok(value) = core::str::from_utf8(data) else { return };
  if let Ok(parsed) = value.parse::<TokenType>() {
    assert_eq!(parsed.as_str(), value);
  }
});
