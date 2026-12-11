#![no_main]

use keris_core::{Compact, MAX_TOKEN_BYTES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  let Ok(token) = core::str::from_utf8(data) else { return };
  let Ok(compact) = Compact::split(token) else { return };
  // Whatever is accepted must be within the limit and must reassemble to the input exactly.
  assert!(token.len() <= MAX_TOKEN_BYTES);
  assert_eq!(format!("{}.{}", compact.signing_input(), compact.signature()), token);
  assert_eq!(format!("{}.{}", compact.header(), compact.payload()), compact.signing_input());
});
