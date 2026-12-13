#![no_main]

use keris_core::{Compact, MAX_ENROLLMENT_BYTES, MAX_TOKEN_BYTES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  let Ok(token) = core::str::from_utf8(data) else { return };
  let Ok(enrollment) = Compact::split_enrollment(token) else { return };
  assert!(token.len() <= MAX_ENROLLMENT_BYTES);
  assert_eq!(enrollment.byte_len(), token.len());
  let Ok(compact) = Compact::split(token) else {
    assert!(token.len() > MAX_TOKEN_BYTES);
    return;
  };
  assert_eq!(compact, enrollment);
  // Whatever is accepted must be within the limit and must reassemble to the input exactly.
  assert!(token.len() <= MAX_TOKEN_BYTES);
  assert_eq!(format!("{}.{}", compact.signing_input(), compact.signature()), token);
  assert_eq!(format!("{}.{}", compact.header(), compact.payload()), compact.signing_input());
});
