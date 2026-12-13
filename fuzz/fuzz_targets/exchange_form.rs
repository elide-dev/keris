#![no_main]

//! The issuer's token exchange form parser: nothing may panic, and what it accepts must carry
//! the token exchange grant's required parameters.

use keris_issuer::ExchangeRequest;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  if let Ok(request) = ExchangeRequest::parse_form(data) {
    assert!(data.len() <= keris_issuer::exchange::MAX_EXCHANGE_BODY_BYTES);
    assert!(!request.scope().is_empty());
    let _ = request.sudo_kid();
  }
});
