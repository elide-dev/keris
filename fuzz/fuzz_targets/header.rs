#![no_main]

use keris_core::{DpopHeader, JwsHeader, ProtectedHeader, TokenType};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  for typ in TokenType::ALL {
    // Whatever is accepted must serialize to JSON that parses back to the same header.
    if let Ok(header) = JwsHeader::from_json_as(data, typ) {
      assert_eq!(header.typ(), typ);
      assert!(header.alg().is_valid_for(typ));
      assert_eq!(JwsHeader::from_json_as(header.to_json().as_bytes(), typ), Ok(header));
    }
    if let Ok(header) = DpopHeader::from_json_as(data, typ) {
      assert_eq!(typ, TokenType::DpopProof);
      assert_eq!(DpopHeader::from_json_as(header.to_json().as_bytes(), typ), Ok(header));
    }
  }
});
