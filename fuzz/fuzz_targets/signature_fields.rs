#![no_main]

//! The Structured Fields subset of `Signature-Input` and `Signature` (RFC 9421 section 4; RFC
//! 9651), and the signature base (RFC 9421 section 2.5). The input is field lines, one per line.
//! Nothing may panic, everything accepted must serialize back to a value that parses to itself,
//! and a base must end with the `@signature-params` line of exactly that serialization.

use keris_core::{
  HttpMessage, parse_signature, parse_signature_input, signature_base, signature_field, signature_input_field,
};
use libfuzzer_sys::fuzz_target;

const HEADERS: &[(&str, &str)] = &[
  ("Authorization", "Bearer token"),
  ("Content-Digest", "sha-512=:AAAA:"),
  ("Content-Type", "application/json"),
  ("Cache-Control", "max-age=60"),
  ("Cache-Control", " must-revalidate "),
];

fuzz_target!(|data: &[u8]| {
  let Ok(text) = core::str::from_utf8(data) else { return };
  let lines: Vec<&str> = text.split('\n').collect();
  if let Ok(members) = parse_signature_input(&lines) {
    assert!(!members.is_empty());
    for (label, params) in &members {
      let field = signature_input_field(label, params).unwrap();
      assert_eq!(
        parse_signature_input(&[&field]).unwrap(),
        vec![(label.clone(), params.clone())]
      );
      let message = HttpMessage {
        method: "POST",
        target_uri: "https://Example.com:443/a/b?c=d",
        headers: HEADERS,
      };
      if let Ok(base) = signature_base(&message, params) {
        assert!(base.is_ascii());
        let last = base.rsplit('\n').next().unwrap();
        assert_eq!(last, format!("\"@signature-params\": {}", params.serialize().unwrap()));
        assert_eq!(base.matches('\n').count(), params.components().len());
      }
    }
  }
  if let Ok(members) = parse_signature(&lines) {
    for (label, signature) in &members {
      let field = signature_field(label, signature).unwrap();
      assert_eq!(
        parse_signature(&[&field]).unwrap(),
        vec![(label.clone(), signature.clone())]
      );
    }
  }
});
