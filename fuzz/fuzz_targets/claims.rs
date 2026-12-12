#![no_main]

use keris_core::Claims;
use keris_core::claims::{AccessTokenClaims, DeviceClaims, DpopProofClaims, EnrollmentClaims, SshClaims, SudoClaims};
use libfuzzer_sys::fuzz_target;

/// Whatever is accepted must serialize, and the serialization must parse back to the same claims.
fn check<C: Claims + PartialEq + core::fmt::Debug>(data: &[u8]) {
  if let Ok(claims) = C::from_json(data) {
    let json = claims.to_json().expect("accepted claims serialize");
    assert_eq!(C::from_json(json.as_bytes()), Ok(claims));
  }
}

fuzz_target!(|data: &[u8]| {
  check::<SshClaims>(data);
  check::<EnrollmentClaims>(data);
  check::<DeviceClaims>(data);
  check::<SudoClaims>(data);
  check::<DpopProofClaims>(data);
  check::<AccessTokenClaims>(data);
});
