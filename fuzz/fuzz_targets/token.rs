#![no_main]

use keris_core::claims::{AccessTokenClaims, DeviceClaims, DpopProofClaims, EnrollmentClaims, SshClaims, SudoClaims};
use keris_core::{Claims, Compact, MAX_TOKEN_BYTES, decode_unverified, peek_type};
use libfuzzer_sys::fuzz_target;

fn decode<C: Claims>(compact: &Compact<'_>) -> bool {
  decode_unverified::<C>(compact).is_ok()
}

fuzz_target!(|data: &[u8]| {
  let Ok(token) = core::str::from_utf8(data) else { return };
  // Split with the larger enrollment limit: decoding must still hold every other type to 12 KB.
  let Ok(compact) = Compact::split_enrollment(token) else { return };
  let typ = peek_type(&compact);
  if let Ok(t) = decode_unverified::<SshClaims>(&compact) {
    let _ = t.sshsig();
  }
  if let Ok(t) = decode_unverified::<EnrollmentClaims>(&compact) {
    let _ = t.sshsig();
    let _ = t.composite_signature();
  }
  if let Ok(t) = decode_unverified::<DeviceClaims>(&compact) {
    let _ = t.composite_signature();
  }
  let accepted = [
    decode::<SshClaims>(&compact),
    decode::<EnrollmentClaims>(&compact),
    decode::<DeviceClaims>(&compact),
    decode::<SudoClaims>(&compact),
    decode::<DpopProofClaims>(&compact),
    decode::<AccessTokenClaims>(&compact),
  ];
  // A token decodes as at most one type, and only as the one its `typ` names.
  assert!(accepted.iter().filter(|ok| **ok).count() <= 1);
  if accepted.iter().any(|ok| *ok) {
    assert!(typ.is_ok());
  }
  // Past 12 KB only an enrollment statement (index 1) may decode.
  if token.len() > MAX_TOKEN_BYTES {
    for (index, ok) in accepted.iter().enumerate() {
      assert!(index == 1 || !*ok);
    }
  }
});
