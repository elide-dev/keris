#![no_main]

use keris_core::{SshPublicKey, SshSig, SshSignature};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  // Parsing is strict, so an accepted SSHSIG re-encodes to exactly the input.
  if let Ok(sig) = SshSig::parse(data) {
    assert_eq!(sig.to_bytes(), data);
  }
  if let Ok(key) = SshPublicKey::from_blob(data) {
    assert_eq!(key.blob(), data);
  }
  if let Ok(signature) = SshSignature::from_blob(data) {
    assert_eq!(signature.blob(), data);
  }
});
