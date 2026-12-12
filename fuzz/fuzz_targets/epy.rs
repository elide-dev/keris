#![no_main]

use keris_core::{EncryptedPayload, MAX_PLAINTEXT_LEN, check_plaintext, pad_plaintext};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  // The input as a plaintext a receiver decrypted.
  if let Ok(json) = check_plaintext(data) {
    assert!(data.len() <= MAX_PLAINTEXT_LEN);
    assert!(data.starts_with(json.as_bytes()));
    if let Ok(padded) = pad_plaintext(json) {
      assert_eq!(padded.len() % 64, 0);
      assert_eq!(check_plaintext(&padded), Ok(json));
    }
  }
  // The input as an `epy` claim value.
  let Ok(value) = core::str::from_utf8(data) else { return };
  let Ok(epy) = EncryptedPayload::parse(value) else {
    return;
  };
  if let Ok(header) = epy.header() {
    let (Ok(key), Ok(ciphertext)) = (epy.encapsulated_key(), epy.ciphertext()) else {
      return;
    };
    // A fully decodable value re-composes to exactly the input when its header is canonical.
    let again = EncryptedPayload::compose(&header, &key, &ciphertext);
    assert_eq!(EncryptedPayload::parse(&again).and_then(|e| e.header()), Ok(header));
  }
});
