#![no_main]

//! The authorization server metadata reader: nothing may panic, what it accepts names the issuer
//! it was fetched for, and it writes back to a document it reads the same way.

use keris_core::ServerMetadata;
use libfuzzer_sys::fuzz_target;

const ISSUER: &str = "https://auth.elide.cloud";

fuzz_target!(|data: &[u8]| {
  if let Ok(metadata) = ServerMetadata::from_json(data, ISSUER) {
    assert_eq!(metadata.issuer(), ISSUER);
    assert_eq!(
      ServerMetadata::from_json(metadata.to_json().as_bytes(), ISSUER),
      Ok(metadata)
    );
  }
});
