#![no_main]

// Opening an `epy` with a fixed server key and device secret: parsing, binding, HPKE and the
// plaintext checks must reject anything malformed without panicking.

use keris_core::DeviceSecret;
use keris_verifier::{OuterToken, PskEntry, SealedPayload, ServerDecryptionKey};
use libfuzzer_sys::fuzz_target;

// The vector's server key (vectors/elide-cloud-token-vectors.json, "epy"), so the seed opens.
const SERVER_D: [u8; 48] = [
  0x11, 0xeb, 0x14, 0x53, 0x1b, 0xbf, 0xab, 0xaf, 0x86, 0x2c, 0xfb, 0x84, 0xf2, 0x48, 0x4e, 0xa4, 0xf0, 0x0e, 0x75,
  0x7b, 0x9c, 0x92, 0xce, 0x55, 0x22, 0x71, 0x20, 0xd6, 0x1c, 0x15, 0x13, 0x42, 0x98, 0x47, 0x13, 0x02, 0xaa, 0x47,
  0xf8, 0xd5, 0xac, 0x84, 0xba, 0xaa, 0xd4, 0xad, 0x74, 0x18,
];
const SECRET: [u8; 32] = [
  0x49, 0x0c, 0x11, 0xac, 0x78, 0xb9, 0xce, 0xa8, 0x30, 0xfb, 0x39, 0x0a, 0x70, 0xd0, 0x6a, 0x8a, 0x29, 0xe0, 0x9e,
  0x9b, 0xa2, 0xc7, 0xf2, 0x4c, 0x74, 0x2b, 0x17, 0x93, 0x67, 0x9a, 0xed, 0x3c,
];

fuzz_target!(|data: &[u8]| {
  let Ok(epy) = core::str::from_utf8(data) else { return };
  let Ok(sealed) = SealedPayload::parse(epy) else { return };
  let header = sealed.header().clone();
  let Ok(server) = ServerDecryptionKey::new(header.kid.clone(), &SERVER_D) else { return };
  let secret = DeviceSecret::new(SECRET);
  // Bind to the header's own values, so fuzzed input reaches decryption.
  let outer = OuterToken { sub: &header.sub, jti: &header.jti, kid: &header.cnf_kid };
  let psk = PskEntry { secret: &secret, enrollment_kid: &header.cnf_kid };
  if let Ok(claims) = sealed.open(outer, &server, psk) {
    assert!(keris_core::check_plaintext(claims.as_bytes()).is_ok());
  }
});
