#![no_main]

//! The client certificate's DER walk (section "mTLS binding profile"): any bytes, as DER and as
//! a `Client-Cert` header value. Nothing may panic, an accepted certificate's thumbprint must
//! be its hash, and both forms must agree.

use keris_core::{certificate_thumbprint, client_cert_field};
use keris_verifier::{ClientCertificate, MAX_CERTIFICATE_BYTES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  let from_der = ClientCertificate::from_der(data);
  if let Ok(certificate) = &from_der {
    assert!(data.len() <= MAX_CERTIFICATE_BYTES);
    assert_eq!(*certificate.thumbprint(), certificate_thumbprint(data));
    assert_eq!(certificate.public_key().x().len(), 32);
  }
  assert_eq!(ClientCertificate::from_client_cert_header(&client_cert_field(data)), from_der);
  if let Ok(text) = core::str::from_utf8(data) {
    let _ = ClientCertificate::from_client_cert_header(text);
  }
});
