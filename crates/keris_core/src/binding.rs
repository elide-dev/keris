//! Sender-binding values: the DPoP `ath` claim and the mTLS `x5t#S256` confirmation.

use crate::base64url;
use crate::hash::sha256;

/// The DPoP `ath` claim for a token: base64url(SHA-256(ASCII token)) (RFC 9449 section 4.2).
///
/// In this specification the token is the bound SSH token being presented with the proof
/// (section "DPoP proof").
#[must_use]
pub fn ath(token: &str) -> String {
  base64url::encode(&sha256(token.as_bytes()))
}

/// The certificate thumbprint `x5t#S256`: base64url(SHA-256(DER certificate)) (RFC 8705
/// section 3.1), as a token bound to a TLS client certificate carries it in `cnf` (section
/// "mTLS binding profile").
#[must_use]
pub fn x5t_s256(certificate_der: &[u8]) -> String {
  base64url::encode(&certificate_thumbprint(certificate_der))
}

/// The raw SHA-256 thumbprint of a DER certificate.
#[must_use]
pub fn certificate_thumbprint(certificate_der: &[u8]) -> [u8; 32] {
  sha256(certificate_der)
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn rfc9449_ath_example() {
    // RFC 9449 section 7.1: the access token and its `ath`.
    assert_eq!(
      ath("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"),
      "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"
    );
  }

  #[test]
  fn thumbprint_is_unpadded_base64url_of_sha256() {
    assert_eq!(x5t_s256(b""), "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU");
  }
}
