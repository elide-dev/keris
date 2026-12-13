//! DPoP proof claims (section "DPoP proof"; RFC 9449 section 4.2).

use super::{ClaimsError, check_htm, check_htu, impl_claims, non_empty};
use crate::base64url;
use crate::header::DpopHeader;
use crate::json::{Object, ObjectWriter};
use crate::typ::TokenType;

/// The claims of a DPoP proof.
///
/// Serialized in the order `jti`, `htm`, `htu`, `iat`, `ath`, `nonce`. A proof has no `exp`:
/// its `iat` must be within [`super::DPOP_PROOF_MAX_AGE`] of the server's clock.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DpopProofClaims {
  /// The proof's unique identifier.
  pub jti: String,
  /// The request method.
  pub htm: String,
  /// The request URI, without query or fragment.
  pub htu: String,
  /// Time of creation, in seconds since the epoch.
  pub iat: u64,
  /// The hash of the SSH token presented with the proof, from [`crate::ath`]. Required here,
  /// though RFC 9449 makes it optional.
  pub ath: String,
  /// The server-provided `DPoP-Nonce`, when the server demands one.
  pub nonce: Option<String>,
}

impl DpopProofClaims {
  fn from_object(object: &Object) -> Result<Self, ClaimsError> {
    Ok(Self {
      jti: object.str("jti")?.to_owned(),
      htm: object.str("htm")?.to_owned(),
      htu: object.str("htu")?.to_owned(),
      iat: object.uint("iat")?,
      ath: object.str("ath")?.to_owned(),
      nonce: object.opt_str("nonce")?.map(str::to_owned),
    })
  }

  fn validate(&self) -> Result<(), ClaimsError> {
    non_empty(&self.jti)?;
    check_htm(&self.htm)?;
    check_htu(&self.htu)?;
    let ath = base64url::decode(&self.ath).map_err(|_| ClaimsError::Invalid)?;
    if ath.len() != 32 {
      return Err(ClaimsError::Invalid);
    }
    if let Some(nonce) = &self.nonce {
      non_empty(nonce)?;
    }
    Ok(())
  }

  fn writer(&self) -> ObjectWriter {
    ObjectWriter::new()
      .str("jti", &self.jti)
      .str("htm", &self.htm)
      .str("htu", &self.htu)
      .uint("iat", self.iat)
      .str("ath", &self.ath)
      .opt_str("nonce", self.nonce.as_deref())
  }
}

impl_claims!(DpopProofClaims, TokenType::DpopProof, DpopHeader);

#[cfg(test)]
mod tests {
  use super::*;
  use crate::claims::Claims;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const PROOF: &str = r#"{"jti":"858273cc8f4fa3f8","htm":"GET","htu":"https://api.elide.cloud/v1/projects/elide-dev/elide","iat":1797019750,"ath":"HXxKdYbZZqoro0aMNm9UrqpdXfZs5ydUGZtPK7utsjk"}"#;

  #[test]
  fn round_trips() {
    let claims = DpopProofClaims::from_json(PROOF.as_bytes()).unwrap();
    assert_eq!(claims.to_json().unwrap(), PROOF);
    let with_nonce = PROOF.replace('}', r#","nonce":"eyJ7S_zG.eyJH0-Z.HX4w-7v"}"#);
    let claims = DpopProofClaims::from_json(with_nonce.as_bytes()).unwrap();
    assert_eq!(claims.to_json().unwrap(), with_nonce);
  }

  #[test]
  fn rejections() {
    for (from, to, error) in [
      (
        r#","ath":"HXxKdYbZZqoro0aMNm9UrqpdXfZs5ydUGZtPK7utsjk""#,
        "",
        ClaimsError::Missing,
      ),
      ("utsjk", "utsj", ClaimsError::Invalid),
      ("utsjk", "utsjk=", ClaimsError::Invalid),
      ("/elide\"", "/elide?x=1\"", ClaimsError::Invalid),
      (r#""GET""#, r#""""#, ClaimsError::Invalid),
      (r#""iat":1797019750"#, r#""iat":"1797019750""#, ClaimsError::Invalid),
    ] {
      let json = PROOF.replace(from, to);
      assert_ne!(json, PROOF, "{from}");
      assert_eq!(DpopProofClaims::from_json(json.as_bytes()), Err(error), "{from}");
    }
  }
}
