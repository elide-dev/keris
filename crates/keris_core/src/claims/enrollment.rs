//! Enrollment statement claims (section "Enrollment statement").

use super::{
  ClaimsError, ENROLLMENT_MAX_LIFETIME, LifetimeError, Subject, check_lifetime, impl_claims, non_empty, subject,
};
use crate::header::JwsHeader;
use crate::json::{Object, ObjectWriter};
use crate::jwk::CompositePublicKey;
use crate::typ::TokenType;

/// The self-reported description of the enrolling machine, `device`.
///
/// Serialized in the order `name`, `platform`, `hw`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeviceInfo {
  /// A human-readable machine name.
  pub name: String,
  /// The operating system, such as `macos`.
  pub platform: String,
  /// The key hardware, such as `secure-enclave`. Self-reported (section "Enrollment rules").
  pub hw: String,
}

impl DeviceInfo {
  fn from_object(object: &Object) -> Result<Self, ClaimsError> {
    Ok(Self {
      name: object.str("name")?.to_owned(),
      platform: object.str("platform")?.to_owned(),
      hw: object.str("hw")?.to_owned(),
    })
  }

  fn validate(&self) -> Result<(), ClaimsError> {
    non_empty(&self.name)?;
    non_empty(&self.platform)?;
    non_empty(&self.hw)
  }

  fn writer(&self) -> ObjectWriter {
    ObjectWriter::new()
      .str("name", &self.name)
      .str("platform", &self.platform)
      .str("hw", &self.hw)
  }
}

/// The two composite public keys being enrolled, `keys`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EnrollmentKeys {
  /// The device key.
  pub dk: CompositePublicKey,
  /// The sudo key.
  pub sk: CompositePublicKey,
}

impl EnrollmentKeys {
  fn from_object(object: &Object) -> Result<Self, ClaimsError> {
    let key = |name| CompositePublicKey::from_object(object.object(name)?).map_err(|_| ClaimsError::Invalid);
    Ok(Self {
      dk: key("dk")?,
      sk: key("sk")?,
    })
  }

  /// The device and sudo keys must be distinct in both halves: a shared half would let the
  /// device key sign as the sudo key without user presence.
  fn validate(&self) -> Result<(), ClaimsError> {
    if self.dk.ec() == self.sk.ec() || self.dk.pq() == self.sk.pq() {
      return Err(ClaimsError::Invalid);
    }
    Ok(())
  }

  fn writer(&self) -> ObjectWriter {
    ObjectWriter::new()
      .object("dk", self.dk.writer())
      .object("sk", self.sk.writer())
  }
}

/// The claims of an enrollment statement.
///
/// Serialized in the order `sub`, `preferred_username`, `aud`, `iat`, `exp`, `jti`, `device`,
/// `keys`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EnrollmentClaims {
  /// The GitHub account.
  pub sub: Subject,
  /// The GitHub login, which the server confirms resolves to `sub`.
  pub preferred_username: String,
  /// The enrollment endpoint.
  pub aud: String,
  /// Time of minting, in seconds since the epoch.
  pub iat: u64,
  /// Expiry, in seconds since the epoch.
  pub exp: u64,
  /// The statement's unique identifier; the server accepts each once.
  pub jti: String,
  /// The enrolling machine.
  pub device: DeviceInfo,
  /// The keys being enrolled.
  pub keys: EnrollmentKeys,
}

impl EnrollmentClaims {
  /// Checks `exp - iat` against [`ENROLLMENT_MAX_LIFETIME`].
  ///
  /// # Errors
  ///
  /// As [`check_lifetime`].
  pub const fn check_lifetime(&self) -> Result<(), LifetimeError> {
    check_lifetime(self.iat, self.exp, ENROLLMENT_MAX_LIFETIME)
  }

  fn from_object(object: &Object) -> Result<Self, ClaimsError> {
    Ok(Self {
      sub: subject(object, "sub")?,
      preferred_username: object.str("preferred_username")?.to_owned(),
      aud: object.str("aud")?.to_owned(),
      iat: object.uint("iat")?,
      exp: object.uint("exp")?,
      jti: object.str("jti")?.to_owned(),
      device: DeviceInfo::from_object(object.object("device")?)?,
      keys: EnrollmentKeys::from_object(object.object("keys")?)?,
    })
  }

  fn validate(&self) -> Result<(), ClaimsError> {
    non_empty(&self.preferred_username)?;
    non_empty(&self.aud)?;
    non_empty(&self.jti)?;
    self.device.validate()?;
    self.keys.validate()
  }

  fn writer(&self) -> ObjectWriter {
    ObjectWriter::new()
      .str("sub", &self.sub.to_string())
      .str("preferred_username", &self.preferred_username)
      .str("aud", &self.aud)
      .uint("iat", self.iat)
      .uint("exp", self.exp)
      .str("jti", &self.jti)
      .object("device", self.device.writer())
      .object("keys", self.keys.writer())
  }
}

impl_claims!(EnrollmentClaims, TokenType::Enrollment, JwsHeader);

#[cfg(test)]
mod tests {
  use super::*;
  use crate::alg::{Algorithm, ML_DSA_87_PUBLIC_KEY_LEN};
  use crate::claims::Claims;
  use crate::jwk::{Curve, EcPublicJwk, MlDsa87PublicJwk};
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  fn key(seed: u8) -> CompositePublicKey {
    let ec = EcPublicJwk::new(Curve::P256, &[seed; 32], &[seed; 32]).unwrap();
    let pq = MlDsa87PublicJwk::new(&[seed; ML_DSA_87_PUBLIC_KEY_LEN]).unwrap();
    CompositePublicKey::new(Algorithm::Es256MlDsa87, ec, pq).unwrap()
  }

  fn claims() -> EnrollmentClaims {
    EnrollmentClaims {
      sub: Subject::github(171_284).unwrap(),
      preferred_username: "sgammon".into(),
      aud: "https://auth.elide.cloud/enroll".into(),
      iat: 1_797_019_740,
      exp: 1_797_020_040,
      jti: "b4759e534dac4d2cb5819e377439046a".into(),
      device: DeviceInfo {
        name: "sam-mbp".into(),
        platform: "macos".into(),
        hw: "secure-enclave".into(),
      },
      keys: EnrollmentKeys { dk: key(1), sk: key(2) },
    }
  }

  #[test]
  fn round_trips() {
    let claims = claims();
    let json = claims.to_json().unwrap();
    assert!(json.starts_with(r#"{"sub":"github:171284","preferred_username":"sgammon","aud":"https://auth.elide.cloud/enroll","iat":1797019740,"exp":1797020040,"jti":"b4759e534dac4d2cb5819e377439046a","device":{"name":"sam-mbp","platform":"macos","hw":"secure-enclave"},"keys":{"dk":{"alg":"ES256+ML-DSA-87","ec":{"kty":"EC","crv":"P-256","x":"#));
    assert_eq!(EnrollmentClaims::from_json(json.as_bytes()), Ok(claims.clone()));
    assert_eq!(claims.check_lifetime(), Ok(()));
  }

  #[test]
  fn rejections() {
    let mut shared = claims();
    shared.keys.sk = shared.keys.dk.clone();
    assert_eq!(shared.to_json(), Err(ClaimsError::Invalid));

    let json = claims().to_json().unwrap();
    for (from, to, error) in [
      (
        r#","device":{"name":"sam-mbp","platform":"macos","hw":"secure-enclave"}"#,
        "",
        ClaimsError::Missing,
      ),
      (r#""hw":"secure-enclave""#, r#""hw":"""#, ClaimsError::Invalid),
      (r#","hw":"secure-enclave""#, "", ClaimsError::Missing),
      (r#""keys":{"dk""#, r#""keys":{"xk""#, ClaimsError::Missing),
      (
        r#""alg":"ES256+ML-DSA-87""#,
        r#""alg":"ES384+ML-DSA-87""#,
        ClaimsError::Invalid,
      ),
      (r#""kty":"AKP""#, r#""kty":"AKP","priv":"AA""#, ClaimsError::Invalid),
    ] {
      let bad = json.replacen(from, to, 1);
      assert_ne!(bad, json, "{from}");
      assert_eq!(EnrollmentClaims::from_json(bad.as_bytes()), Err(error), "{from}");
    }
  }
}
