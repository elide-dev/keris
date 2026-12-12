//! Enrollment statement claims (section "Enrollment statement").

use super::{
  ClaimsError, ENROLLMENT_MAX_LIFETIME, LifetimeError, Subject, check_lifetime, github_login, impl_claims, non_empty,
  subject,
};
use crate::header::JwsHeader;
use crate::json::{Object, ObjectWriter};
use crate::jwk::CompositePublicKey;
use crate::typ::TokenType;

/// The longest `device.name`, in bytes of UTF-8 (section "Enrollment statement").
pub const MAX_DEVICE_NAME_LEN: usize = 64;

/// The enrolling machine's operating system, `device.platform` (section "Platform support").
///
/// A closed set: a server rejects any other value, and adding one is a specification revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Platform {
  /// `macos`.
  MacOs,
  /// `linux`.
  Linux,
  /// `windows`.
  Windows,
}

impl Platform {
  /// The value as it appears in the statement.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::MacOs => "macos",
      Self::Linux => "linux",
      Self::Windows => "windows",
    }
  }

  /// The only key hardware an enrollable machine of this platform has: the Secure Enclave on
  /// macOS, a TPM 2.0 on Linux and Windows (section "Platform support").
  #[must_use]
  pub const fn hardware(self) -> DeviceHardware {
    match self {
      Self::MacOs => DeviceHardware::SecureEnclave,
      Self::Linux | Self::Windows => DeviceHardware::Tpm,
    }
  }

  fn parse(value: &str) -> Result<Self, ClaimsError> {
    match value {
      "macos" => Ok(Self::MacOs),
      "linux" => Ok(Self::Linux),
      "windows" => Ok(Self::Windows),
      _ => Err(ClaimsError::Invalid),
    }
  }
}

/// The hardware that holds the enrolled keys, `device.hw` (section "Platform support").
///
/// A closed set with no software value: software-only keys must not be enrolled (section "Key
/// rules"). A server rejects any other value, and adding one is a specification revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeviceHardware {
  /// `secure-enclave`: the Apple Secure Enclave.
  SecureEnclave,
  /// `tpm`: a TPM 2.0.
  Tpm,
}

impl DeviceHardware {
  /// The value as it appears in the statement.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::SecureEnclave => "secure-enclave",
      Self::Tpm => "tpm",
    }
  }

  fn parse(value: &str) -> Result<Self, ClaimsError> {
    match value {
      "secure-enclave" => Ok(Self::SecureEnclave),
      "tpm" => Ok(Self::Tpm),
      _ => Err(ClaimsError::Invalid),
    }
  }
}

/// The self-reported description of the enrolling machine, `device`.
///
/// Serialized in the order `name`, `platform`, `hw`. `hw` must be the hardware of `platform`
/// ([`Platform::hardware`]); it stays self-reported (section "Enrollment rules").
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeviceInfo {
  /// A display label for the machine: 1 to [`MAX_DEVICE_NAME_LEN`] bytes, no control
  /// characters. Never used for an authorization decision.
  pub name: String,
  /// The operating system.
  pub platform: Platform,
  /// The key hardware.
  pub hw: DeviceHardware,
}

impl DeviceInfo {
  /// A machine of `platform` named `name`, with the platform's key hardware.
  ///
  /// # Errors
  ///
  /// Returns [`ClaimsError::Invalid`] when `name` is empty, longer than
  /// [`MAX_DEVICE_NAME_LEN`] bytes or holds a control character.
  pub fn new(name: impl Into<String>, platform: Platform) -> Result<Self, ClaimsError> {
    let info = Self {
      name: name.into(),
      platform,
      hw: platform.hardware(),
    };
    info.validate()?;
    Ok(info)
  }

  fn from_object(object: &Object) -> Result<Self, ClaimsError> {
    Ok(Self {
      name: object.str("name")?.to_owned(),
      platform: Platform::parse(object.str("platform")?)?,
      hw: DeviceHardware::parse(object.str("hw")?)?,
    })
  }

  fn validate(&self) -> Result<(), ClaimsError> {
    let name_ok =
      !self.name.is_empty() && self.name.len() <= MAX_DEVICE_NAME_LEN && !self.name.chars().any(char::is_control);
    if !name_ok || self.hw != self.platform.hardware() {
      return Err(ClaimsError::Invalid);
    }
    Ok(())
  }

  fn writer(&self) -> ObjectWriter {
    ObjectWriter::new()
      .str("name", &self.name)
      .str("platform", self.platform.as_str())
      .str("hw", self.hw.as_str())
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
    github_login(&self.preferred_username)?;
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
      device: DeviceInfo::new("sam-mbp", Platform::MacOs).unwrap(),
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
  fn device_values_are_closed_sets() {
    for (platform, hw) in [
      (Platform::MacOs, "secure-enclave"),
      (Platform::Linux, "tpm"),
      (Platform::Windows, "tpm"),
    ] {
      let info = DeviceInfo::new("m", platform).unwrap();
      assert_eq!(info.hw.as_str(), hw);
      // Each 8.6 KB JSON round trip takes tens of seconds under Miri; `round_trips` runs one there.
      if cfg!(miri) {
        continue;
      }
      let mut claims = claims();
      claims.device = info.clone();
      let json = claims.to_json().unwrap();
      assert_eq!(EnrollmentClaims::from_json(json.as_bytes()).unwrap().device, info);
    }
    // Names: 64 bytes is the limit, counted in UTF-8, and any printable text is allowed.
    assert!(DeviceInfo::new("a".repeat(MAX_DEVICE_NAME_LEN), Platform::Linux).is_ok());
    assert!(DeviceInfo::new("Sam's MacBook Pro (ünïcode)", Platform::MacOs).is_ok());
    for bad in [
      String::new(),
      "a".repeat(65),
      "é".repeat(33),
      "tab\there".into(),
      "del\u{7f}".into(),
    ] {
      assert_eq!(
        DeviceInfo::new(bad.clone(), Platform::Linux),
        Err(ClaimsError::Invalid),
        "{bad:?}"
      );
    }
    let mismatched = DeviceInfo {
      hw: DeviceHardware::Tpm,
      ..DeviceInfo::new("m", Platform::MacOs).unwrap()
    };
    let mut claims = claims();
    claims.device = mismatched;
    assert_eq!(claims.to_json(), Err(ClaimsError::Invalid));
  }

  #[test]
  fn rejections() {
    let mut shared = claims();
    shared.keys.sk = shared.keys.dk.clone();
    assert_eq!(shared.to_json(), Err(ClaimsError::Invalid));

    let json = claims().to_json().unwrap();
    // The first six cases reach every check: the device parser, its closed sets, the platform
    // and hardware pairing, the name, the keys and the JWK. Each parses 8.6 KB of JSON, which
    // takes seconds under Miri, so only those run there.
    let cases = [
      (
        r#","device":{"name":"sam-mbp","platform":"macos","hw":"secure-enclave"}"#,
        "",
        ClaimsError::Missing,
      ),
      (r#""hw":"secure-enclave""#, r#""hw":"software""#, ClaimsError::Invalid),
      (r#""hw":"secure-enclave""#, r#""hw":"tpm""#, ClaimsError::Invalid),
      (r#""name":"sam-mbp""#, r#""name":"sam\nmbp""#, ClaimsError::Invalid),
      (r#""keys":{"dk""#, r#""keys":{"xk""#, ClaimsError::Missing),
      (r#""kty":"AKP""#, r#""kty":"AKP","priv":"AA""#, ClaimsError::Invalid),
      (r#""hw":"secure-enclave""#, r#""hw":"""#, ClaimsError::Invalid),
      // Closed sets: unknown values and other spellings are rejected.
      (
        r#""hw":"secure-enclave""#,
        r#""hw":"Secure-Enclave""#,
        ClaimsError::Invalid,
      ),
      (r#""platform":"macos""#, r#""platform":"darwin""#, ClaimsError::Invalid),
      (r#""platform":"macos""#, r#""platform":"MacOS""#, ClaimsError::Invalid),
      (r#""platform":"macos""#, r#""platform":1"#, ClaimsError::Invalid),
      // Each platform has exactly one key hardware.
      (r#""platform":"macos""#, r#""platform":"linux""#, ClaimsError::Invalid),
      (r#""platform":"macos""#, r#""platform":"windows""#, ClaimsError::Invalid),
      (r#""name":"sam-mbp""#, r#""name":"""#, ClaimsError::Invalid),
      (r#""name":"sam-mbp""#, r#""name":"sam\u0000""#, ClaimsError::Invalid),
      (r#","hw":"secure-enclave""#, "", ClaimsError::Missing),
      (
        r#""alg":"ES256+ML-DSA-87""#,
        r#""alg":"ES384+ML-DSA-87""#,
        ClaimsError::Invalid,
      ),
    ];
    let run = if cfg!(miri) { 6 } else { cases.len() };
    for (from, to, error) in cases.into_iter().take(run) {
      let bad = json.replacen(from, to, 1);
      assert_ne!(bad, json, "{from}");
      assert_eq!(EnrollmentClaims::from_json(bad.as_bytes()), Err(error), "{from}");
    }
  }
}
