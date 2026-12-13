//! Typed JWS protected headers.
//!
//! Every token of this specification has exactly `typ`, `alg` and `kid`, and "no other header
//! parameter is defined" (section "Device token", Header). `jwk`, `jku`, `x5c`, `x5u`, `crit`
//! and every other parameter are rejected. The one exception is the DPoP proof, whose header is
//! `typ`, `alg` and `jwk`, with no `kid` (section "DPoP proof").

use crate::alg::Algorithm;
use crate::base64url;
use crate::json::{self, JsonError, Object, ObjectWriter};
use crate::jwk::{Curve, EcPublicJwk};
use crate::kid::{KeyRole, Kid};
use crate::typ::TokenType;

/// Why a protected header is not acceptable.
///
/// Callers that face the network must not show this to the peer: the specification requires
/// every rejection to look the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HeaderError {
  /// The segment is not canonical unpadded base64url.
  #[error("header is not base64url")]
  Encoding,
  /// The header is not a JSON object, or holds a duplicate member.
  #[error("header is not a JSON object")]
  Json,
  /// A required parameter is missing, or a parameter has the wrong JSON type.
  #[error("header parameter is missing or mistyped")]
  Missing,
  /// The header holds a parameter that is forbidden or not defined for this token.
  #[error("header has a forbidden parameter")]
  Parameter,
  /// `typ` is unknown, or is not the type expected here.
  #[error("header has the wrong type")]
  Type,
  /// `alg` is unknown, or is not allowed for this `typ`.
  #[error("header has a disallowed algorithm")]
  Algorithm,
  /// `kid` is malformed, or its form does not fit this `typ` and `alg`.
  #[error("header has a malformed key identifier")]
  KeyId,
  /// The DPoP proof's `jwk` is not an acceptable P-256 public key.
  #[error("header has an unacceptable key")]
  Key,
}

/// Header parsing shared by [`JwsHeader`] and [`DpopHeader`].
pub trait ProtectedHeader: Sized + crate::sealed::Sealed {
  /// Parses the header's JSON and checks that its `typ` is `expected`.
  ///
  /// # Errors
  ///
  /// Returns a [`HeaderError`] when the JSON or any parameter is not acceptable, or when `typ`
  /// is not `expected`.
  fn from_json_as(json: &[u8], expected: TokenType) -> Result<Self, HeaderError>;

  /// Decodes an encoded header segment and checks that its `typ` is `expected`.
  ///
  /// # Errors
  ///
  /// As [`ProtectedHeader::from_json_as`], and [`HeaderError::Encoding`] when the segment is not
  /// canonical base64url.
  fn decode_as(segment: &str, expected: TokenType) -> Result<Self, HeaderError> {
    let json = base64url::decode(segment).map_err(|_| HeaderError::Encoding)?;
    Self::from_json_as(&json, expected)
  }

  /// The header as compact JSON, in the member order of the test vectors.
  #[must_use]
  fn to_json(&self) -> String;

  /// The header as an encoded JWS segment.
  #[must_use]
  fn encode(&self) -> String {
    base64url::encode(self.to_json().as_bytes())
  }
}

/// The header of an SSH token, enrollment statement, device token, sudo token or access token:
/// `{"typ","alg","kid"}`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct JwsHeader {
  typ: TokenType,
  alg: Algorithm,
  kid: Kid,
}

impl JwsHeader {
  /// Builds a header, checking that the three values fit together.
  ///
  /// - SSH token: an `SSHSIG-*` `alg` and an SSH fingerprint `kid`.
  /// - Enrollment statement: the same, or for a renewal a composite `alg` and a `dk:` `kid`.
  /// - Device token: a composite `alg` and a `dk:` `kid`.
  /// - Sudo token: a composite `alg` and an `sk:` `kid`.
  /// - Access token: `ES384+ML-DSA-87` and an opaque server `kid`.
  ///
  /// # Errors
  ///
  /// Returns [`HeaderError::Type`] for a DPoP proof or encrypted payload, which have headers of
  /// their own, [`HeaderError::Algorithm`] when `alg` is not allowed for `typ`, and
  /// [`HeaderError::KeyId`] when the `kid` form does not fit.
  pub fn new(typ: TokenType, alg: Algorithm, kid: Kid) -> Result<Self, HeaderError> {
    if matches!(typ, TokenType::DpopProof | TokenType::EncryptedPayload) {
      return Err(HeaderError::Type);
    }
    if !alg.is_valid_for(typ) {
      return Err(HeaderError::Algorithm);
    }
    let fits = match (&kid, typ) {
      (Kid::Ssh(_), TokenType::Ssh | TokenType::Enrollment) => alg.is_sshsig(),
      (Kid::Composite(c), TokenType::Enrollment | TokenType::Device) => {
        alg.is_composite() && c.role() == KeyRole::Device
      }
      (Kid::Composite(c), TokenType::Sudo) => c.role() == KeyRole::Sudo,
      (Kid::Server(_), TokenType::AccessToken) => true,
      _ => false,
    };
    if !fits {
      return Err(HeaderError::KeyId);
    }
    Ok(Self { typ, alg, kid })
  }

  /// The token type.
  #[must_use]
  pub const fn typ(&self) -> TokenType {
    self.typ
  }

  /// The algorithm.
  #[must_use]
  pub const fn alg(&self) -> Algorithm {
    self.alg
  }

  /// The key identifier.
  #[must_use]
  pub const fn kid(&self) -> &Kid {
    &self.kid
  }

  fn from_object(object: &Object, expected: TokenType) -> Result<Self, HeaderError> {
    let typ = parse_typ(object, expected)?;
    only_members(object, &["typ", "alg", "kid"])?;
    let alg = parse_alg(object)?;
    let kid = object
      .str("kid")
      .map_err(|_| HeaderError::Missing)?
      .parse()
      .map_err(|_| HeaderError::KeyId)?;
    Self::new(typ, alg, kid)
  }
}

impl crate::sealed::Sealed for JwsHeader {}

impl ProtectedHeader for JwsHeader {
  fn from_json_as(json: &[u8], expected: TokenType) -> Result<Self, HeaderError> {
    Self::from_object(&parse(json)?, expected)
  }

  fn to_json(&self) -> String {
    ObjectWriter::new()
      .str("typ", self.typ.as_str())
      .str("alg", self.alg.as_str())
      .str("kid", &self.kid.to_string())
      .finish()
  }
}

/// The header of a DPoP proof: `{"typ":"dpop+jwt","alg":"ES256","jwk":{...}}`.
///
/// The `jwk` header is permitted here and nowhere else (section "DPoP proof").
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DpopHeader {
  jwk: EcPublicJwk,
}

impl DpopHeader {
  /// Builds a header for a delegated P-256 key.
  ///
  /// # Errors
  ///
  /// Returns [`HeaderError::Key`] when the key is not on P-256, which `ES256` requires.
  pub fn new(jwk: EcPublicJwk) -> Result<Self, HeaderError> {
    if jwk.crv() != Curve::P256 {
      return Err(HeaderError::Key);
    }
    Ok(Self { jwk })
  }

  /// The delegated public key.
  #[must_use]
  pub const fn jwk(&self) -> &EcPublicJwk {
    &self.jwk
  }

  /// The algorithm, always `ES256`.
  #[must_use]
  pub const fn alg(&self) -> Algorithm {
    Algorithm::Es256
  }

  fn from_object(object: &Object, expected: TokenType) -> Result<Self, HeaderError> {
    if parse_typ(object, expected)? != TokenType::DpopProof {
      return Err(HeaderError::Type);
    }
    only_members(object, &["typ", "alg", "jwk"])?;
    if parse_alg(object)? != Algorithm::Es256 {
      return Err(HeaderError::Algorithm);
    }
    let jwk = object.object("jwk").map_err(|_| HeaderError::Missing)?;
    Self::new(EcPublicJwk::from_object(jwk).map_err(|_| HeaderError::Key)?)
  }
}

impl crate::sealed::Sealed for DpopHeader {}

impl ProtectedHeader for DpopHeader {
  fn from_json_as(json: &[u8], expected: TokenType) -> Result<Self, HeaderError> {
    Self::from_object(&parse(json)?, expected)
  }

  fn to_json(&self) -> String {
    ObjectWriter::new()
      .str("typ", TokenType::DpopProof.as_str())
      .str("alg", Algorithm::Es256.as_str())
      .object("jwk", self.jwk.writer())
      .finish()
  }
}

pub(crate) fn parse(json: &[u8]) -> Result<Object, HeaderError> {
  json::parse_object(json).map_err(|e| match e {
    JsonError::Syntax | JsonError::NotObject => HeaderError::Json,
  })
}

/// Rejects any member not in `allowed`, then requires all of them.
pub(crate) fn only_members(object: &Object, allowed: &[&str]) -> Result<(), HeaderError> {
  if object.names().any(|name| !allowed.contains(&name)) {
    return Err(HeaderError::Parameter);
  }
  if allowed.iter().any(|name| !object.contains(name)) {
    return Err(HeaderError::Missing);
  }
  Ok(())
}

pub(crate) fn parse_typ(object: &Object, expected: TokenType) -> Result<TokenType, HeaderError> {
  let typ: TokenType = object
    .str("typ")
    .map_err(|_| HeaderError::Missing)?
    .parse()
    .map_err(|_| HeaderError::Type)?;
  if typ != expected {
    return Err(HeaderError::Type);
  }
  Ok(typ)
}

pub(crate) fn parse_alg(object: &Object) -> Result<Algorithm, HeaderError> {
  object
    .str("alg")
    .map_err(|_| HeaderError::Missing)?
    .parse()
    .map_err(|_| HeaderError::Algorithm)
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const SSH: &str = r#"{"typ":"vnd.elide.cloud#ssh+jwt","alg":"SSHSIG-ED25519","kid":"SHA256:cShdLmbyg+RldEVZza6N0dw+Qub2aaTy0eoS4QK/rc4"}"#;
  const DEVICE: &str =
    r#"{"typ":"vnd.elide.cloud+jwt","alg":"ES256+ML-DSA-87","kid":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg"}"#;
  const SUDO: &str = r#"{"typ":"vnd.elide.cloud#sudo+jwt","alg":"ES256+ML-DSA-87","kid":"sk:melX--GU1RhCBKqF7mIhFLBBI10YOzZvHWur4NmD_No"}"#;
  const ACCESS: &str = r#"{"typ":"at+jwt","alg":"ES384+ML-DSA-87","kid":"srv-sig-2026-12"}"#;
  const DPOP: &str = r#"{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"hepf5jh-DT3pYvxbwMdsBypAY86EA3Drvkbf414cw90","y":"fhxa2onOlLWlXSy1yHBBsY17-0yvig0AQgn1Gd-EgOA"}}"#;

  fn jws(json: &str, typ: TokenType) -> Result<JwsHeader, HeaderError> {
    JwsHeader::from_json_as(json.as_bytes(), typ)
  }

  #[test]
  fn specification_headers_round_trip() {
    for (json, typ) in [
      (SSH, TokenType::Ssh),
      (DEVICE, TokenType::Device),
      (SUDO, TokenType::Sudo),
      (ACCESS, TokenType::AccessToken),
    ] {
      let header = jws(json, typ).unwrap();
      assert_eq!(header.to_json(), json);
      assert_eq!(JwsHeader::decode_as(&header.encode(), typ), Ok(header));
    }
    let enrollment = SSH.replace("#ssh+jwt", "#enroll+jwt");
    assert!(jws(&enrollment, TokenType::Enrollment).is_ok());
    let renewal = DEVICE.replace("cloud+jwt", "cloud#enroll+jwt");
    assert!(jws(&renewal, TokenType::Enrollment).is_ok());
    let dpop = DpopHeader::from_json_as(DPOP.as_bytes(), TokenType::DpopProof).unwrap();
    assert_eq!(dpop.to_json(), DPOP);
    assert_eq!(dpop.jwk().jkt(), "s4EHiPy3sorcUBc8KQqDLgKEGjNWWcaHNguntrRUBq8");
  }

  #[test]
  fn the_type_must_be_the_expected_one() {
    assert_eq!(jws(DEVICE, TokenType::Sudo), Err(HeaderError::Type));
    assert_eq!(jws(SSH, TokenType::Enrollment), Err(HeaderError::Type));
    assert_eq!(
      DpopHeader::from_json_as(DPOP.as_bytes(), TokenType::Device),
      Err(HeaderError::Type)
    );
    let unknown = DEVICE.replace("vnd.elide.cloud+jwt", "JWT");
    assert_eq!(jws(&unknown, TokenType::Device), Err(HeaderError::Type));
  }

  #[test]
  fn forbidden_and_unknown_parameters_are_rejected() {
    for extra in [
      r#","jwk":{}"#,
      r#","jku":"https://x""#,
      r#","x5c":[]"#,
      r#","x5u":"https://x""#,
      r#","crit":["b64"]"#,
      r#","b64":false"#,
      r#","cty":"JWT""#,
      r#","zip":"DEF""#,
    ] {
      let json = DEVICE.replace('}', &format!("{extra}}}"));
      assert_eq!(jws(&json, TokenType::Device), Err(HeaderError::Parameter), "{extra}");
    }
    let with_kid = DPOP.replace(r#""alg":"ES256","#, r#""alg":"ES256","kid":"k","#);
    assert_eq!(
      DpopHeader::from_json_as(with_kid.as_bytes(), TokenType::DpopProof),
      Err(HeaderError::Parameter)
    );
  }

  #[test]
  fn missing_duplicate_and_mistyped_parameters() {
    let no_kid = r#"{"typ":"vnd.elide.cloud+jwt","alg":"ES256+ML-DSA-87"}"#;
    assert_eq!(jws(no_kid, TokenType::Device), Err(HeaderError::Missing));
    let duplicate = DEVICE.replace(r#""alg""#, r#""typ":"vnd.elide.cloud+jwt","alg""#);
    assert_eq!(jws(&duplicate, TokenType::Device), Err(HeaderError::Json));
    let numeric = r#"{"typ":"vnd.elide.cloud+jwt","alg":1,"kid":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg"}"#;
    assert_eq!(jws(numeric, TokenType::Device), Err(HeaderError::Missing));
    assert_eq!(jws("[]", TokenType::Device), Err(HeaderError::Json));
    assert_eq!(
      JwsHeader::decode_as("e30=", TokenType::Device),
      Err(HeaderError::Encoding)
    );
  }

  #[test]
  fn algorithm_and_kid_must_fit_the_type() {
    for alg in ["none", "HS256", "RS256", "PS256", "EdDSA", "ES256"] {
      let json = DEVICE.replace("ES256+ML-DSA-87", alg);
      assert_eq!(jws(&json, TokenType::Device), Err(HeaderError::Algorithm), "{alg}");
    }
    let es384 = DEVICE.replace("ES256+", "ES384+");
    assert!(jws(&es384, TokenType::Device).is_ok());
    // A device token signed by the sudo key, and the reverse.
    let sk_device = DEVICE.replace("dk:", "sk:");
    assert_eq!(jws(&sk_device, TokenType::Device), Err(HeaderError::KeyId));
    let dk_sudo = SUDO.replace("sk:", "dk:");
    assert_eq!(jws(&dk_sudo, TokenType::Sudo), Err(HeaderError::KeyId));
    // An access token must be ES384+ML-DSA-87 with a server kid.
    let es256_access = ACCESS.replace("ES384", "ES256");
    assert_eq!(jws(&es256_access, TokenType::AccessToken), Err(HeaderError::Algorithm));
    let dk_access = ACCESS.replace("srv-sig-2026-12", "dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg");
    assert_eq!(jws(&dk_access, TokenType::AccessToken), Err(HeaderError::KeyId));
    // A renewal names the device key with a composite alg, never with an SSHSIG alg.
    let mixed = SSH.replace("#ssh+jwt", "#enroll+jwt").replace(
      "SHA256:cShdLmbyg+RldEVZza6N0dw+Qub2aaTy0eoS4QK/rc4",
      "dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg",
    );
    assert_eq!(jws(&mixed, TokenType::Enrollment), Err(HeaderError::KeyId));
    let ssh_opaque = SSH.replace("SHA256:cShdLmbyg+RldEVZza6N0dw+Qub2aaTy0eoS4QK/rc4", "key-1");
    assert_eq!(jws(&ssh_opaque, TokenType::Ssh), Err(HeaderError::KeyId));
    let bad_fp = SSH.replace("rc4", "rc4=");
    assert_eq!(jws(&bad_fp, TokenType::Ssh), Err(HeaderError::KeyId));
  }

  #[test]
  fn dpop_header_rules() {
    let es384 = DPOP.replace(r#""ES256""#, r#""ES384""#);
    assert_eq!(
      DpopHeader::from_json_as(es384.as_bytes(), TokenType::DpopProof),
      Err(HeaderError::Algorithm)
    );
    let private = DPOP.replace(r#""kty":"EC""#, r#""kty":"EC","d":"AA""#);
    assert_eq!(
      DpopHeader::from_json_as(private.as_bytes(), TokenType::DpopProof),
      Err(HeaderError::Key)
    );
    let no_jwk = r#"{"typ":"dpop+jwt","alg":"ES256"}"#;
    assert_eq!(
      DpopHeader::from_json_as(no_jwk.as_bytes(), TokenType::DpopProof),
      Err(HeaderError::Missing)
    );
    let p384 = EcPublicJwk::new(Curve::P384, &[1; 48], &[2; 48]).unwrap();
    assert_eq!(DpopHeader::new(p384), Err(HeaderError::Key));
    assert_eq!(
      JwsHeader::new(TokenType::DpopProof, Algorithm::Es256, "srv-1".parse().unwrap()),
      Err(HeaderError::Type)
    );
  }
}
