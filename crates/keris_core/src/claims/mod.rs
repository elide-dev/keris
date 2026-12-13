//! Typed claims for every token and proof of the specification.
//!
//! Parsing checks structure only: required claims are present with the right JSON types, `aud`
//! is exactly one string, `sub` is `github:` and a numeric ID, `cnf` names one binding, and
//! duplicate members are rejected. Claims this crate does not recognize are ignored, as the
//! specification requires (section "Device token", Claims). Checks that need context, such as
//! the clock, the expected audience or the pin store, belong to the verifier; the limits they
//! use are here as constants, with [`check_lifetime`].
//!
//! Serialization is compact and deterministic, in the member order of the test vectors, and
//! never writes `nbf`.

mod access;
mod device;
mod dpop;
mod enrollment;
mod ssh;
mod sudo;

use core::fmt;
use core::str::FromStr;

pub use access::AccessTokenClaims;
pub use device::DeviceClaims;
pub use dpop::DpopProofClaims;
pub use enrollment::{DeviceHardware, DeviceInfo, EnrollmentClaims, EnrollmentKeys, MAX_DEVICE_NAME_LEN, Platform};
pub use ssh::SshClaims;
pub use sudo::{SudoClaims, SudoRequest};

use crate::base64url;
use crate::header::ProtectedHeader;
use crate::json::{self, JsonError, Member, Object, ObjectWriter};
use crate::kid::{CompositeKeyId, KeyRole};
use crate::typ::TokenType;

/// The most clock skew a verifier allows on `iat` and `exp`, in seconds.
pub const MAX_CLOCK_SKEW: u64 = 60;
/// The longest GitHub login, and so the longest `preferred_username`, in characters.
pub const MAX_GITHUB_LOGIN_LEN: usize = 39;
/// The longest lifetime of an SSH token, and of one bound by mTLS, in seconds.
pub const SSH_TOKEN_MAX_LIFETIME: u64 = 600;
/// The longest lifetime of an SSH token bound by DPoP (`cnf.jkt`), in seconds.
pub const DPOP_BOUND_SSH_TOKEN_MAX_LIFETIME: u64 = 86_400;
/// The longest lifetime of an enrollment statement, in seconds.
pub const ENROLLMENT_MAX_LIFETIME: u64 = 300;
/// The longest validity of an enrollment, 90 days, in seconds (section "Enrollment rules"):
/// the most an enrollment response's `expires_at` may lie after the response.
pub const MAX_ENROLLMENT_VALIDITY: u64 = 90 * 86_400;
/// The longest lifetime of a device token, in seconds.
pub const DEVICE_TOKEN_MAX_LIFETIME: u64 = 600;
/// The lifetime a client should not exceed for a single-use device token, in seconds.
pub const DEVICE_TOKEN_SINGLE_USE_LIFETIME: u64 = 60;
/// The longest lifetime of a sudo token, in seconds.
pub const SUDO_TOKEN_MAX_LIFETIME: u64 = 60;
/// The longest lifetime of an access token, in seconds.
pub const ACCESS_TOKEN_MAX_LIFETIME: u64 = 60;
/// How far a DPoP proof's `iat` may be from the server's clock, in seconds.
pub const DPOP_PROOF_MAX_AGE: u64 = 60;

/// Why a claims set is not acceptable.
///
/// Callers that face the network must not show this to the peer: the specification requires
/// every rejection to look the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ClaimsError {
  /// The payload segment is not canonical unpadded base64url.
  #[error("claims are not base64url")]
  Encoding,
  /// The payload is not a JSON object, or holds a duplicate member.
  #[error("claims are not a JSON object")]
  Json,
  /// A required claim is missing.
  #[error("a required claim is missing")]
  Missing,
  /// A claim has the wrong type or a malformed value, or claims conflict.
  #[error("a claim is malformed")]
  Invalid,
}

impl From<Member> for ClaimsError {
  fn from(member: Member) -> Self {
    match member {
      Member::Missing => Self::Missing,
      Member::Invalid => Self::Invalid,
    }
  }
}

/// Why a token's lifetime is not acceptable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LifetimeError {
  /// `exp` is not after `iat`.
  #[error("token expires before it is issued")]
  NotAfterIssue,
  /// `exp - iat` is longer than the token type allows.
  #[error("token lifetime is too long")]
  TooLong,
}

/// Checks that `exp` is after `iat` and at most `max` seconds after it.
///
/// This is the pure part of the time checks. Whether `iat` and `exp` are valid against the
/// verifier's clock, within [`MAX_CLOCK_SKEW`], is the verifier's to decide.
///
/// # Errors
///
/// Returns [`LifetimeError::NotAfterIssue`] when `exp <= iat`, and [`LifetimeError::TooLong`]
/// when `exp - iat > max`.
pub const fn check_lifetime(iat: u64, exp: u64, max: u64) -> Result<(), LifetimeError> {
  match exp.checked_sub(iat) {
    None | Some(0) => Err(LifetimeError::NotAfterIssue),
    Some(lifetime) if lifetime > max => Err(LifetimeError::TooLong),
    Some(_) => Ok(()),
  }
}

/// The claims of one token type, with its header type.
///
/// Implemented by the claims types of this crate only.
pub trait Claims: Sized + crate::sealed::Sealed {
  /// The `typ` of tokens that carry these claims.
  const TOKEN_TYPE: TokenType;

  /// The protected header type of these tokens.
  type Header: ProtectedHeader;

  /// Parses claims from the payload JSON.
  ///
  /// # Errors
  ///
  /// Returns a [`ClaimsError`] when the JSON is malformed or holds duplicate members, a required
  /// claim is missing, or a claim is malformed.
  fn from_json(json: &[u8]) -> Result<Self, ClaimsError>;

  /// Decodes claims from an encoded payload segment.
  ///
  /// # Errors
  ///
  /// As [`Claims::from_json`], and [`ClaimsError::Encoding`] when the segment is not canonical
  /// base64url.
  fn decode(segment: &str) -> Result<Self, ClaimsError> {
    let json = base64url::decode(segment).map_err(|_| ClaimsError::Encoding)?;
    Self::from_json(&json)
  }

  /// Serializes the claims as compact JSON in the member order of the test vectors, after
  /// checking them as parsing would.
  ///
  /// # Errors
  ///
  /// Returns [`ClaimsError::Invalid`] when a value would not parse back, such as an empty
  /// `aud` or a `cnf` this token cannot carry.
  fn to_json(&self) -> Result<String, ClaimsError>;

  /// Serializes the claims as an encoded payload segment.
  ///
  /// # Errors
  ///
  /// As [`Claims::to_json`].
  fn encode(&self) -> Result<String, ClaimsError> {
    Ok(base64url::encode(self.to_json()?.as_bytes()))
  }
}

/// Implements [`Claims`] for a type with inherent `from_object`, `validate` and `writer`.
macro_rules! impl_claims {
  ($ty:ty, $typ:expr, $header:ty) => {
    impl crate::sealed::Sealed for $ty {}

    impl crate::claims::Claims for $ty {
      const TOKEN_TYPE: crate::typ::TokenType = $typ;
      type Header = $header;

      fn from_json(json: &[u8]) -> Result<Self, crate::claims::ClaimsError> {
        let claims = Self::from_object(&crate::claims::parse(json)?)?;
        claims.validate()?;
        Ok(claims)
      }

      fn to_json(&self) -> Result<String, crate::claims::ClaimsError> {
        self.validate()?;
        Ok(self.writer().finish())
      }
    }
  };
}
pub(crate) use impl_claims;

pub(crate) fn parse(json: &[u8]) -> Result<Object, ClaimsError> {
  json::parse_object(json).map_err(|e| match e {
    JsonError::Syntax | JsonError::NotObject => ClaimsError::Json,
  })
}

/// A `sub` value: `github:` followed by the numeric GitHub account ID (section "Enrollment
/// rules").
///
/// Leading zeros and zero itself are rejected, so each account has exactly one `sub`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Subject(u64);

impl Subject {
  /// The prefix of every subject.
  pub const PREFIX: &'static str = "github:";

  /// The subject for a GitHub account ID, or `None` for zero, which GitHub never assigns.
  #[must_use]
  pub const fn github(id: u64) -> Option<Self> {
    if id == 0 { None } else { Some(Self(id)) }
  }

  /// The numeric GitHub account ID.
  #[must_use]
  pub const fn github_id(&self) -> u64 {
    self.0
  }
}

impl fmt::Display for Subject {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}{}", Self::PREFIX, self.0)
  }
}

impl FromStr for Subject {
  type Err = ClaimsError;

  fn from_str(s: &str) -> Result<Self, Self::Err> {
    let digits = s.strip_prefix(Self::PREFIX).ok_or(ClaimsError::Invalid)?;
    if digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
      return Err(ClaimsError::Invalid);
    }
    let id = digits.parse().map_err(|_| ClaimsError::Invalid)?;
    Self::github(id).ok_or(ClaimsError::Invalid)
  }
}

/// A `cnf` confirmation (RFC 7800) binding a token to a key or certificate. A token is bound
/// one way only (section "mTLS binding profile").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Confirmation {
  /// `jkt`: the SHA-256 JWK thumbprint of a DPoP delegated key (section "Bound SSH token").
  Jkt([u8; 32]),
  /// `x5t#S256`: the SHA-256 hash of a DER TLS client certificate (section "Binding").
  X5tS256([u8; 32]),
}

impl Confirmation {
  pub(crate) fn from_object(object: &Object) -> Result<Self, ClaimsError> {
    let mut names = object.names();
    let (Some(name), None) = (names.next(), names.next()) else {
      // Empty, or more than one member: both `jkt` and `x5t#S256`, or an unknown method.
      return Err(ClaimsError::Invalid);
    };
    let value = decode_thumbprint(object.str(name)?)?;
    match name {
      "jkt" => Ok(Self::Jkt(value)),
      "x5t#S256" => Ok(Self::X5tS256(value)),
      _ => Err(ClaimsError::Invalid),
    }
  }

  pub(crate) fn writer(&self) -> ObjectWriter {
    match self {
      Self::Jkt(value) => ObjectWriter::new().str("jkt", &base64url::encode(value)),
      Self::X5tS256(value) => ObjectWriter::new().str("x5t#S256", &base64url::encode(value)),
    }
  }

  /// The confirmation value as it appears in the token, base64url.
  #[must_use]
  pub fn encoded(&self) -> String {
    match self {
      Self::Jkt(value) | Self::X5tS256(value) => base64url::encode(value),
    }
  }
}

fn decode_thumbprint(text: &str) -> Result<[u8; 32], ClaimsError> {
  base64url::decode(text)
    .map_err(|_| ClaimsError::Invalid)?
    .try_into()
    .map_err(|_| ClaimsError::Invalid)
}

pub(crate) fn opt_confirmation(object: &Object) -> Result<Option<Confirmation>, ClaimsError> {
  object.opt_object("cnf")?.map(Confirmation::from_object).transpose()
}

/// A `cnf` of exactly `{"kid": "dk:..."}` (RFC 7800 section 3.4), as access tokens and `epy`
/// headers carry it. Any other member, `jkt` included, is rejected: `jkt` is only ever a JWK
/// thumbprint (RFC 9449), and a `dk:` key ID is not one.
pub(crate) fn device_kid_confirmation(object: &Object) -> Result<CompositeKeyId, ClaimsError> {
  if object.names().any(|name| name != "kid") {
    return Err(ClaimsError::Invalid);
  }
  let kid: CompositeKeyId = object.str("kid")?.parse().map_err(|_| ClaimsError::Invalid)?;
  if kid.role() != KeyRole::Device {
    return Err(ClaimsError::Invalid);
  }
  Ok(kid)
}

pub(crate) fn subject(object: &Object, name: &str) -> Result<Subject, ClaimsError> {
  object.str(name)?.parse()
}

/// Checks a string that must be present and non-empty.
pub(crate) fn non_empty(value: &str) -> Result<(), ClaimsError> {
  if value.is_empty() {
    Err(ClaimsError::Invalid)
  } else {
    Ok(())
  }
}

/// Checks a `preferred_username`: a GitHub login, 1 to [`MAX_GITHUB_LOGIN_LEN`] ASCII letters,
/// digits and hyphens (section "Conventions").
///
/// The rules GitHub applies to new logins (no leading, trailing or doubled hyphen) are not
/// checked: older logins break them.
pub(crate) fn github_login(value: &str) -> Result<(), ClaimsError> {
  if (1..=MAX_GITHUB_LOGIN_LEN).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
  {
    Ok(())
  } else {
    Err(ClaimsError::Invalid)
  }
}

/// Checks an HTTP method: a non-empty RFC 9110 token.
pub(crate) fn check_htm(value: &str) -> Result<(), ClaimsError> {
  let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
  if value.is_empty() || !value.bytes().all(tchar) {
    return Err(ClaimsError::Invalid);
  }
  Ok(())
}

/// Checks an HTTP target URI for `htu`: non-empty, with no query and no fragment (RFC 9449
/// section 4.2; section "Sudo token, direct form").
pub(crate) fn check_htu(value: &str) -> Result<(), ClaimsError> {
  if value.is_empty() || value.contains(['?', '#']) || value.chars().any(char::is_control) {
    return Err(ClaimsError::Invalid);
  }
  Ok(())
}

/// Checks an OAuth `scope`: space-separated scope tokens, each one or more of `%x21 / %x23-5B /
/// %x5D-7E` (RFC 6749 section 3.3), with no empty token and no token listed twice (section
/// "Sudo token for the exchange").
///
/// # Errors
///
/// Returns [`ClaimsError::Invalid`] for any other value.
pub fn check_scope(value: &str) -> Result<(), ClaimsError> {
  let scope_char = |b: u8| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b);
  let well_formed = value
    .split(' ')
    .all(|token| !token.is_empty() && token.bytes().all(scope_char));
  let repeated = value.split(' ').enumerate().any(|(index, token)| {
    value
      .split(' ')
      .skip(index.saturating_add(1))
      .any(|other| other == token)
  });
  if well_formed && !repeated {
    Ok(())
  } else {
    Err(ClaimsError::Invalid)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn subjects() {
    let sub: Subject = "github:171284".parse().unwrap();
    assert_eq!(sub.github_id(), 171_284);
    assert_eq!(sub.to_string(), "github:171284");
    for bad in [
      "",
      "github:",
      "github:0",
      "github:0171284",
      "github:-1",
      "github:+1",
      "github:1 ",
      "github:18446744073709551616",
      "GitHub:1",
      "gitlab:1",
      "171284",
    ] {
      assert_eq!(bad.parse::<Subject>(), Err(ClaimsError::Invalid), "{bad:?}");
    }
    assert!("github:18446744073709551615".parse::<Subject>().is_ok());
    assert_eq!(Subject::github(0), None);
  }

  #[test]
  fn lifetimes() {
    assert_eq!(check_lifetime(100, 700, SSH_TOKEN_MAX_LIFETIME), Ok(()));
    assert_eq!(
      check_lifetime(100, 701, SSH_TOKEN_MAX_LIFETIME),
      Err(LifetimeError::TooLong)
    );
    assert_eq!(check_lifetime(100, 100, 600), Err(LifetimeError::NotAfterIssue));
    assert_eq!(check_lifetime(100, 99, 600), Err(LifetimeError::NotAfterIssue));
    assert_eq!(check_lifetime(0, u64::MAX, u64::MAX), Ok(()));
    assert_eq!(check_lifetime(u64::MAX, 0, 600), Err(LifetimeError::NotAfterIssue));
  }

  #[test]
  fn confirmations() {
    let parse = |json: &str| Confirmation::from_object(&parse(json.as_bytes()).unwrap());
    let jkt = parse(r#"{"jkt":"s4EHiPy3sorcUBc8KQqDLgKEGjNWWcaHNguntrRUBq8"}"#).unwrap();
    assert!(matches!(jkt, Confirmation::Jkt(_)));
    assert_eq!(jkt.encoded(), "s4EHiPy3sorcUBc8KQqDLgKEGjNWWcaHNguntrRUBq8");
    assert_eq!(
      jkt.writer().finish(),
      r#"{"jkt":"s4EHiPy3sorcUBc8KQqDLgKEGjNWWcaHNguntrRUBq8"}"#
    );
    let x5t = parse(r#"{"x5t#S256":"SWUfF2F-tjzRC20k5rDRoD3RPZVWCUPgJRw2OBQ56zs"}"#).unwrap();
    assert!(matches!(x5t, Confirmation::X5tS256(_)));
    for bad in [
      "{}",
      r#"{"jkt":"s4EHiPy3sorcUBc8KQqDLgKEGjNWWcaHNguntrRUBq8","x5t#S256":"SWUfF2F-tjzRC20k5rDRoD3RPZVWCUPgJRw2OBQ56zs"}"#,
      r#"{"jwk":{}}"#,
      r#"{"kid":"x"}"#,
      r#"{"jkt":"s4EHiPy3sorcUBc8KQqDLgKEGjNWWcaHNguntrRUBq"}"#,
      r#"{"jkt":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg"}"#,
      r#"{"kid":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg"}"#,
      r#"{"jkt":1}"#,
    ] {
      assert_eq!(parse(bad), Err(ClaimsError::Invalid), "{bad}");
    }
  }

  #[test]
  fn preferred_username_is_a_github_login() {
    for ok in [
      "sgammon",
      "a",
      "elide-dev",
      "Mixed-Case-9",
      "trailing-",
      "-leading",
      "double--hyphen",
    ] {
      assert_eq!(github_login(ok), Ok(()), "{ok}");
    }
    assert_eq!(github_login(&"a".repeat(MAX_GITHUB_LOGIN_LEN)), Ok(()));
    for bad in ["", "under_score", "dot.name", "space name", "ümlaut", "at@sign", "a\n"] {
      assert_eq!(github_login(bad), Err(ClaimsError::Invalid), "{bad}");
    }
    assert_eq!(
      github_login(&"a".repeat(MAX_GITHUB_LOGIN_LEN + 1)),
      Err(ClaimsError::Invalid)
    );
    // Every claims type that carries it checks it.
    let ssh = br#"{"sub":"github:1","preferred_username":"a_b","aud":"x","iat":1,"exp":2,"jti":"j"}"#;
    assert_eq!(SshClaims::from_json(ssh), Err(ClaimsError::Invalid));
    let device = br#"{"sub":"github:1","preferred_username":"a.b","aud":"x","iat":1,"exp":2,"jti":"j"}"#;
    assert_eq!(DeviceClaims::from_json(device), Err(ClaimsError::Invalid));
  }

  #[test]
  fn field_checks() {
    assert!(check_htm("POST").is_ok());
    for bad in ["", "PO ST", "GET\n", "GÉT"] {
      assert!(check_htm(bad).is_err(), "{bad:?}");
    }
    assert!(check_htu("https://admin.elide.cloud/v1/cache/purge").is_ok());
    for bad in ["", "https://a/b?c=d", "https://a/b#f", "https://a/\nb"] {
      assert!(check_htu(bad).is_err(), "{bad:?}");
    }
    assert!(check_scope("admin:cache.purge").is_ok());
    assert!(check_scope("a b c").is_ok());
    for bad in [
      "",
      " ",
      "a  b",
      " a",
      "a ",
      "a\"b",
      "a\\b",
      "é",
      "a a",
      "a b a",
      "admin:x admin:x",
    ] {
      assert!(check_scope(bad).is_err(), "{bad:?}");
    }
  }
}
