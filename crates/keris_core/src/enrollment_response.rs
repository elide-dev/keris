//! The enrollment response (section "Enrollment response"): what the server returns once it has
//! pinned the keys an enrollment statement named, including the device secret of the `epy`
//! profile.
//!
//! The response is a strict JSON object: a duplicate member anywhere is rejected, and members
//! this type does not know are ignored, as the specification requires of clients.

use core::fmt;

use crate::claims::{MAX_CLOCK_SKEW, MAX_ENROLLMENT_VALIDITY, Subject};
use crate::device_secret::DeviceSecret;
use crate::epy::psk_id_is_valid;
use crate::json::{self, Json, Member, Object};
use crate::kid::{CompositeKeyId, KeyRole};

/// Why an enrollment response is unacceptable. Deliberately coarse: it never says anything about
/// the secret's value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EnrollmentResponseError {
  /// The response is not a JSON object, or holds a duplicate member.
  #[error("enrollment response is not a JSON object")]
  Json,
  /// A required member is missing.
  #[error("enrollment response lacks a required member")]
  Missing,
  /// Exactly one of `psk` and `psk_id` is present.
  #[error("enrollment response carries only one of psk and psk_id")]
  Incomplete,
  /// A member has the wrong type or a malformed value: `psk` is not 32 bytes of canonical
  /// unpadded base64url, `psk_id` is not a valid identifier, `dk` or `sk` is not a key ID of its
  /// role, `sub` is not a GitHub subject, or `preferred_username` is empty.
  #[error("enrollment response member is malformed")]
  Invalid,
  /// `sub`, `dk` or `sk` is not what the client enrolled.
  #[error("enrollment response names another account or other keys")]
  Mismatch,
  /// `expires_at` is not in the future, or lies further ahead than an enrollment may last.
  #[error("enrollment response expiry is out of range")]
  Expiry,
}

impl From<Member> for EnrollmentResponseError {
  fn from(member: Member) -> Self {
    match member {
      Member::Missing => Self::Missing,
      Member::Invalid => Self::Invalid,
    }
  }
}

/// A parsed enrollment response.
///
/// Parsing checks every member's form; [`EnrollmentResponse::check`] then compares it with what
/// the client enrolled and with the clock. Use the response only after both succeed.
///
/// `Debug` never shows the device secret.
pub struct EnrollmentResponse {
  /// The enrolled GitHub account: the statement's `sub`.
  pub sub: Subject,
  /// The GitHub login the server stored with the pin. A display label only.
  pub preferred_username: String,
  /// The key ID of the pinned device key.
  pub dk: CompositeKeyId,
  /// The key ID of the pinned sudo key.
  pub sk: CompositeKeyId,
  /// When the enrollment expires, in seconds since the epoch.
  pub expires_at: u64,
  secret: Option<EnrollmentSecret>,
}

impl EnrollmentResponse {
  /// Parses an enrollment response body.
  ///
  /// The device secret is decoded straight from the response text into a [`DeviceSecret`], and
  /// the parser's own copy of the `psk` text is overwritten with zeros before this returns. The
  /// response bytes themselves are the caller's to wipe; so is a copy `serde_json` makes when the
  /// `psk` string holds an escape sequence.
  ///
  /// # Errors
  ///
  /// Returns [`EnrollmentResponseError::Json`] when the body is not a JSON object or holds a
  /// duplicate member, [`EnrollmentResponseError::Missing`] when `sub`, `preferred_username`,
  /// `dk`, `sk` or `expires_at` is absent, [`EnrollmentResponseError::Incomplete`] when only one
  /// of `psk` and `psk_id` is present, and [`EnrollmentResponseError::Invalid`] for a malformed
  /// member.
  pub fn from_json(json: &[u8]) -> Result<Self, EnrollmentResponseError> {
    let mut object = json::parse_object(json).map_err(|_| EnrollmentResponseError::Json)?;
    let parsed = Self::from_object(&object);
    object.wipe_str("psk");
    parsed
  }

  fn from_object(object: &Object) -> Result<Self, EnrollmentResponseError> {
    let kid = |name, role| -> Result<CompositeKeyId, EnrollmentResponseError> {
      let kid: CompositeKeyId = object
        .str(name)?
        .parse()
        .map_err(|_| EnrollmentResponseError::Invalid)?;
      if kid.role() == role {
        Ok(kid)
      } else {
        Err(EnrollmentResponseError::Invalid)
      }
    };
    let sub = object
      .str("sub")?
      .parse()
      .map_err(|_| EnrollmentResponseError::Invalid)?;
    let preferred_username = object.str("preferred_username")?;
    crate::claims::github_login(preferred_username).map_err(|_| EnrollmentResponseError::Invalid)?;
    let response = Self {
      sub,
      preferred_username: preferred_username.to_owned(),
      dk: kid("dk", KeyRole::Device)?,
      sk: kid("sk", KeyRole::Sudo)?,
      expires_at: object.uint("expires_at")?,
      secret: EnrollmentSecret::from_members(object.get("psk"), object.get("psk_id"))?,
    };
    Ok(response)
  }

  /// Checks the response against what the client enrolled: the statement's `sub`, the key IDs
  /// of the device and sudo keys it named, and the current time `now`, in seconds since the
  /// epoch.
  ///
  /// `preferred_username` is not compared: it is a display label, and the server may store the
  /// login in GitHub's canonical case.
  ///
  /// # Errors
  ///
  /// Returns [`EnrollmentResponseError::Mismatch`] when `sub`, `dk` or `sk` differs, and
  /// [`EnrollmentResponseError::Expiry`] unless `now < expires_at` and `expires_at` is at most
  /// [`MAX_ENROLLMENT_VALIDITY`] plus [`MAX_CLOCK_SKEW`] seconds after `now`.
  pub fn check(
    &self,
    sub: &Subject,
    dk: &CompositeKeyId,
    sk: &CompositeKeyId,
    now: u64,
  ) -> Result<(), EnrollmentResponseError> {
    if self.sub != *sub || self.dk != *dk || self.sk != *sk {
      return Err(EnrollmentResponseError::Mismatch);
    }
    let latest = now
      .saturating_add(MAX_ENROLLMENT_VALIDITY)
      .saturating_add(MAX_CLOCK_SKEW);
    if self.expires_at <= now || self.expires_at > latest {
      return Err(EnrollmentResponseError::Expiry);
    }
    Ok(())
  }

  /// The device secret and its `psk_id`, present when the server implements the `epy` profile.
  #[must_use]
  pub const fn secret(&self) -> Option<&EnrollmentSecret> {
    self.secret.as_ref()
  }

  /// Takes the device secret out of the response, for example to seal it into platform storage.
  #[must_use]
  pub fn into_secret(self) -> Option<EnrollmentSecret> {
    self.secret
  }
}

impl fmt::Debug for EnrollmentResponse {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("EnrollmentResponse")
      .field("sub", &self.sub)
      .field("preferred_username", &self.preferred_username)
      .field("dk", &self.dk)
      .field("sk", &self.sk)
      .field("expires_at", &self.expires_at)
      .field("secret", &self.secret)
      .finish()
  }
}

/// The device secret and its `psk_id`, as an enrollment response delivers them (section "Device
/// secret").
///
/// `Debug` shows the `psk_id` but never the secret.
pub struct EnrollmentSecret {
  psk_id: String,
  secret: DeviceSecret,
}

impl EnrollmentSecret {
  fn from_members(psk: Option<&Json>, psk_id: Option<&Json>) -> Result<Option<Self>, EnrollmentResponseError> {
    match (psk, psk_id) {
      (None, None) => Ok(None),
      (Some(Json::String(psk)), Some(Json::String(psk_id))) => {
        if !psk_id_is_valid(psk_id) {
          return Err(EnrollmentResponseError::Invalid);
        }
        let secret = DeviceSecret::from_base64url(psk).ok_or(EnrollmentResponseError::Invalid)?;
        Ok(Some(Self {
          psk_id: psk_id.clone(),
          secret,
        }))
      }
      (Some(_), Some(_)) => Err(EnrollmentResponseError::Invalid),
      (Some(_), None) | (None, Some(_)) => Err(EnrollmentResponseError::Incomplete),
    }
  }

  /// The `psk_id`, as the client must later send it in each `epy` header.
  #[must_use]
  pub fn psk_id(&self) -> &str {
    &self.psk_id
  }

  /// The device secret.
  #[must_use]
  pub const fn secret(&self) -> &DeviceSecret {
    &self.secret
  }

  /// Splits into the `psk_id` and the device secret.
  #[must_use]
  pub fn into_parts(self) -> (String, DeviceSecret) {
    (self.psk_id, self.secret)
  }
}

impl fmt::Debug for EnrollmentSecret {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("EnrollmentSecret")
      .field("psk_id", &self.psk_id)
      .finish_non_exhaustive()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  /// The specification's example response, with the `epy` members.
  const RESPONSE: &str = r#"{"sub":"github:171284","preferred_username":"sgammon","dk":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg","sk":"sk:melX--GU1RhCBKqF7mIhFLBBI10YOzZvHWur4NmD_No","expires_at":1804795740,"psk_id":"n9n6igTrfFuGn2lDUiHL0Q","psk":"SQwRrHi5zqgw-zkKcNBqiingnpuix_JMdCsXk2ea7Tw"}"#;
  const EPY_MEMBERS: &str = r#","psk_id":"n9n6igTrfFuGn2lDUiHL0Q","psk":"SQwRrHi5zqgw-zkKcNBqiingnpuix_JMdCsXk2ea7Tw""#;
  const SECRET: [u8; 32] = [
    0x49, 0x0c, 0x11, 0xac, 0x78, 0xb9, 0xce, 0xa8, 0x30, 0xfb, 0x39, 0x0a, 0x70, 0xd0, 0x6a, 0x8a, 0x29, 0xe0, 0x9e,
    0x9b, 0xa2, 0xc7, 0xf2, 0x4c, 0x74, 0x2b, 0x17, 0x93, 0x67, 0x9a, 0xed, 0x3c,
  ];
  /// The statement's `iat`: the response is checked as if it arrived then.
  const NOW: u64 = 1_797_019_740;

  fn parse(json: &str) -> Result<EnrollmentResponse, EnrollmentResponseError> {
    EnrollmentResponse::from_json(json.as_bytes())
  }

  fn enrolled() -> (Subject, CompositeKeyId, CompositeKeyId) {
    (
      "github:171284".parse().unwrap(),
      "dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg".parse().unwrap(),
      "sk:melX--GU1RhCBKqF7mIhFLBBI10YOzZvHWur4NmD_No".parse().unwrap(),
    )
  }

  #[test]
  fn reads_every_member_and_hides_the_secret() {
    let parsed = parse(RESPONSE).unwrap();
    let (sub, dk, sk) = enrolled();
    assert_eq!((parsed.sub, parsed.dk, parsed.sk), (sub, dk, sk));
    assert_eq!(parsed.preferred_username, "sgammon");
    assert_eq!(parsed.expires_at, 1_804_795_740);
    assert_eq!(parsed.check(&sub, &dk, &sk, NOW), Ok(()));
    let debug = format!("{parsed:?}");
    assert!(debug.contains(r#"secret: Some(EnrollmentSecret { psk_id: "n9n6igTrfFuGn2lDUiHL0Q", .. })"#));
    assert!(!debug.contains("SQwR"), "{debug}");
    let secret = parsed.into_secret().unwrap();
    assert_eq!(secret.psk_id(), "n9n6igTrfFuGn2lDUiHL0Q");
    assert_eq!(secret.secret().expose(), &SECRET);
    let (psk_id, secret) = secret.into_parts();
    assert_eq!(psk_id, "n9n6igTrfFuGn2lDUiHL0Q");
    assert_eq!(secret.expose(), &SECRET);
  }

  #[test]
  fn a_core_response_has_no_secret_and_unknown_members_are_ignored() {
    let core = RESPONSE.replace(EPY_MEMBERS, "");
    assert!(parse(&core).unwrap().secret().is_none());
    let extra = RESPONSE.replace("{", r#"{"future":{"x":[1,2]},"#);
    assert!(parse(&extra).unwrap().secret().is_some());
  }

  #[test]
  fn checks_what_was_enrolled_and_the_expiry() {
    let parsed = parse(RESPONSE).unwrap();
    let (sub, dk, sk) = enrolled();
    let other_dk = CompositeKeyId::new(KeyRole::Device, [7; 32]);
    let other_sk = CompositeKeyId::new(KeyRole::Sudo, [7; 32]);
    let other_sub = Subject::github(1).unwrap();
    for (sub, dk, sk) in [(&other_sub, &dk, &sk), (&sub, &other_dk, &sk), (&sub, &dk, &other_sk)] {
      assert_eq!(parsed.check(sub, dk, sk, NOW), Err(EnrollmentResponseError::Mismatch));
    }
    let expires = parsed.expires_at;
    // In the future, and no further ahead than 90 days plus the clock skew.
    assert_eq!(parsed.check(&sub, &dk, &sk, expires - 1), Ok(()));
    assert_eq!(
      parsed.check(&sub, &dk, &sk, expires),
      Err(EnrollmentResponseError::Expiry)
    );
    let earliest = expires - MAX_ENROLLMENT_VALIDITY - MAX_CLOCK_SKEW;
    assert_eq!(parsed.check(&sub, &dk, &sk, earliest), Ok(()));
    assert_eq!(
      parsed.check(&sub, &dk, &sk, earliest - 1),
      Err(EnrollmentResponseError::Expiry)
    );
    assert_eq!(
      parsed.check(&sub, &dk, &sk, u64::MAX),
      Err(EnrollmentResponseError::Expiry)
    );
  }

  #[test]
  fn rejects_malformed_members() {
    let psk = "SQwRrHi5zqgw-zkKcNBqiingnpuix_JMdCsXk2ea7Tw";
    let psk_id = r#""psk_id":"n9n6igTrfFuGn2lDUiHL0Q""#;
    let dk = "dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg";
    let sk = "sk:melX--GU1RhCBKqF7mIhFLBBI10YOzZvHWur4NmD_No";
    for (from, to, error) in [
      (
        r#","psk_id":"n9n6igTrfFuGn2lDUiHL0Q""#,
        "",
        EnrollmentResponseError::Incomplete,
      ),
      (
        format!(r#","psk":"{psk}""#).as_str(),
        "",
        EnrollmentResponseError::Incomplete,
      ),
      // Padded, standard alphabet, non-canonical trailing bits, short, long, empty.
      (
        psk,
        "SQwRrHi5zqgw-zkKcNBqiingnpuix_JMdCsXk2ea7Tw=",
        EnrollmentResponseError::Invalid,
      ),
      (
        psk,
        "SQwRrHi5zqgw+zkKcNBqiingnpuix/JMdCsXk2ea7Tw",
        EnrollmentResponseError::Invalid,
      ),
      (
        psk,
        "SQwRrHi5zqgw-zkKcNBqiingnpuix_JMdCsXk2ea7Tx",
        EnrollmentResponseError::Invalid,
      ),
      (
        psk,
        "SQwRrHi5zqgw-zkKcNBqiingnpuix_JMdCsXk2ea7",
        EnrollmentResponseError::Invalid,
      ),
      (
        psk,
        "SQwRrHi5zqgw-zkKcNBqiingnpuix_JMdCsXk2ea7TwAA",
        EnrollmentResponseError::Invalid,
      ),
      (psk, "", EnrollmentResponseError::Invalid),
      (
        format!(r#""psk":"{psk}""#).as_str(),
        r#""psk":null"#,
        EnrollmentResponseError::Invalid,
      ),
      (psk_id, r#""psk_id":"""#, EnrollmentResponseError::Invalid),
      (psk_id, r#""psk_id":"n9n6 igTr""#, EnrollmentResponseError::Invalid),
      (psk_id, r#""psk_id":7"#, EnrollmentResponseError::Invalid),
      // The members every response carries.
      (r#""sub":"github:171284","#, "", EnrollmentResponseError::Missing),
      (
        r#""preferred_username":"sgammon","#,
        "",
        EnrollmentResponseError::Missing,
      ),
      (
        format!(r#""dk":"{dk}","#).as_str(),
        "",
        EnrollmentResponseError::Missing,
      ),
      (
        format!(r#""sk":"{sk}","#).as_str(),
        "",
        EnrollmentResponseError::Missing,
      ),
      (r#""expires_at":1804795740,"#, "", EnrollmentResponseError::Missing),
      ("github:171284", "171284", EnrollmentResponseError::Invalid),
      (r#""sgammon""#, r#""""#, EnrollmentResponseError::Invalid),
      (r#""sgammon""#, "null", EnrollmentResponseError::Invalid),
      (r#""dk":"dk:"#, r#""dk":"sk:"#, EnrollmentResponseError::Invalid),
      (r#""sk":"sk:"#, r#""sk":"dk:"#, EnrollmentResponseError::Invalid),
      (dk, "SHA256:x", EnrollmentResponseError::Invalid),
      ("1804795740", "-1", EnrollmentResponseError::Invalid),
      ("1804795740", "1804795740.5", EnrollmentResponseError::Invalid),
      ("1804795740", r#""1804795740""#, EnrollmentResponseError::Invalid),
      // Duplicates are rejected, even of a member this type does not read.
      ("{", r#"{"psk":"AAAA","#, EnrollmentResponseError::Json),
      ("{", r#"{"sub":"github:1","#, EnrollmentResponseError::Json),
      ("{", r#"{"x":1,"x":2,"#, EnrollmentResponseError::Json),
    ] {
      let json = RESPONSE.replacen(from, to, 1);
      assert_ne!(json, RESPONSE, "{from}");
      assert_eq!(parse(&json).err(), Some(error), "{to}");
    }
    let long = RESPONSE.replace("n9n6igTrfFuGn2lDUiHL0Q", &"A".repeat(129));
    assert_eq!(parse(&long).err(), Some(EnrollmentResponseError::Invalid));
    for bad in ["", "[]", "\"psk\"", "{", "null"] {
      assert_eq!(parse(bad).err(), Some(EnrollmentResponseError::Json), "{bad}");
    }
  }

  #[test]
  fn wipes_the_parsed_psk_text() {
    let mut object = json::parse_object(RESPONSE.as_bytes()).unwrap();
    object.wipe_str("psk");
    assert_eq!(object.get("psk"), Some(&Json::String(String::new())));
    assert_eq!(
      object.get("psk_id"),
      Some(&Json::String("n9n6igTrfFuGn2lDUiHL0Q".to_owned()))
    );
  }
}
