//! The enrollment response (section "Enrollment response"): what the server returns once it has
//! pinned the keys an enrollment statement named, including the device secret of the `epy`
//! profile.
//!
//! The response is a strict JSON object: a duplicate member anywhere is rejected, and members
//! this type does not know are ignored, as the specification requires of clients.

use core::fmt;

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroize;

use crate::claims::{MAX_CLOCK_SKEW, MAX_ENROLLMENT_VALIDITY, Subject};
use crate::device_secret::DeviceSecret;
use crate::epy::psk_id_is_valid;
use crate::json::{self, Json, Member, Object, ObjectWriter};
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
  /// A response for the server to send: the account and login stored with the pin, the key IDs
  /// of the pinned device and sudo keys, the expiry, and with the `epy` profile the device
  /// secret.
  ///
  /// Only the members' form is checked here. That the values are the ones the server pinned is
  /// the server's to ensure; `keris_issuer` builds the response from its pin record.
  ///
  /// # Errors
  ///
  /// Returns [`EnrollmentResponseError::Invalid`] when `dk` is not a device key ID, `sk` is not
  /// a sudo key ID, or `preferred_username` is not a GitHub login.
  pub fn new(
    sub: Subject,
    preferred_username: impl Into<String>,
    dk: CompositeKeyId,
    sk: CompositeKeyId,
    expires_at: u64,
    secret: Option<EnrollmentSecret>,
  ) -> Result<Self, EnrollmentResponseError> {
    let preferred_username = preferred_username.into();
    crate::claims::github_login(&preferred_username).map_err(|_| EnrollmentResponseError::Invalid)?;
    if dk.role() != KeyRole::Device || sk.role() != KeyRole::Sudo {
      return Err(EnrollmentResponseError::Invalid);
    }
    Ok(Self {
      sub,
      preferred_username,
      dk,
      sk,
      expires_at,
      secret,
    })
  }

  /// The response as compact JSON, members in the order of the specification's example: `sub`,
  /// `preferred_username`, `dk`, `sk`, `expires_at`, then `psk_id` and `psk` when there is a
  /// device secret.
  ///
  /// The text is built in one allocation of its final size, so no partial copy of the secret is
  /// left behind in memory a growing buffer gave up, and it is overwritten with zeros when the
  /// returned value is dropped.
  #[must_use]
  pub fn to_json(&self) -> EnrollmentResponseJson {
    let mut head = ObjectWriter::new()
      .str("sub", &self.sub.to_string())
      .str("preferred_username", &self.preferred_username)
      .str("dk", &self.dk.to_string())
      .str("sk", &self.sk.to_string())
      .uint("expires_at", self.expires_at);
    let Some(secret) = &self.secret else {
      return EnrollmentResponseJson(head.finish());
    };
    head = head.str("psk_id", &secret.psk_id);
    let mut head = head.finish();
    // The closing brace goes back on after `psk`.
    head.pop();
    let mut psk = [0u8; DEVICE_SECRET_BASE64_LEN];
    let mut json = String::with_capacity(
      head
        .len()
        .saturating_add(PSK_MEMBER.len())
        .saturating_add(DEVICE_SECRET_BASE64_LEN)
        .saturating_add(2),
    );
    json.push_str(&head);
    json.push_str(PSK_MEMBER);
    // Unpadded base64url of 32 bytes is always 43 characters, so this cannot fail.
    if let Ok(encoded) = Base64UrlUnpadded::encode(secret.secret.expose(), &mut psk) {
      json.push_str(encoded);
    }
    psk.zeroize();
    json.push_str("\"}");
    EnrollmentResponseJson(json)
  }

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
  /// A device secret with its `psk_id`, for the server to send: unpadded base64url, at most
  /// [`crate::MAX_PSK_ID_LEN`] characters, of at least [`crate::MIN_PSK_ID_BYTES`] bytes
  /// (sections "Encrypted payload protected header" and "Device secret").
  ///
  /// # Errors
  ///
  /// Returns [`EnrollmentResponseError::Invalid`] for a `psk_id` not in that form.
  pub fn new(psk_id: impl Into<String>, secret: DeviceSecret) -> Result<Self, EnrollmentResponseError> {
    let psk_id = psk_id.into();
    if !psk_id_is_valid(&psk_id) {
      return Err(EnrollmentResponseError::Invalid);
    }
    Ok(Self { psk_id, secret })
  }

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

/// The member that carries the device secret, up to its opening quote.
const PSK_MEMBER: &str = ",\"psk\":\"";

/// The length of a device secret in unpadded base64url.
const DEVICE_SECRET_BASE64_LEN: usize = 43;

/// An enrollment response as JSON text, from [`EnrollmentResponse::to_json`].
///
/// It may carry the device secret, so `Debug` never shows it and its bytes are overwritten with
/// zeros when it is dropped. Send it with `Cache-Control: no-store` (section "Device secret").
pub struct EnrollmentResponseJson(String);

impl EnrollmentResponseJson {
  /// The JSON text.
  #[must_use]
  pub fn as_str(&self) -> &str {
    &self.0
  }

  /// The JSON text as bytes, for the response body.
  #[must_use]
  pub fn as_bytes(&self) -> &[u8] {
    self.0.as_bytes()
  }
}

impl Drop for EnrollmentResponseJson {
  fn drop(&mut self) {
    // `into_bytes` hands over the same allocation, so this wipes the text in place.
    core::mem::take(&mut self.0).into_bytes().as_mut_slice().zeroize();
  }
}

impl fmt::Debug for EnrollmentResponseJson {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("EnrollmentResponseJson(..)")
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
      // 15 bytes, one short of the minimum.
      (
        psk_id,
        r#""psk_id":"n9n6igTrfFuGn2lDUiHL""#,
        EnrollmentResponseError::Invalid,
      ),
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
  fn writes_the_example_response_and_reads_it_back() {
    let (sub, dk, sk) = enrolled();
    let secret = EnrollmentSecret::new("n9n6igTrfFuGn2lDUiHL0Q", DeviceSecret::new(SECRET)).unwrap();
    let response = EnrollmentResponse::new(sub, "sgammon", dk, sk, 1_804_795_740, Some(secret)).unwrap();
    let json = response.to_json();
    assert_eq!(json.as_str(), RESPONSE);
    assert_eq!(json.as_bytes(), RESPONSE.as_bytes());
    assert_eq!(format!("{json:?}"), "EnrollmentResponseJson(..)");
    let parsed = parse(json.as_str()).unwrap();
    assert_eq!(parsed.secret().unwrap().secret().expose(), &SECRET);
    let core = EnrollmentResponse::new(sub, "sgammon", dk, sk, 1_804_795_740, None).unwrap();
    assert_eq!(core.to_json().as_str(), RESPONSE.replace(EPY_MEMBERS, ""));
  }

  #[test]
  fn refuses_to_write_malformed_members() {
    let (sub, dk, sk) = enrolled();
    let invalid = Some(EnrollmentResponseError::Invalid);
    assert_eq!(EnrollmentResponse::new(sub, "sgammon", sk, dk, 1, None).err(), invalid);
    assert_eq!(EnrollmentResponse::new(sub, "sgammon", dk, dk, 1, None).err(), invalid);
    assert_eq!(EnrollmentResponse::new(sub, "", dk, sk, 1, None).err(), invalid);
    for psk_id in ["", "n9n6 igTr", "AA==", "n9n6igTrfFuGn2lDUiHL", &"A".repeat(129)] {
      assert_eq!(
        EnrollmentSecret::new(psk_id, DeviceSecret::new(SECRET)).err(),
        invalid,
        "{psk_id}"
      );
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
