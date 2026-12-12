//! The enrollment response members of the `epy` profile (sections "Device secret" and "Core:
//! enrollment"): `psk`, the device secret, and `psk_id`, its identifier.
//!
//! The specification defines no other response member normatively, so this type reads only
//! these two and ignores the rest. The response must still be a strict JSON object: a duplicate
//! member anywhere is rejected.

use core::fmt;

use crate::device_secret::DeviceSecret;
use crate::epy::psk_id_is_valid;
use crate::json::{self, Json};

/// Why an enrollment response's `epy` members are unacceptable. Deliberately coarse: it never
/// says anything about the secret's value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EnrollmentResponseError {
  /// The response is not a JSON object, or holds a duplicate member.
  #[error("enrollment response is not a JSON object")]
  Json,
  /// Exactly one of `psk` and `psk_id` is present.
  #[error("enrollment response carries only one of psk and psk_id")]
  Incomplete,
  /// `psk` is not 32 bytes of canonical unpadded base64url, or `psk_id` is not a valid
  /// identifier, or either is not a string.
  #[error("enrollment response psk or psk_id is malformed")]
  Invalid,
}

/// The device secret and its `psk_id`, as an enrollment response delivers them.
///
/// `Debug` shows the `psk_id` but never the secret. The secret is decoded straight from the
/// response text into a [`DeviceSecret`], and the parser's own copy of the `psk` text is
/// overwritten with zeros before parsing returns. The response bytes themselves are the caller's
/// to wipe; so is a copy `serde_json` makes when the `psk` string holds an escape sequence.
pub struct EnrollmentSecret {
  psk_id: String,
  secret: DeviceSecret,
}

impl EnrollmentSecret {
  /// Reads `psk` and `psk_id` from an enrollment response body.
  ///
  /// Returns `Ok(None)` when neither is present: the server does not implement the `epy`
  /// profile.
  ///
  /// # Errors
  ///
  /// Returns [`EnrollmentResponseError::Json`] when the body is not a JSON object or holds a
  /// duplicate member, [`EnrollmentResponseError::Incomplete`] when only one of the two members
  /// is present, and [`EnrollmentResponseError::Invalid`] when `psk` is not exactly 32 bytes of
  /// canonical unpadded base64url or `psk_id` is not non-empty canonical unpadded base64url of at
  /// most 128 characters.
  pub fn from_response_json(json: &[u8]) -> Result<Option<Self>, EnrollmentResponseError> {
    let mut object = json::parse_object(json).map_err(|_| EnrollmentResponseError::Json)?;
    let parsed = Self::from_members(object.get("psk"), object.get("psk_id"));
    object.wipe_str("psk");
    parsed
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

  /// Splits into the `psk_id` and the device secret, for example to seal the secret into
  /// platform storage.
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

  /// The specification's example response, with the `epy` members added.
  const RESPONSE: &str = r#"{"sub":"github:171284","preferred_username":"sgammon","dk":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg","sk":"sk:melX--GU1RhCBKqF7mIhFLBBI10YOzZvHWur4NmD_No","expires_at":1804795740,"psk_id":"n9n6igTrfFuGn2lDUiHL0Q","psk":"SQwRrHi5zqgw-zkKcNBqiingnpuix_JMdCsXk2ea7Tw"}"#;
  const SECRET: [u8; 32] = [
    0x49, 0x0c, 0x11, 0xac, 0x78, 0xb9, 0xce, 0xa8, 0x30, 0xfb, 0x39, 0x0a, 0x70, 0xd0, 0x6a, 0x8a, 0x29, 0xe0, 0x9e,
    0x9b, 0xa2, 0xc7, 0xf2, 0x4c, 0x74, 0x2b, 0x17, 0x93, 0x67, 0x9a, 0xed, 0x3c,
  ];

  fn parse(json: &str) -> Result<Option<EnrollmentSecret>, EnrollmentResponseError> {
    EnrollmentSecret::from_response_json(json.as_bytes())
  }

  #[test]
  fn reads_the_secret_and_hides_it() {
    let parsed = parse(RESPONSE).unwrap().unwrap();
    assert_eq!(parsed.psk_id(), "n9n6igTrfFuGn2lDUiHL0Q");
    assert_eq!(parsed.secret().expose(), &SECRET);
    let debug = format!("{parsed:?}");
    assert_eq!(debug, r#"EnrollmentSecret { psk_id: "n9n6igTrfFuGn2lDUiHL0Q", .. }"#);
    let (psk_id, secret) = parsed.into_parts();
    assert_eq!(psk_id, "n9n6igTrfFuGn2lDUiHL0Q");
    assert_eq!(secret.expose(), &SECRET);
  }

  #[test]
  fn a_response_without_epy_members_has_no_secret() {
    let core = RESPONSE.replace(
      r#","psk_id":"n9n6igTrfFuGn2lDUiHL0Q","psk":"SQwRrHi5zqgw-zkKcNBqiingnpuix_JMdCsXk2ea7Tw""#,
      "",
    );
    assert!(parse(&core).unwrap().is_none());
    assert!(parse("{}").unwrap().is_none());
  }

  #[test]
  fn rejects_malformed_members() {
    let psk = "SQwRrHi5zqgw-zkKcNBqiingnpuix_JMdCsXk2ea7Tw";
    for (from, to, error) in [
      (
        r#","psk_id":"n9n6igTrfFuGn2lDUiHL0Q""#,
        "",
        EnrollmentResponseError::Incomplete,
      ),
      (
        r#","psk":"SQwRrHi5zqgw-zkKcNBqiingnpuix_JMdCsXk2ea7Tw""#,
        "",
        EnrollmentResponseError::Incomplete,
      ),
      // Padded, standard alphabet, non-canonical trailing bits, short, long, wrong type.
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
        r#""psk":"SQwRrHi5zqgw-zkKcNBqiingnpuix_JMdCsXk2ea7Tw""#,
        r#""psk":null"#,
        EnrollmentResponseError::Invalid,
      ),
      (
        r#""psk_id":"n9n6igTrfFuGn2lDUiHL0Q""#,
        r#""psk_id":"""#,
        EnrollmentResponseError::Invalid,
      ),
      (
        r#""psk_id":"n9n6igTrfFuGn2lDUiHL0Q""#,
        r#""psk_id":"n9n6 igTr""#,
        EnrollmentResponseError::Invalid,
      ),
      (
        r#""psk_id":"n9n6igTrfFuGn2lDUiHL0Q""#,
        r#""psk_id":7"#,
        EnrollmentResponseError::Invalid,
      ),
      // Duplicates are rejected, even of a member this type does not read.
      ("{", r#"{"psk":"AAAA","#, EnrollmentResponseError::Json),
      ("{", r#"{"sub":"github:1","#, EnrollmentResponseError::Json),
    ] {
      let json = RESPONSE.replacen(from, to, 1);
      assert_ne!(json, RESPONSE, "{from}");
      assert_eq!(parse(&json).err(), Some(error), "{to}");
    }
    let psk_id = "A".repeat(129);
    let long = RESPONSE.replace("n9n6igTrfFuGn2lDUiHL0Q", &psk_id);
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
