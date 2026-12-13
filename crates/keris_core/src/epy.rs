//! The layout of the `epy` claim (section "Encrypted payload profile"): a five-part compact JWE
//! with HPKE-1 integrated encryption, its protected header, and the plaintext rules.
//!
//! ```text
//! BASE64URL(header) . BASE64URL(encapsulated key) . (empty) . BASE64URL(ciphertext) . (empty)
//! ```
//!
//! No encryption or decryption happens here: HPKE belongs to the minter and the decrypting
//! service. What both sides need to agree on byte for byte is here: the HPKE `info`
//! ([`HPKE_INFO`]), the HPKE `aad` ([`EncryptedPayload::aad`], [`EpyHeader::aad`]), the HPKE
//! `psk_id` ([`EpyHeader::psk_id_bytes`]) and the padded plaintext.

use crate::base64url;
use crate::claims::{Subject, device_kid_confirmation};
use crate::header::{self, HeaderError};
use crate::json::{self, Object, ObjectWriter};
use crate::kid::{CompositeKeyId, KeyRole, ServerKeyId};
use crate::typ::TokenType;

/// The largest plaintext after padding, in bytes.
pub const MAX_PLAINTEXT_LEN: usize = 1024;
/// The plaintext is padded with spaces to a multiple of this many bytes.
pub const PLAINTEXT_PADDING_BLOCK: usize = 64;
/// Claims the plaintext must not contain: their one source of truth is the signed outer token.
pub const RESERVED_PLAINTEXT_CLAIMS: [&str; 5] = ["sub", "aud", "iat", "exp", "jti"];
/// The longest `psk_id` header value accepted, in base64url characters.
pub const MAX_PSK_ID_LEN: usize = 128;
/// The fewest bytes a `psk_id` may encode: the server draws at least this many from its CSPRNG
/// (section "Device secret").
pub const MIN_PSK_ID_BYTES: usize = 16;
/// The HPKE `info` for `epy`: the empty octet sequence, the default of
/// draft-ietf-jose-hpke-encrypt-22 section 5 for integrated encryption.
pub const HPKE_INFO: &[u8] = b"";
/// The length of an HPKE-1 encapsulated key: an uncompressed P-384 point (RFC 9180 section 7.1).
pub const ENCAPSULATED_KEY_LEN: usize = 97;

/// Why an `epy` value or its plaintext is not acceptable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EpyError {
  /// Not five dot-separated parts with parts 1, 2 and 4 non-empty base64url and parts 3 and 5
  /// empty.
  #[error("encrypted payload is not a five-part compact JWE")]
  Framing,
  /// The protected header is not acceptable.
  #[error("encrypted payload header: {0}")]
  Header(HeaderError),
  /// The plaintext is not a JSON object, holds a duplicate member, or holds a reserved claim.
  #[error("encrypted payload plaintext is malformed")]
  Plaintext,
  /// The plaintext is longer than [`MAX_PLAINTEXT_LEN`] after padding.
  #[error("encrypted payload plaintext is too large")]
  TooLarge,
}

impl From<HeaderError> for EpyError {
  fn from(error: HeaderError) -> Self {
    Self::Header(error)
  }
}

/// An `epy` value split into its parts, borrowed from the claim. Splitting checks framing only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedPayload<'a> {
  header: &'a str,
  encapsulated_key: &'a str,
  ciphertext: &'a str,
}

impl<'a> EncryptedPayload<'a> {
  /// Splits an `epy` value.
  ///
  /// # Errors
  ///
  /// Returns [`EpyError::Framing`] unless the value has exactly five parts, the header,
  /// encapsulated key and ciphertext are non-empty base64url, and the third and fifth parts are
  /// empty.
  pub fn parse(value: &'a str) -> Result<Self, EpyError> {
    let mut parts = value.split('.');
    let (Some(header), Some(encapsulated_key), Some(""), Some(ciphertext), Some(""), None) = (
      parts.next(),
      parts.next(),
      parts.next(),
      parts.next(),
      parts.next(),
      parts.next(),
    ) else {
      return Err(EpyError::Framing);
    };
    for part in [header, encapsulated_key, ciphertext] {
      if part.is_empty()
        || !part
          .bytes()
          .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
      {
        return Err(EpyError::Framing);
      }
    }
    Ok(Self {
      header,
      encapsulated_key,
      ciphertext,
    })
  }

  /// Joins encoded parts into an `epy` value.
  #[must_use]
  pub fn compose(header: &EpyHeader, encapsulated_key: &[u8], ciphertext: &[u8]) -> String {
    format!(
      "{}.{}..{}.",
      header.encode(),
      base64url::encode(encapsulated_key),
      base64url::encode(ciphertext)
    )
  }

  /// The encoded protected header. Its ASCII bytes are the JWE additional authenticated data.
  #[must_use]
  pub const fn header_segment(&self) -> &'a str {
    self.header
  }

  /// The HPKE `aad`: `ASCII(BASE64URL(UTF8(JWE Protected Header)))`, the protected header
  /// segment exactly as received (draft-ietf-jose-hpke-encrypt-22 sections 5 and 7.1, step 15).
  #[must_use]
  pub const fn aad(&self) -> &'a [u8] {
    self.header.as_bytes()
  }

  /// Decodes and checks the protected header.
  ///
  /// # Errors
  ///
  /// Returns [`EpyError::Header`] when the header is not acceptable; see [`EpyHeader`].
  pub fn header(&self) -> Result<EpyHeader, EpyError> {
    EpyHeader::decode(self.header)
  }

  /// The HPKE encapsulated key.
  ///
  /// # Errors
  ///
  /// Returns [`EpyError::Framing`] when the part is not canonical base64url or is not
  /// [`ENCAPSULATED_KEY_LEN`] bytes.
  pub fn encapsulated_key(&self) -> Result<Vec<u8>, EpyError> {
    let key = base64url::decode(self.encapsulated_key).map_err(|_| EpyError::Framing)?;
    if key.len() != ENCAPSULATED_KEY_LEN {
      return Err(EpyError::Framing);
    }
    Ok(key)
  }

  /// The ciphertext, with its authentication tag.
  ///
  /// # Errors
  ///
  /// Returns [`EpyError::Framing`] when the part is not canonical base64url.
  pub fn ciphertext(&self) -> Result<Vec<u8>, EpyError> {
    base64url::decode(self.ciphertext).map_err(|_| EpyError::Framing)
  }
}

/// The protected header of an `epy` JWE.
///
/// Serialized as `typ`, `alg`, `kid`, `psk_id`, `sub`, `jti`, `cnf`. `typ` is always
/// `vnd.elide.cloud#epy+jwt` and `alg` always `HPKE-1`. `enc`, `zip` and every parameter not in
/// the table "Protected header parameters of epy" are rejected.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EpyHeader {
  /// The server encryption key.
  pub kid: ServerKeyId,
  /// The device secret's identifier, which selects HPKE PSK mode.
  pub psk_id: String,
  /// Must equal the outer token's `sub`.
  pub sub: Subject,
  /// Must equal the outer token's `jti`.
  pub jti: String,
  /// Must equal the outer token's `kid`; carried as `cnf.kid` (RFC 7800 section 3.4).
  pub cnf_kid: CompositeKeyId,
}

impl EpyHeader {
  /// Parses the header JSON.
  ///
  /// # Errors
  ///
  /// Returns [`EpyError::Header`] when the JSON is malformed, a parameter is missing, mistyped,
  /// forbidden or unknown, `typ` or `alg` is wrong, `kid` is not a server key identifier, or
  /// `cnf` is not exactly `{"kid": "dk:..."}`.
  pub fn from_json(json: &[u8]) -> Result<Self, EpyError> {
    let object = header::parse(json)?;
    Self::from_object(&object).map_err(EpyError::Header)
  }

  /// Decodes an encoded header segment.
  ///
  /// # Errors
  ///
  /// As [`EpyHeader::from_json`], and [`HeaderError::Encoding`] for a segment that is not
  /// canonical base64url.
  pub fn decode(segment: &str) -> Result<Self, EpyError> {
    let json = base64url::decode(segment).map_err(|_| EpyError::Header(HeaderError::Encoding))?;
    Self::from_json(&json)
  }

  fn from_object(object: &Object) -> Result<Self, HeaderError> {
    header::parse_typ(object, TokenType::EncryptedPayload)?;
    header::only_members(object, &["typ", "alg", "kid", "psk_id", "sub", "jti", "cnf"])?;
    if !header::parse_alg(object)?.is_valid_for(TokenType::EncryptedPayload) {
      return Err(HeaderError::Algorithm);
    }
    let text = |name| object.str(name).map_err(|_| HeaderError::Missing);
    let kid = text("kid")?.parse().map_err(|_| HeaderError::KeyId)?;
    let psk_id = text("psk_id")?.to_owned();
    let sub = text("sub")?.parse().map_err(|_| HeaderError::Missing)?;
    let jti = text("jti")?.to_owned();
    let cnf = object.object("cnf").map_err(|_| HeaderError::Missing)?;
    let cnf_kid = device_kid_confirmation(cnf).map_err(|_| HeaderError::KeyId)?;
    let header = Self {
      kid,
      psk_id,
      sub,
      jti,
      cnf_kid,
    };
    header.validate()?;
    Ok(header)
  }

  /// The `psk_id` passed to HPKE: the `psk_id` header value base64url-decoded
  /// (draft-ietf-jose-hpke-encrypt-22 section 11.2.2 registers it as "a base64url-encoded key
  /// identifier").
  ///
  /// # Errors
  ///
  /// Returns [`EpyError::Header`] when `psk_id` is not acceptable (see [`EpyHeader::to_json`]).
  pub fn psk_id_bytes(&self) -> Result<Vec<u8>, EpyError> {
    self.validate()?;
    base64url::decode(&self.psk_id).map_err(|_| EpyError::Header(HeaderError::Missing))
  }

  /// The HPKE `aad` this header produces: its encoded form, as [`EncryptedPayload::aad`] reads
  /// it back.
  ///
  /// # Errors
  ///
  /// As [`EpyHeader::to_json`].
  pub fn aad(&self) -> Result<String, EpyError> {
    self.validate()?;
    Ok(self.encode())
  }

  fn validate(&self) -> Result<(), HeaderError> {
    if !psk_id_is_valid(&self.psk_id) || self.jti.is_empty() {
      return Err(HeaderError::Missing);
    }
    if self.cnf_kid.role() != KeyRole::Device {
      return Err(HeaderError::KeyId);
    }
    Ok(())
  }

  /// The header as compact JSON.
  ///
  /// # Errors
  ///
  /// Returns [`EpyError::Header`] when a value would not parse back: a `psk_id` that encodes
  /// fewer than [`MIN_PSK_ID_BYTES`] bytes, is longer than [`MAX_PSK_ID_LEN`] or is not
  /// canonical unpadded base64url, an empty `jti`, or a
  /// `cnf_kid` that is not a device key.
  pub fn to_json(&self) -> Result<String, EpyError> {
    self.validate()?;
    Ok(self.writer().finish())
  }

  fn writer(&self) -> ObjectWriter {
    ObjectWriter::new()
      .str("typ", TokenType::EncryptedPayload.as_str())
      .str("alg", crate::Algorithm::Hpke1.as_str())
      .str("kid", self.kid.as_str())
      .str("psk_id", &self.psk_id)
      .str("sub", &self.sub.to_string())
      .str("jti", &self.jti)
      .object("cnf", ObjectWriter::new().str("kid", &self.cnf_kid.to_string()))
  }

  fn encode(&self) -> String {
    base64url::encode(self.writer().finish().as_bytes())
  }
}

/// Whether a `psk_id` value is canonical unpadded base64url of at most [`MAX_PSK_ID_LEN`]
/// characters encoding at least [`MIN_PSK_ID_BYTES`] bytes (sections "Protected header" and
/// "Device secret").
pub(crate) fn psk_id_is_valid(psk_id: &str) -> bool {
  psk_id.len() <= MAX_PSK_ID_LEN && base64url::decode(psk_id).is_ok_and(|bytes| bytes.len() >= MIN_PSK_ID_BYTES)
}

/// Checks a plaintext the way a receiver must, and returns its JSON text without the trailing
/// whitespace.
///
/// The plaintext must be at most [`MAX_PLAINTEXT_LEN`] bytes, a JSON object with no duplicate
/// members, and must not contain any of [`RESERVED_PLAINTEXT_CLAIMS`]. Trailing whitespace is
/// accepted.
///
/// # Errors
///
/// Returns [`EpyError::TooLarge`] or [`EpyError::Plaintext`].
pub fn check_plaintext(plaintext: &[u8]) -> Result<&str, EpyError> {
  if plaintext.len() > MAX_PLAINTEXT_LEN {
    return Err(EpyError::TooLarge);
  }
  let text = core::str::from_utf8(plaintext).map_err(|_| EpyError::Plaintext)?;
  let trimmed = text.trim_end_matches([' ', '\t', '\n', '\r']);
  let object = json::parse_object(trimmed.as_bytes()).map_err(|_| EpyError::Plaintext)?;
  if RESERVED_PLAINTEXT_CLAIMS.iter().any(|name| object.contains(name)) {
    return Err(EpyError::Plaintext);
  }
  Ok(trimmed)
}

/// Checks a private-claims JSON object and pads it with trailing spaces to a multiple of
/// [`PLAINTEXT_PADDING_BLOCK`] bytes, ready for encryption.
///
/// # Errors
///
/// Returns [`EpyError::Plaintext`] when the JSON is not acceptable (see [`check_plaintext`]),
/// and [`EpyError::TooLarge`] when the padded plaintext would exceed [`MAX_PLAINTEXT_LEN`].
pub fn pad_plaintext(json: &str) -> Result<Vec<u8>, EpyError> {
  check_plaintext(json.as_bytes())?;
  let padded_len = json
    .len()
    .div_ceil(PLAINTEXT_PADDING_BLOCK)
    .checked_mul(PLAINTEXT_PADDING_BLOCK)
    .ok_or(EpyError::TooLarge)?;
  if padded_len > MAX_PLAINTEXT_LEN {
    return Err(EpyError::TooLarge);
  }
  let mut out = json.as_bytes().to_vec();
  out.resize(padded_len, b' ');
  Ok(out)
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const HEADER: &str = r#"{"typ":"vnd.elide.cloud#epy+jwt","alg":"HPKE-1","kid":"srv-enc-2026-12","psk_id":"n9n6igTrfFuGn2lDUiHL0Q","sub":"github:171284","jti":"a8a8a9cc2cfc627e4e8f7ec94670e971","cnf":{"kid":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg"}}"#;

  #[test]
  fn header_round_trips() {
    let header = EpyHeader::from_json(HEADER.as_bytes()).unwrap();
    assert_eq!(header.to_json().unwrap(), HEADER);
    assert_eq!(
      header.psk_id_bytes().unwrap(),
      [159, 217, 250, 138, 4, 235, 124, 91, 134, 159, 105, 67, 82, 33, 203, 209]
    );
    let value = EncryptedPayload::compose(&header, &[1; 97], &[4, 5, 6, 7]);
    let parsed = EncryptedPayload::parse(&value).unwrap();
    assert_eq!(parsed.aad(), header.aad().unwrap().as_bytes());
    assert_eq!(parsed.aad(), base64url::encode(HEADER.as_bytes()).as_bytes());
    assert_eq!(parsed.header(), Ok(header.clone()));
    assert_eq!(parsed.encapsulated_key(), Ok(vec![1; 97]));
    let short = EncryptedPayload::compose(&header, &[1; 96], &[4]);
    assert_eq!(
      EncryptedPayload::parse(&short).unwrap().encapsulated_key(),
      Err(EpyError::Framing)
    );
    assert_eq!(parsed.ciphertext(), Ok(vec![4, 5, 6, 7]));
    assert!(value.ends_with('.'));
  }

  #[test]
  fn header_rejections() {
    for (from, to, error) in [
      (r#""alg":"HPKE-1""#, r#""alg":"ECDH-ES""#, HeaderError::Algorithm),
      (r#""alg":"HPKE-1""#, r#""alg":"ES256""#, HeaderError::Algorithm),
      (
        r#""alg":"HPKE-1""#,
        r#""alg":"HPKE-1","enc":"A256GCM""#,
        HeaderError::Parameter,
      ),
      (
        r#""alg":"HPKE-1""#,
        r#""alg":"HPKE-1","zip":"DEF""#,
        HeaderError::Parameter,
      ),
      (
        r#""alg":"HPKE-1""#,
        r#""alg":"HPKE-1","ek":"AA""#,
        HeaderError::Parameter,
      ),
      (r#","psk_id":"n9n6igTrfFuGn2lDUiHL0Q""#, "", HeaderError::Missing),
      (
        r#""psk_id":"n9n6igTrfFuGn2lDUiHL0Q""#,
        r#""psk_id":"""#,
        HeaderError::Missing,
      ),
      (
        r#""psk_id":"n9n6igTrfFuGn2lDUiHL0Q""#,
        r#""psk_id":"n9n6igTrfFuGn2lDUiHL0R""#,
        HeaderError::Missing,
      ),
      (
        r#""psk_id":"n9n6igTrfFuGn2lDUiHL0Q""#,
        r#""psk_id":"dev psk""#,
        HeaderError::Missing,
      ),
      // 15 bytes: one short of the minimum.
      (
        r#""psk_id":"n9n6igTrfFuGn2lDUiHL0Q""#,
        r#""psk_id":"n9n6igTrfFuGn2lDUiHL""#,
        HeaderError::Missing,
      ),
      (
        r#""psk_id":"n9n6igTrfFuGn2lDUiHL0Q""#,
        r#""psk_id":"n9n6igTrfFuGn2lDUiHL0Q==""#,
        HeaderError::Missing,
      ),
      ("#epy+jwt", "+jwt", HeaderError::Type),
      (
        "srv-enc-2026-12",
        "dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg",
        HeaderError::KeyId,
      ),
      (r#""kid":"dk:"#, r#""kid":"sk:"#, HeaderError::KeyId),
      // The `dk:` key ID under `jkt`, the RFC 9449 thumbprint member, is refused.
      (r#""cnf":{"kid":"#, r#""cnf":{"jkt":"#, HeaderError::KeyId),
      ("github:171284", "171284", HeaderError::Missing),
    ] {
      let json = HEADER.replacen(from, to, 1);
      assert_ne!(json, HEADER, "{from}");
      assert_eq!(
        EpyHeader::from_json(json.as_bytes()),
        Err(EpyError::Header(error)),
        "{from}"
      );
    }
  }

  #[test]
  fn framing() {
    for good in ["a.b..c.", "eyJ9.AA..AAAA."] {
      assert!(EncryptedPayload::parse(good).is_ok(), "{good}");
    }
    for bad in [
      "",
      "a.b.c.d.e",
      "a.b..c",
      "a.b..c..",
      ".b..c.",
      "a...c.",
      "a.b...",
      "a.b..c=.",
      "a.b+..c.",
      "a.b..c.d",
    ] {
      assert_eq!(EncryptedPayload::parse(bad), Err(EpyError::Framing), "{bad}");
    }
  }

  #[test]
  fn plaintext_rules() {
    let json = r#"{"repo":"elide-dev/elide","ref":"refs/heads/main","env":"prod"}"#;
    let padded = pad_plaintext(json).unwrap();
    assert_eq!(padded.len(), 64);
    assert_eq!(check_plaintext(&padded), Ok(json));
    assert_eq!(check_plaintext(b"{} \t\r\n"), Ok("{}"));
    // Exactly a multiple of 64 needs no padding.
    let exact = format!(r#"{{"a":"{}"}}"#, "x".repeat(56));
    assert_eq!(exact.len(), 64);
    assert_eq!(pad_plaintext(&exact).unwrap().len(), 64);
    // 1,024 bytes padded is the limit.
    let at_limit = format!(r#"{{"a":"{}"}}"#, "x".repeat(1016));
    assert_eq!(pad_plaintext(&at_limit).unwrap().len(), 1024);
    let over = format!(r#"{{"a":"{}"}}"#, "x".repeat(1017));
    assert_eq!(pad_plaintext(&over), Err(EpyError::TooLarge));
    assert_eq!(check_plaintext(&vec![b' '; 1025]), Err(EpyError::TooLarge));
    for reserved in RESERVED_PLAINTEXT_CLAIMS {
      let bad = format!(r#"{{"{reserved}":1}}"#);
      assert_eq!(check_plaintext(bad.as_bytes()), Err(EpyError::Plaintext));
    }
    for bad in [&b"[]"[..], b"{\"a\":1,\"a\":2}", b"{}x", b"\xff"] {
      assert_eq!(check_plaintext(bad), Err(EpyError::Plaintext), "{bad:?}");
    }
  }
}
