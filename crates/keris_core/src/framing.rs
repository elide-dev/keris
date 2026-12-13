//! Compact JWS framing: three unpadded base64url segments joined by dots (RFC 7515).

/// The largest token a server may parse, in bytes, for every token type except the enrollment
/// statement (specification section 3, Transport).
pub const MAX_TOKEN_BYTES: usize = 12 * 1024;

/// The largest enrollment statement a server may parse, in bytes (specification section 3,
/// Transport). An enrollment statement travels in a request body, never in a header, and a
/// renewal signed by the device key carries two composite public keys and a composite
/// signature.
pub const MAX_ENROLLMENT_BYTES: usize = 24 * 1024;

/// Why a string is not a well-framed compact JWS.
///
/// Callers that face the network must not show this to the peer: the specification requires
/// every rejection to look the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FramingError {
  /// The token is longer than the limit: [`MAX_TOKEN_BYTES`], or [`MAX_ENROLLMENT_BYTES`] at the
  /// enrollment endpoint.
  #[error("token exceeds the size limit")]
  TooLarge,
  /// The token does not have exactly three dot-separated segments.
  #[error("token does not have three segments")]
  SegmentCount,
  /// A segment is empty.
  #[error("token has an empty segment")]
  EmptySegment,
  /// A segment holds a byte outside the unpadded base64url alphabet.
  #[error("token segment is not unpadded base64url")]
  Alphabet,
}

/// A compact JWS split into its segments, borrowed from the token text.
///
/// Splitting checks framing only. The segments are still encoded and nothing is trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Compact<'a> {
  signing_input: &'a str,
  header: &'a str,
  payload: &'a str,
  signature: &'a str,
  len: usize,
}

impl<'a> Compact<'a> {
  /// Splits a compact JWS, checking its size against [`MAX_TOKEN_BYTES`] before anything else.
  ///
  /// # Errors
  ///
  /// Returns a [`FramingError`] when the token is too large, does not have three non-empty
  /// segments, or holds a byte outside the unpadded base64url alphabet.
  pub fn split(token: &'a str) -> Result<Self, FramingError> {
    Self::split_within(token, MAX_TOKEN_BYTES)
  }

  /// Splits a compact JWS received at the enrollment endpoint, checking its size against
  /// [`MAX_ENROLLMENT_BYTES`] before anything else.
  ///
  /// Only an enrollment statement may use the larger limit: [`crate::decode_unverified`] rejects
  /// any other token type over [`MAX_TOKEN_BYTES`], whichever way it was split.
  ///
  /// # Errors
  ///
  /// As [`Self::split`].
  pub fn split_enrollment(token: &'a str) -> Result<Self, FramingError> {
    Self::split_within(token, MAX_ENROLLMENT_BYTES)
  }

  fn split_within(token: &'a str, limit: usize) -> Result<Self, FramingError> {
    if token.len() > limit {
      return Err(FramingError::TooLarge);
    }
    let (signing_input, signature) = token.rsplit_once('.').ok_or(FramingError::SegmentCount)?;
    let (header, payload) = signing_input.split_once('.').ok_or(FramingError::SegmentCount)?;
    if payload.contains('.') {
      return Err(FramingError::SegmentCount);
    }
    for segment in [header, payload, signature] {
      if segment.is_empty() {
        return Err(FramingError::EmptySegment);
      }
      if !segment.bytes().all(is_base64url) {
        return Err(FramingError::Alphabet);
      }
    }
    Ok(Self {
      signing_input,
      header,
      payload,
      signature,
      len: token.len(),
    })
  }

  /// The length of the whole token, in bytes.
  #[must_use]
  pub const fn byte_len(&self) -> usize {
    self.len
  }

  /// The bytes every signature covers: the encoded header, a dot, and the encoded payload.
  #[must_use]
  pub const fn signing_input(&self) -> &'a str {
    self.signing_input
  }

  /// The encoded protected header.
  #[must_use]
  pub const fn header(&self) -> &'a str {
    self.header
  }

  /// The encoded payload.
  #[must_use]
  pub const fn payload(&self) -> &'a str {
    self.payload
  }

  /// The encoded signature.
  #[must_use]
  pub const fn signature(&self) -> &'a str {
    self.signature
  }
}

const fn is_base64url(byte: u8) -> bool {
  byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn splits_three_segments() {
    let compact = Compact::split("aGVhZGVy.cGF5bG9hZA.c2ln").unwrap();
    assert_eq!(compact.header(), "aGVhZGVy");
    assert_eq!(compact.payload(), "cGF5bG9hZA");
    assert_eq!(compact.signature(), "c2ln");
    assert_eq!(compact.signing_input(), "aGVhZGVy.cGF5bG9hZA");
    assert_eq!(compact.byte_len(), 24);
  }

  #[test]
  fn enforces_the_limit_by_context() {
    let at = |len: usize| format!("aa.bb.{}", "c".repeat(len - 6));
    assert!(Compact::split(&at(MAX_TOKEN_BYTES)).is_ok());
    assert_eq!(Compact::split(&at(MAX_TOKEN_BYTES + 1)), Err(FramingError::TooLarge));
    assert!(Compact::split_enrollment(&at(MAX_TOKEN_BYTES + 1)).is_ok());
    assert!(Compact::split_enrollment(&at(MAX_ENROLLMENT_BYTES)).is_ok());
    assert_eq!(
      Compact::split_enrollment(&at(MAX_ENROLLMENT_BYTES + 1)),
      Err(FramingError::TooLarge)
    );
    // The size check comes first: an oversized token is TooLarge even when badly framed.
    assert_eq!(
      Compact::split_enrollment(&"!".repeat(MAX_ENROLLMENT_BYTES + 1)),
      Err(FramingError::TooLarge)
    );
  }

  #[test]
  fn rejects_bad_framing() {
    assert_eq!(Compact::split(""), Err(FramingError::SegmentCount));
    assert_eq!(Compact::split("a.b"), Err(FramingError::SegmentCount));
    assert_eq!(Compact::split("a.b.c.d"), Err(FramingError::SegmentCount));
    assert_eq!(Compact::split("a..c"), Err(FramingError::EmptySegment));
    assert_eq!(Compact::split(".b.c"), Err(FramingError::EmptySegment));
    assert_eq!(Compact::split("a.b."), Err(FramingError::EmptySegment));
    assert_eq!(Compact::split("a.b=.c"), Err(FramingError::Alphabet));
    assert_eq!(Compact::split("a.b+.c"), Err(FramingError::Alphabet));
    assert_eq!(Compact::split("a.b.c\n"), Err(FramingError::Alphabet));
  }

  #[test]
  fn size_limit_is_checked_first() {
    let at_limit = format!("a.b.{}", "c".repeat(MAX_TOKEN_BYTES - 4));
    assert!(Compact::split(&at_limit).is_ok());
    let over = format!("{at_limit}c");
    assert_eq!(Compact::split(&over), Err(FramingError::TooLarge));
    // Oversized garbage reports its size, not its contents.
    assert_eq!(
      Compact::split(&"=".repeat(MAX_TOKEN_BYTES + 1)),
      Err(FramingError::TooLarge)
    );
  }
}
