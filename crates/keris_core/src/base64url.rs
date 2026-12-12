//! Unpadded base64url (RFC 7515 section 2), the encoding of every JOSE value in a token.
//!
//! Decoding is strict: padding, bytes outside the alphabet and non-canonical trailing bits are
//! all rejected, so every byte string has exactly one accepted encoding (specification section
//! "Encoding and padding").

use base64ct::{Base64, Base64Unpadded, Base64UrlUnpadded, Encoding};

/// A string that is not canonical unpadded base64 in the expected alphabet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("value is not canonical base64")]
pub struct Base64Error;

/// Encodes bytes as unpadded base64url.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
  Base64UrlUnpadded::encode_string(bytes)
}

/// Decodes unpadded base64url.
///
/// # Errors
///
/// Returns [`Base64Error`] when the input holds padding or a byte outside the base64url alphabet,
/// has an impossible length, or has non-zero trailing bits.
pub fn decode(text: &str) -> Result<Vec<u8>, Base64Error> {
  Base64UrlUnpadded::decode_vec(text).map_err(|_| Base64Error)
}

/// Encodes bytes as unpadded standard base64, the form of OpenSSH fingerprints.
pub(crate) fn encode_std_unpadded(bytes: &[u8]) -> String {
  Base64Unpadded::encode_string(bytes)
}

/// Decodes unpadded standard base64.
pub(crate) fn decode_std_unpadded(text: &str) -> Result<Vec<u8>, Base64Error> {
  Base64Unpadded::decode_vec(text).map_err(|_| Base64Error)
}

/// Encodes bytes as padded standard base64, the form of structured-field byte sequences.
pub(crate) fn encode_std(bytes: &[u8]) -> String {
  Base64::encode_string(bytes)
}

/// Decodes padded standard base64.
pub(crate) fn decode_std(text: &str) -> Result<Vec<u8>, Base64Error> {
  Base64::decode_vec(text).map_err(|_| Base64Error)
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn rfc4648_vectors_round_trip() {
    for (raw, text) in [
      (&b""[..], ""),
      (b"f", "Zg"),
      (&[0x66, 0x6f], "Zm8"),
      (b"foo", "Zm9v"),
      (b"foob", "Zm9vYg"),
      (b"fooba", "Zm9vYmE"),
      (b"foobar", "Zm9vYmFy"),
      (&[0xfb, 0xff], "-_8"),
    ] {
      assert_eq!(encode(raw), text);
      assert_eq!(decode(text).unwrap(), raw);
    }
  }

  #[test]
  fn rejects_padding_alphabet_and_length() {
    for bad in ["Zg==", "Zg=", "Zm9v+A", "Zm9v/A", "Zm 9v", "Zm9v\n", "Z", "Zm9vY", "é"] {
      assert_eq!(decode(bad), Err(Base64Error), "{bad:?}");
    }
  }

  #[test]
  fn rejects_non_canonical_trailing_bits() {
    // "Zg" is canonical for b"f"; "Zh" decodes to the same byte with a stray low bit set.
    assert_eq!(decode("Zh"), Err(Base64Error));
    assert_eq!(decode("Zm8"), Ok(vec![0x66, 0x6f]));
    assert_eq!(decode("Zm9"), Err(Base64Error));
    assert_eq!(decode("Zm_"), Err(Base64Error));
  }

  #[test]
  fn standard_alphabets_are_strict_too() {
    assert_eq!(decode_std_unpadded("+/8"), Ok(vec![0xfb, 0xff]));
    assert_eq!(decode_std_unpadded("-_8"), Err(Base64Error));
    assert_eq!(decode_std_unpadded("+/8="), Err(Base64Error));
    assert_eq!(decode_std("+/8="), Ok(vec![0xfb, 0xff]));
    assert_eq!(decode_std("+/8"), Err(Base64Error));
    assert_eq!(encode_std(&[0xfb, 0xff]), "+/8=");
    assert_eq!(encode_std_unpadded(&[0xfb, 0xff]), "+/8");
  }
}
