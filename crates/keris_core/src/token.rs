//! Decoding a compact JWS into its typed header and claims, without verifying anything.

use crate::alg::Algorithm;
use crate::base64url;
use crate::claims::{Claims, ClaimsError};
use crate::composite::{CompositeError, CompositeSignature};
use crate::framing::Compact;
use crate::header::{self, HeaderError, JwsHeader, ProtectedHeader};
use crate::sshsig::{Namespace, SshSig, SshsigError};
use crate::typ::TokenType;

/// Why a compact JWS does not decode as the expected token.
///
/// Callers that face the network must not show this to the peer: the specification requires
/// every rejection to look the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
  /// The protected header is not acceptable for the expected token type.
  #[error("{0}")]
  Header(HeaderError),
  /// The claims are not acceptable for the expected token type.
  #[error("{0}")]
  Claims(ClaimsError),
  /// The token is longer than its type allows: an enrollment statement may be split with the
  /// larger enrollment limit, but no other type may exceed [`crate::MAX_TOKEN_BYTES`].
  #[error("token exceeds the size limit")]
  TooLarge,
  /// The signature segment is not canonical base64url.
  #[error("signature is not base64url")]
  Signature,
}

/// A token whose header and claims parsed, and whose signature has **not** been checked.
///
/// Nothing in it is trusted. It exists so that a verifier can find the key to check the
/// signature with, and so that tests and tools can inspect tokens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unverified<'a, C: Claims> {
  header: C::Header,
  claims: C,
  signing_input: &'a str,
  signature: Vec<u8>,
}

impl<'a, C: Claims> Unverified<'a, C> {
  /// The header, unverified.
  pub const fn header(&self) -> &C::Header {
    &self.header
  }

  /// The claims, unverified.
  pub const fn claims(&self) -> &C {
    &self.claims
  }

  /// The bytes the signature must cover: the encoded header, a dot, and the encoded payload.
  #[must_use]
  pub const fn signing_input(&self) -> &'a str {
    self.signing_input
  }

  /// The decoded signature bytes.
  #[must_use]
  pub fn signature(&self) -> &[u8] {
    &self.signature
  }

  /// Splits into header, claims and signature.
  #[must_use]
  pub fn into_parts(self) -> (C::Header, C, Vec<u8>) {
    (self.header, self.claims, self.signature)
  }
}

impl<C: Claims<Header = JwsHeader>> Unverified<'_, C> {
  /// The signature split into its ECDSA and ML-DSA parts, for a token whose `alg` is a
  /// composite.
  ///
  /// # Errors
  ///
  /// Returns [`CompositeError`] when `alg` is not a composite or the signature length is wrong.
  pub fn composite_signature(&self) -> Result<CompositeSignature<'_>, CompositeError> {
    CompositeSignature::split(self.header.alg(), &self.signature)
  }

  /// The signature parsed as an SSHSIG, for a token whose `alg` is an `SSHSIG-*` value.
  ///
  /// Beyond [`SshSig::parse`], checks that the namespace is the one for this token type and
  /// that the embedded key's type matches `alg`. Whether the embedded key is the one `kid`
  /// names, and the signature itself, are for the verifier to check.
  ///
  /// # Errors
  ///
  /// Returns an [`SshsigError`]: [`SshsigError::Namespace`] for the wrong namespace,
  /// [`SshsigError::KeyType`] when `alg` is not an `SSHSIG-*` value or does not match the key.
  pub fn sshsig(&self) -> Result<SshSig, SshsigError> {
    let sig = SshSig::parse(&self.signature)?;
    if Namespace::for_token_type(C::TOKEN_TYPE) != Some(sig.namespace()) {
      return Err(SshsigError::Namespace);
    }
    if !self.header.alg().is_sshsig() || sig.public_key().algorithm() != self.header.alg() {
      return Err(SshsigError::KeyType);
    }
    Ok(sig)
  }

  /// The header's algorithm.
  #[must_use]
  pub const fn alg(&self) -> Algorithm {
    self.header.alg()
  }
}

/// Decodes a split token as a `C` token **without verifying its signature**.
///
/// Checks that the token is within the size limit of `C`'s type (see [`TokenType::max_bytes`]),
/// that `typ` is `C`'s token type, then parses and checks the header and claims
/// structurally and decodes the signature. No signature, key, time, audience or replay check is
/// made.
///
/// # Errors
///
/// Returns a [`DecodeError`] naming the first segment that is not acceptable.
pub fn decode_unverified<'a, C: Claims>(compact: &Compact<'a>) -> Result<Unverified<'a, C>, DecodeError> {
  if compact.byte_len() > C::TOKEN_TYPE.max_bytes() {
    return Err(DecodeError::TooLarge);
  }
  let header = C::Header::decode_as(compact.header(), C::TOKEN_TYPE).map_err(DecodeError::Header)?;
  let claims = C::decode(compact.payload()).map_err(DecodeError::Claims)?;
  let signature = base64url::decode(compact.signature()).map_err(|_| DecodeError::Signature)?;
  Ok(Unverified {
    header,
    claims,
    signing_input: compact.signing_input(),
    signature,
  })
}

/// Reads only the `typ` of a split token, so a verifier can choose the verification path from
/// the `Authorization` scheme and `typ` together.
///
/// # Errors
///
/// Returns a [`HeaderError`] when the header is not base64url JSON or its `typ` is missing or
/// unknown. Nothing else in the header is checked.
pub fn peek_type(compact: &Compact<'_>) -> Result<TokenType, HeaderError> {
  let json = base64url::decode(compact.header()).map_err(|_| HeaderError::Encoding)?;
  let object = header::parse(&json)?;
  object
    .str("typ")
    .map_err(|_| HeaderError::Missing)?
    .parse()
    .map_err(|_| HeaderError::Type)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::claims::{DeviceClaims, DpopProofClaims};
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  fn token(header: &str, payload: &str, signature: &[u8]) -> String {
    format!(
      "{}.{}.{}",
      base64url::encode(header.as_bytes()),
      base64url::encode(payload.as_bytes()),
      base64url::encode(signature)
    )
  }

  const HEADER: &str =
    r#"{"typ":"vnd.elide.cloud+jwt","alg":"ES256+ML-DSA-87","kid":"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg"}"#;
  const PAYLOAD: &str = r#"{"sub":"github:171284","aud":"https://cache.elide.cloud","iat":1797019740,"exp":1797019800,"jti":"a8a8a9cc2cfc627e4e8f7ec94670e971"}"#;

  #[test]
  fn decodes_a_device_token() {
    let text = token(HEADER, PAYLOAD, &[0; 4691]);
    let compact = Compact::split(&text).unwrap();
    assert_eq!(peek_type(&compact), Ok(TokenType::Device));
    let token = decode_unverified::<DeviceClaims>(&compact).unwrap();
    assert_eq!(token.claims().aud, "https://cache.elide.cloud");
    assert_eq!(token.header().to_json(), HEADER);
    assert_eq!(token.composite_signature().map(|s| s.ml_dsa().len()), Ok(4627));
    assert_eq!(token.sshsig().err(), Some(SshsigError::Malformed));
    assert_eq!(token.signing_input(), compact.signing_input());
  }

  #[test]
  fn the_expected_type_is_enforced() {
    let text = token(HEADER, PAYLOAD, &[0; 4691]);
    let compact = Compact::split(&text).unwrap();
    assert_eq!(
      decode_unverified::<DpopProofClaims>(&compact).err(),
      Some(DecodeError::Header(HeaderError::Type))
    );
    let sudo = token(&HEADER.replace("cloud+jwt", "cloud#sudo+jwt"), PAYLOAD, &[0; 4691]);
    assert_eq!(
      decode_unverified::<DeviceClaims>(&Compact::split(&sudo).unwrap()).err(),
      Some(DecodeError::Header(HeaderError::Type))
    );
  }

  #[test]
  fn each_segment_is_checked() {
    let bad_claims = token(HEADER, "{}", &[0; 4691]);
    assert_eq!(
      decode_unverified::<DeviceClaims>(&Compact::split(&bad_claims).unwrap()).err(),
      Some(DecodeError::Claims(ClaimsError::Missing))
    );
    let good = token(HEADER, PAYLOAD, &[0; 4691]);
    // 4,691 bytes end in a 3-character group whose last character must have zero low bits.
    let bad_signature = format!("{}B", good.strip_suffix('A').unwrap());
    assert_eq!(
      decode_unverified::<DeviceClaims>(&Compact::split(&bad_signature).unwrap()).err(),
      Some(DecodeError::Signature)
    );
    let short = token(HEADER, PAYLOAD, &[0; 64]);
    let short = decode_unverified::<DeviceClaims>(&Compact::split(&short).unwrap()).unwrap();
    assert_eq!(short.composite_signature(), Err(CompositeError));
  }

  #[test]
  fn only_an_enrollment_statement_may_use_the_enrollment_limit() {
    // A well-formed device token padded past 12 KB by its signature.
    let big = token(HEADER, PAYLOAD, &[0; 12_000]);
    assert!(big.len() > crate::MAX_TOKEN_BYTES);
    assert!(Compact::split(&big).is_err());
    let compact = Compact::split_enrollment(&big).unwrap();
    assert_eq!(
      decode_unverified::<DeviceClaims>(&compact).err(),
      Some(DecodeError::TooLarge)
    );
    assert_eq!(TokenType::Enrollment.max_bytes(), crate::MAX_ENROLLMENT_BYTES);
    for typ in TokenType::ALL {
      if typ != TokenType::Enrollment {
        assert_eq!(typ.max_bytes(), crate::MAX_TOKEN_BYTES, "{typ}");
      }
    }
  }
}
