//! Assembly shared by the builders.

use keris_core::{Claims, JwsHeader, LifetimeError, ProtectedHeader};

use crate::MintError;
use crate::unsigned::signing_input;

/// `iat + lifetime`, or an error when that overflows.
pub(crate) fn expiry(iat: u64, lifetime: u64) -> Result<u64, MintError> {
  iat
    .checked_add(lifetime)
    .ok_or(MintError::Lifetime(LifetimeError::TooLong))
}

/// The JWS signing input for a header and claims, both checked as a verifier would parse them.
pub(crate) fn encode<C: Claims>(header: &impl ProtectedHeader, claims: &C) -> Result<String, MintError> {
  Ok(signing_input(&header.encode(), &claims.encode()?))
}

/// The header of a JWS token, with `JwsHeader::new`'s checks.
pub(crate) fn header(
  typ: keris_core::TokenType,
  alg: keris_core::Algorithm,
  kid: keris_core::Kid,
) -> Result<JwsHeader, MintError> {
  Ok(JwsHeader::new(typ, alg, kid)?)
}
