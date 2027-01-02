//! Additional enterprise PIV check. Run after primary verification and authorization.
//! This module never trusts a key, policy or clock supplied by the applicant.

use crate::{VerifyError, composite::es384};
use keris_core::{
  EcPublicJwk,
  piv::{Action, Challenge, LIFETIME, parse_field},
};

/// Live server record selected for this subject, enrollment and operation.
/// Validate attestation, PIN and touch requirements before accepting a pin.
#[derive(Debug)]
pub struct Pin<'a> {
  /// Independent, enterprise-approved PIV public key.
  pub key: &'a EcPublicJwk,
  /// Device and sudo EC keys from the verified statement or current enrollment.
  pub device: &'a EcPublicJwk,
  /// Sudo key of the same enrollment.
  pub sudo: &'a EcPublicJwk,
  /// Revocation must take effect even for already issued challenges.
  pub revoked: bool,
  /// Unix expiry in seconds.
  pub expires_at: u64,
}

/// Verify one additional PIV proof against a server-issued challenge. Reconstruct
/// the action from the actual verified credentials. The callback must atomically
/// consume this outstanding challenge for the same account, pin, purpose and
/// enrollment, alongside the primary replay checks. Return false on any conflict.
///
/// # Errors
/// Rejects absent or duplicate fields, stale records, key reuse, invalid proofs
/// and replay. Signature failures never consume the challenge.
pub fn verify(
  fields: &[&str],
  action: &Action,
  challenge: Challenge,
  pin: &Pin<'_>,
  now: u64,
  consume: impl FnOnce(&[u8; 32]) -> bool,
) -> Result<(), VerifyError> {
  let (nonce, signature) = parse_field(fields).ok_or(VerifyError::Malformed)?;
  if pin.revoked || now >= pin.expires_at || pin.key == pin.device || pin.key == pin.sudo {
    return Err(VerifyError::UnknownKey);
  }
  if now.checked_sub(challenge.issued_at).is_none_or(|age| age >= LIFETIME) {
    return Err(VerifyError::Time);
  }
  if nonce != challenge.nonce {
    return Err(VerifyError::Binding);
  }
  if !es384(pin.key, &action.signing_input(challenge, pin.key), &signature)? {
    return Err(VerifyError::Signature);
  }
  if !consume(&nonce) {
    return Err(VerifyError::Replay);
  }
  Ok(())
}
