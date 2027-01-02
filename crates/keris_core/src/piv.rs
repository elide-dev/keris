//! Optional enterprise PIV countersignatures. The ordinary Keris credentials are
//! verified independently. There is deliberately no session or tier 3 action.

use crate::{EcPublicJwk, base64url, hash::sha512};

/// Server-generated, single-use challenge. The server stores the issuance time,
/// account, enrollment, audience, action and approved PIV pin alongside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge {
  /// 32 bytes from the server's secure random generator.
  pub nonce: [u8; 32],
  /// Server Unix seconds. Never take this from the submitted proof.
  pub issued_at: u64,
}

/// Lifetime of a PIV challenge in seconds. No clock skew applies.
pub const LIFETIME: u64 = 60;

/// Exact primary credentials being approved. The constructors hash the input
/// immediately so neither debug output nor stored state contains a bearer token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
  tag: u8,
  fields: Vec<[u8; 64]>,
}

impl Action {
  /// First enrollment. Supply the signed statement, device proof and exact DER CSR.
  #[must_use]
  pub fn enroll(statement: &str, device_token: &str, csr: &[u8]) -> Self {
    Self {
      tag: 1,
      fields: vec![
        sha512(statement.as_bytes()),
        sha512(device_token.as_bytes()),
        sha512(csr),
      ],
    }
  }

  /// Renewal. The proof must come from the existing enrollment's PIV pin.
  #[must_use]
  pub fn renew(statement: &str, device_token: &str, csr: &[u8]) -> Self {
    Self {
      tag: 2,
      ..Self::enroll(statement, device_token, csr)
    }
  }

  /// A direct sudo token, bound to its exact request, and the mTLS leaf DER.
  #[must_use]
  pub fn sudo(token: &str, leaf: &[u8]) -> Self {
    Self {
      tag: 3,
      fields: vec![sha512(token.as_bytes()), sha512(leaf)],
    }
  }

  /// An exchanged token, the verified RFC 9421 signature base and the mTLS leaf DER.
  #[must_use]
  pub fn access(token: &str, signature_base: &[u8], leaf: &[u8]) -> Self {
    Self {
      tag: 4,
      fields: vec![sha512(token.as_bytes()), sha512(signature_base), sha512(leaf)],
    }
  }

  /// Exact bytes for ES384. Apply SHA-384 once, either in the signer or before
  /// calling a digest-only PIV API.
  #[must_use]
  pub fn signing_input(&self, challenge: Challenge, key: &EcPublicJwk) -> Vec<u8> {
    let mut input = b"Keris-PIV-v1\0".to_vec();
    input.push(self.tag);
    input.extend_from_slice(&challenge.nonce);
    input.extend_from_slice(&challenge.issued_at.to_be_bytes());
    input.extend_from_slice(&key.thumbprint());
    for field in &self.fields {
      input.extend_from_slice(field);
    }
    input
  }
}

/// Format the single Keris-PIV field. The signature is fixed-width R || S.
#[must_use]
pub fn field(nonce: &[u8; 32], signature: &[u8; 96]) -> String {
  format!("v1.{}.{}", base64url::encode(nonce), base64url::encode(signature))
}

/// Parse a single field with canonical unpadded base64url and exact widths.
/// Multiple or coalesced fields are invalid.
#[must_use]
pub fn parse_field(values: &[&str]) -> Option<([u8; 32], [u8; 96])> {
  let [value] = values else { return None };
  if value.len() != 175 {
    return None;
  }
  let (nonce, sig) = value.strip_prefix("v1.")?.split_once('.')?;
  Some((
    base64url::decode(nonce).ok()?.try_into().ok()?,
    base64url::decode(sig).ok()?.try_into().ok()?,
  ))
}
