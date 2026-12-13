//! The `kid` header forms of the specification.
//!
//! - An SSH key is named by its OpenSSH SHA-256 fingerprint, `SHA256:` followed by unpadded
//!   standard base64 (section "SSH token").
//! - A composite device or sudo key is named by `dk:` or `sk:` followed by
//!   base64url(SHA-256(T1 || T2)) (section "Key rules").
//! - A server key, such as the issuer's access-token signing key, has an opaque identifier
//!   published in its key set (section "Server key publication profile").

use core::fmt;
use core::str::FromStr;

use crate::base64url;

/// Length of every SHA-256 based identifier, in bytes.
const DIGEST_LEN: usize = 32;
/// The longest opaque server key identifier accepted, in bytes.
pub const MAX_SERVER_KID_LEN: usize = 128;

/// A `kid` value that has none of the forms of the specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("malformed key identifier")]
pub struct KidError;

/// The OpenSSH SHA-256 fingerprint of an SSH public key blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SshFingerprint([u8; DIGEST_LEN]);

impl SshFingerprint {
  /// The prefix of every fingerprint.
  pub const PREFIX: &'static str = "SHA256:";

  /// Fingerprints an SSH public key blob, the wire encoding of RFC 4253 section 6.6.
  #[must_use]
  pub fn of_public_key_blob(blob: &[u8]) -> Self {
    Self(crate::hash::sha256(blob))
  }

  /// Wraps a SHA-256 digest.
  #[must_use]
  pub const fn from_digest(digest: [u8; DIGEST_LEN]) -> Self {
    Self(digest)
  }

  /// The SHA-256 digest.
  #[must_use]
  pub const fn digest(&self) -> &[u8; DIGEST_LEN] {
    &self.0
  }
}

impl fmt::Display for SshFingerprint {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(Self::PREFIX)?;
    f.write_str(&base64url::encode_std_unpadded(&self.0))
  }
}

impl FromStr for SshFingerprint {
  type Err = KidError;

  fn from_str(s: &str) -> Result<Self, Self::Err> {
    let encoded = s.strip_prefix(Self::PREFIX).ok_or(KidError)?;
    let bytes = base64url::decode_std_unpadded(encoded).map_err(|_| KidError)?;
    bytes.try_into().map(Self).map_err(|_| KidError)
  }
}

/// Which of an enrollment's two composite keys a `kid` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyRole {
  /// The device key, `dk:`.
  Device,
  /// The sudo key, `sk:`, which signs only with user presence.
  Sudo,
}

impl KeyRole {
  /// The `kid` prefix of this role.
  #[must_use]
  pub const fn prefix(self) -> &'static str {
    match self {
      Self::Device => "dk:",
      Self::Sudo => "sk:",
    }
  }
}

/// The identifier of a composite device or sudo key: a role prefix and
/// SHA-256(T1 || T2), where T1 and T2 are the RFC 7638 thumbprints of the two public keys.
///
/// Compute it from the keys with [`crate::CompositePublicKey::kid`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CompositeKeyId {
  role: KeyRole,
  digest: [u8; DIGEST_LEN],
}

impl CompositeKeyId {
  /// Wraps a role and a digest.
  #[must_use]
  pub const fn new(role: KeyRole, digest: [u8; DIGEST_LEN]) -> Self {
    Self { role, digest }
  }

  /// Whether this names a device key or a sudo key.
  #[must_use]
  pub const fn role(&self) -> KeyRole {
    self.role
  }

  /// SHA-256(T1 || T2).
  #[must_use]
  pub const fn digest(&self) -> &[u8; DIGEST_LEN] {
    &self.digest
  }
}

impl fmt::Display for CompositeKeyId {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.role.prefix())?;
    f.write_str(&base64url::encode(&self.digest))
  }
}

impl FromStr for CompositeKeyId {
  type Err = KidError;

  fn from_str(s: &str) -> Result<Self, Self::Err> {
    let (role, encoded) = [KeyRole::Device, KeyRole::Sudo]
      .into_iter()
      .find_map(|role| s.strip_prefix(role.prefix()).map(|rest| (role, rest)))
      .ok_or(KidError)?;
    let bytes = base64url::decode(encoded).map_err(|_| KidError)?;
    let digest = bytes.try_into().map_err(|_| KidError)?;
    Ok(Self { role, digest })
  }
}

/// An opaque server key identifier, such as `srv-sig-2026-12`.
///
/// It is 1 to [`MAX_SERVER_KID_LEN`] bytes of printable ASCII without spaces, and does not
/// start with a prefix that another `kid` form uses.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ServerKeyId(String);

impl ServerKeyId {
  /// The identifier text.
  #[must_use]
  pub fn as_str(&self) -> &str {
    &self.0
  }
}

impl fmt::Display for ServerKeyId {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl FromStr for ServerKeyId {
  type Err = KidError;

  fn from_str(s: &str) -> Result<Self, Self::Err> {
    let reserved = [SshFingerprint::PREFIX, KeyRole::Device.prefix(), KeyRole::Sudo.prefix()];
    if s.is_empty()
      || s.len() > MAX_SERVER_KID_LEN
      || !s.bytes().all(|b| b.is_ascii_graphic())
      || reserved.iter().any(|prefix| s.starts_with(prefix))
    {
      return Err(KidError);
    }
    Ok(Self(s.to_owned()))
  }
}

/// A `kid` header value in one of the forms of the specification.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Kid {
  /// An SSH key fingerprint, for SSH tokens and enrollment statements.
  Ssh(SshFingerprint),
  /// A device or sudo key, for device, sudo and renewal tokens.
  Composite(CompositeKeyId),
  /// A server key, for access tokens and `epy`.
  Server(ServerKeyId),
}

impl fmt::Display for Kid {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Ssh(kid) => kid.fmt(f),
      Self::Composite(kid) => kid.fmt(f),
      Self::Server(kid) => kid.fmt(f),
    }
  }
}

impl FromStr for Kid {
  type Err = KidError;

  /// Chooses the form by prefix. A value with a reserved prefix must be valid in that form; it
  /// never falls back to an opaque server identifier.
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    if s.starts_with(SshFingerprint::PREFIX) {
      s.parse().map(Self::Ssh)
    } else if s.starts_with(KeyRole::Device.prefix()) || s.starts_with(KeyRole::Sudo.prefix()) {
      s.parse().map(Self::Composite)
    } else {
      s.parse().map(Self::Server)
    }
  }
}

impl From<SshFingerprint> for Kid {
  fn from(kid: SshFingerprint) -> Self {
    Self::Ssh(kid)
  }
}

impl From<CompositeKeyId> for Kid {
  fn from(kid: CompositeKeyId) -> Self {
    Self::Composite(kid)
  }
}

impl From<ServerKeyId> for Kid {
  fn from(kid: ServerKeyId) -> Self {
    Self::Server(kid)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn specification_examples_round_trip() {
    for (text, expect) in [
      ("SHA256:cShdLmbyg+RldEVZza6N0dw+Qub2aaTy0eoS4QK/rc4", "ssh"),
      ("dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg", "dk"),
      ("sk:melX--GU1RhCBKqF7mIhFLBBI10YOzZvHWur4NmD_No", "sk"),
      ("srv-sig-2026-12", "srv"),
    ] {
      let kid: Kid = text.parse().unwrap();
      assert_eq!(kid.to_string(), text);
      let form = match &kid {
        Kid::Ssh(_) => "ssh",
        Kid::Composite(c) if c.role() == KeyRole::Device => "dk",
        Kid::Composite(_) => "sk",
        Kid::Server(_) => "srv",
      };
      assert_eq!(form, expect);
    }
  }

  #[test]
  fn malformed_values_are_rejected() {
    for bad in [
      "",
      "SHA256:",
      "SHA256:cShdLmbyg+RldEVZza6N0dw+Qub2aaTy0eoS4QK/rc4=",
      "SHA256:cShdLmbyg-RldEVZza6N0dw-Qub2aaTy0eoS4QK_rc4",
      "SHA256:cShdLmbyg+RldEVZza6N0dw+Qub2aaTy0eoS4QK/rc",
      "dk:",
      "dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg=",
      "dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5W",
      "sk:melX++GU1RhCBKqF7mIhFLBBI10YOzZvHWur4NmD/No",
      "srv sig",
      "srv-é",
      "MD5:abc",
    ] {
      if bad == "MD5:abc" {
        // Not a reserved prefix, so it is an opaque server identifier.
        assert!(matches!(bad.parse::<Kid>(), Ok(Kid::Server(_))));
        continue;
      }
      assert_eq!(bad.parse::<Kid>(), Err(KidError), "{bad:?}");
    }
    assert_eq!("x".repeat(MAX_SERVER_KID_LEN + 1).parse::<Kid>(), Err(KidError));
    assert!("x".repeat(MAX_SERVER_KID_LEN).parse::<Kid>().is_ok());
  }
}
