//! The closed `alg` allowlist of the specification, section "Cryptographic profile".
//!
//! Every value is matched exactly. `none`, `HS*`, `RS*`, `PS*`, the polymorphic `EdDSA` and any
//! other value are unknown, and so rejected.

use core::fmt;
use core::str::FromStr;

use crate::TokenType;

/// Length of a fixed-width ES256 signature, R || S.
pub const ES256_SIGNATURE_LEN: usize = 64;
/// Length of a fixed-width ES384 signature, R || S.
pub const ES384_SIGNATURE_LEN: usize = 96;
/// Length of an ML-DSA-87 signature (FIPS 204).
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;
/// Length of an ML-DSA-87 public key (FIPS 204).
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;

/// A JOSE `alg` value that this specification allows somewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
  /// SSHSIG by an `ssh-ed25519` key.
  SshsigEd25519,
  /// SSHSIG by an `ecdsa-sha2-nistp256` key.
  SshsigEcdsaP256,
  /// SSHSIG by an `ecdsa-sha2-nistp384` key.
  SshsigEcdsaP384,
  /// SSHSIG by an `ecdsa-sha2-nistp521` key.
  SshsigEcdsaP521,
  /// SSHSIG by an `sk-ssh-ed25519@openssh.com` FIDO key.
  SshsigSkEd25519,
  /// SSHSIG by an `sk-ecdsa-sha2-nistp256@openssh.com` FIDO key.
  SshsigSkEcdsaP256,
  /// SSHSIG by an RSA key of 3072 bits or more, signed with `rsa-sha2-512`.
  SshsigRsaSha512,
  /// The Core composite: ES256 followed by ML-DSA-87.
  Es256MlDsa87,
  /// The P-384 composite: ES384 followed by ML-DSA-87.
  Es384MlDsa87,
  /// ES256, for DPoP proofs only.
  Es256,
  /// HPKE-1, for the `epy` claim only.
  Hpke1,
}

impl Algorithm {
  /// Every algorithm, in specification order.
  pub const ALL: [Self; 11] = [
    Self::SshsigEd25519,
    Self::SshsigEcdsaP256,
    Self::SshsigEcdsaP384,
    Self::SshsigEcdsaP521,
    Self::SshsigSkEd25519,
    Self::SshsigSkEcdsaP256,
    Self::SshsigRsaSha512,
    Self::Es256MlDsa87,
    Self::Es384MlDsa87,
    Self::Es256,
    Self::Hpke1,
  ];

  /// The exact `alg` header value.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::SshsigEd25519 => "SSHSIG-ED25519",
      Self::SshsigEcdsaP256 => "SSHSIG-ECDSA-P256",
      Self::SshsigEcdsaP384 => "SSHSIG-ECDSA-P384",
      Self::SshsigEcdsaP521 => "SSHSIG-ECDSA-P521",
      Self::SshsigSkEd25519 => "SSHSIG-SK-ED25519",
      Self::SshsigSkEcdsaP256 => "SSHSIG-SK-ECDSA-P256",
      Self::SshsigRsaSha512 => "SSHSIG-RSA-SHA512",
      Self::Es256MlDsa87 => "ES256+ML-DSA-87",
      Self::Es384MlDsa87 => "ES384+ML-DSA-87",
      Self::Es256 => "ES256",
      Self::Hpke1 => "HPKE-1",
    }
  }

  /// Whether this is one of the `SSHSIG-*` values of the table "SSH key types and their alg
  /// values".
  #[must_use]
  pub const fn is_sshsig(self) -> bool {
    matches!(
      self,
      Self::SshsigEd25519
        | Self::SshsigEcdsaP256
        | Self::SshsigEcdsaP384
        | Self::SshsigEcdsaP521
        | Self::SshsigSkEd25519
        | Self::SshsigSkEcdsaP256
        | Self::SshsigRsaSha512
    )
  }

  /// Whether this is a composite of ECDSA and ML-DSA-87.
  #[must_use]
  pub const fn is_composite(self) -> bool {
    matches!(self, Self::Es256MlDsa87 | Self::Es384MlDsa87)
  }

  /// The SSH public key type an `SSHSIG-*` value names, or `None` for any other algorithm.
  ///
  /// For [`Algorithm::SshsigRsaSha512`] this is `ssh-rsa`, the key type; the signature itself
  /// must be `rsa-sha2-512`.
  #[must_use]
  pub const fn ssh_key_type(self) -> Option<&'static str> {
    match self {
      Self::SshsigEd25519 => Some("ssh-ed25519"),
      Self::SshsigEcdsaP256 => Some("ecdsa-sha2-nistp256"),
      Self::SshsigEcdsaP384 => Some("ecdsa-sha2-nistp384"),
      Self::SshsigEcdsaP521 => Some("ecdsa-sha2-nistp521"),
      Self::SshsigSkEd25519 => Some("sk-ssh-ed25519@openssh.com"),
      Self::SshsigSkEcdsaP256 => Some("sk-ecdsa-sha2-nistp256@openssh.com"),
      Self::SshsigRsaSha512 => Some("ssh-rsa"),
      Self::Es256MlDsa87 | Self::Es384MlDsa87 | Self::Es256 | Self::Hpke1 => None,
    }
  }

  /// The `SSHSIG-*` value for an SSH public key type, or `None` when the type is not allowed.
  ///
  /// `ssh-dss` is never allowed. `ssh-rsa` maps to [`Algorithm::SshsigRsaSha512`]; the caller
  /// must still check the key size and that the signature is `rsa-sha2-512`.
  #[must_use]
  pub fn for_ssh_key_type(key_type: &str) -> Option<Self> {
    Self::ALL.into_iter().find(|alg| alg.ssh_key_type() == Some(key_type))
  }

  /// The fixed lengths of the ECDSA and ML-DSA parts of a composite signature, or `None` for an
  /// algorithm that is not a composite.
  #[must_use]
  pub const fn composite_lengths(self) -> Option<(usize, usize)> {
    match self {
      Self::Es256MlDsa87 => Some((ES256_SIGNATURE_LEN, ML_DSA_87_SIGNATURE_LEN)),
      Self::Es384MlDsa87 => Some((ES384_SIGNATURE_LEN, ML_DSA_87_SIGNATURE_LEN)),
      _ => None,
    }
  }

  /// The total signature length of a composite, or `None` for any other algorithm.
  #[must_use]
  pub const fn composite_signature_len(self) -> Option<usize> {
    match self {
      // Sums of constants; no overflow is possible.
      Self::Es256MlDsa87 => Some(4691),
      Self::Es384MlDsa87 => Some(4723),
      _ => None,
    }
  }

  /// Whether a token of type `typ` may name this algorithm in its header.
  ///
  /// - SSH tokens: the `SSHSIG-*` values.
  /// - Enrollment statements: the `SSHSIG-*` values, or a composite for a renewal signed by the
  ///   current device key.
  /// - Device and sudo tokens: the two composites.
  /// - DPoP proofs: `ES256` only.
  /// - Encrypted payloads: `HPKE-1` only.
  /// - Access tokens: `ES384+ML-DSA-87` only.
  #[must_use]
  pub const fn is_valid_for(self, typ: TokenType) -> bool {
    match typ {
      TokenType::Ssh => self.is_sshsig(),
      TokenType::Enrollment => self.is_sshsig() || self.is_composite(),
      TokenType::Device | TokenType::Sudo => self.is_composite(),
      TokenType::DpopProof => matches!(self, Self::Es256),
      TokenType::EncryptedPayload => matches!(self, Self::Hpke1),
      TokenType::AccessToken => matches!(self, Self::Es384MlDsa87),
    }
  }
}

impl fmt::Display for Algorithm {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}

/// An `alg` value this specification does not allow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown algorithm")]
pub struct UnknownAlgorithm;

impl FromStr for Algorithm {
  type Err = UnknownAlgorithm;

  /// Matches the value exactly: no case folding and no trimming.
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    Self::ALL.into_iter().find(|a| a.as_str() == s).ok_or(UnknownAlgorithm)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn every_algorithm_round_trips() {
    for alg in Algorithm::ALL {
      assert_eq!(alg.as_str().parse::<Algorithm>(), Ok(alg));
      assert_eq!(alg.to_string(), alg.as_str());
    }
  }

  #[test]
  fn forbidden_and_near_miss_values_are_unknown() {
    for s in [
      "",
      "none",
      "None",
      "HS256",
      "HS512",
      "RS256",
      "PS256",
      "EdDSA",
      "Ed25519",
      "ES384",
      "ES512",
      "es256",
      "ES256 ",
      "ES256+ML-DSA-65",
      "ML-DSA-87",
      "SSHSIG-RSA",
      "SSHSIG-DSS",
      "HPKE-0",
      "dir",
      "ECDH-ES",
    ] {
      assert_eq!(s.parse::<Algorithm>(), Err(UnknownAlgorithm), "{s:?}");
    }
  }

  #[test]
  fn composite_lengths_add_up() {
    for alg in Algorithm::ALL {
      match (alg.composite_lengths(), alg.composite_signature_len()) {
        (Some((ec, pq)), Some(total)) => assert_eq!(ec + pq, total),
        (None, None) => assert!(!alg.is_composite()),
        _ => panic!("{alg} is inconsistent"),
      }
    }
    assert_eq!(Algorithm::Es256MlDsa87.composite_lengths(), Some((64, 4627)));
    assert_eq!(Algorithm::Es384MlDsa87.composite_lengths(), Some((96, 4627)));
  }

  #[test]
  fn ssh_key_types_map_both_ways() {
    for alg in Algorithm::ALL {
      match alg.ssh_key_type() {
        Some(key_type) => assert_eq!(Algorithm::for_ssh_key_type(key_type), Some(alg)),
        None => assert!(!alg.is_sshsig()),
      }
    }
    assert_eq!(Algorithm::for_ssh_key_type("ssh-dss"), None);
    assert_eq!(Algorithm::for_ssh_key_type("rsa-sha2-512"), None);
  }

  #[test]
  fn algorithms_per_token_type() {
    use TokenType::*;
    let valid = |typ| Algorithm::ALL.into_iter().filter(|a| a.is_valid_for(typ)).count();
    assert_eq!(valid(Ssh), 7);
    assert_eq!(valid(Enrollment), 9);
    assert_eq!(valid(Device), 2);
    assert_eq!(valid(Sudo), 2);
    assert!(Algorithm::Es256.is_valid_for(DpopProof));
    assert_eq!(valid(DpopProof), 1);
    assert!(Algorithm::Hpke1.is_valid_for(EncryptedPayload));
    assert_eq!(valid(EncryptedPayload), 1);
    assert!(Algorithm::Es384MlDsa87.is_valid_for(AccessToken));
    assert_eq!(valid(AccessToken), 1);
  }
}
