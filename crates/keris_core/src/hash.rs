//! The two hashes the specification uses outside of signatures: SHA-256 for thumbprints and key
//! identifiers, and SHA-512 for SSHSIG and `Content-Digest`.

use sha2::{Digest, Sha256, Sha512};

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
  Sha256::digest(bytes).into()
}

pub(crate) fn sha256_concat(first: &[u8], second: &[u8]) -> [u8; 32] {
  Sha256::new().chain_update(first).chain_update(second).finalize().into()
}

pub(crate) fn sha512(bytes: &[u8]) -> [u8; 64] {
  Sha512::digest(bytes).into()
}
