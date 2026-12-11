//! Minting of Elide Cloud tokens.
//!
//! This crate is the client side of the
//! [token specification](https://github.com/elide-dev/keris/blob/main/spec/token-spec.md):
//! it builds claims and asks a key to sign them. It never depends on `keris_verifier`.
//!
//! Minting is not implemented yet.

pub use keris_core::{MAX_TOKEN_BYTES, TokenType};
