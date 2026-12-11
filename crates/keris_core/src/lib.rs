//! Shared building blocks for Keris, the Elide Cloud token library.
//!
//! This crate holds what the minter and the verifier must agree on byte for byte: the token
//! types, the compact JWS framing and the size limits of the
//! [token specification](https://github.com/elide-dev/keris/blob/main/spec/token-spec.md).
//! It performs no I/O and contains no signing or verification code.

mod framing;
mod typ;

pub use framing::{Compact, FramingError, MAX_TOKEN_BYTES};
pub use typ::{TokenType, UnknownTokenType};
