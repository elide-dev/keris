//! Minting of Elide Cloud tokens: the client side of the
//! [token specification](https://elide-dev.github.io/keris/).
//!
//! Token builders never hold a key. The specification forbids software device and sudo keys, so
//! signing happens in hardware or an SSH agent, and minting is two steps:
//!
//! 1. A builder ([`SshTokenBuilder`], [`EnrollmentBuilder`], [`DeviceTokenBuilder`],
//!    [`SudoTokenBuilder`], [`DpopProofBuilder`]) checks the client-side rules (lifetime
//!    limits, one `aud`, no query in `htu`, enough `jti` entropy, the right key role) and
//!    returns an unsigned token: [`UnsignedSshToken`], [`UnsignedCompositeToken`] or
//!    [`UnsignedDpopProof`]. Each exposes exactly what its signer needs: the signing input, the
//!    `alg`, the ML-DSA context string, or the SSHSIG namespace and signed data.
//! 2. `finish` takes the signature, checks its shape against the header, and returns the
//!    compact token.
//!
//! A request made with an access token (section "Using the access token") is signed the same
//! way: [`RequestSignatureBuilder`] builds the RFC 9421 signature base and `Signature-Input`,
//! the device key signs the base, and [`UnsignedRequestSignature::finish`] returns both field
//! values.
//!
//! For keys that can sign synchronously, the [`SshSigner`], [`CompositeSigner`] and
//! [`Es256Signer`] traits and each unsigned token's `sign_with` do both steps at once.
//!
//! The token builders perform no I/O: the caller supplies `iat`, the lifetime, and the random bytes of
//! every `jti` ([`Jti`], [`DpopJti`]).
//!
//! # Features
//!
//! - `wsl-tpm` (Linux only): P-384 signing and TPM-wrapped ML-DSA-87 device signing.
//!
//! - `piv` (native targets): P-384 device signing with a YubiKey PIV slot.
//! - `secure-enclave` (macOS only): P-256 and ML-DSA-87 keys held by the Secure Enclave.
//! - `epy` (off by default): seals private claims into a device token's `epy` claim with
//!   HPKE-1 in PSK mode (`EpySealer`, `DeviceTokenBuilder::build_sealed`). Production code;
//!   Core and Extended clients do not need it. The caller supplies the HPKE ephemeral key
//!   material (`EphemeralKeyMaterial`), fresh from a CSPRNG for every token.
//! - `software-keys` (off by default): software Ed25519, P-256 and ML-DSA-87 keys in
//!   [`software`], for tests only. The specification forbids enrolling software keys. Never
//!   enable it in a release build.
//!
//! This crate depends on `keris_core` only. It never depends on `keris_verifier`.

mod common;
mod device;
mod dpop;
mod enrollment;
#[cfg(feature = "epy")]
mod epy;
mod error;
mod exchange;
#[cfg(feature = "epy")]
mod hpke1;
mod httpsig;
mod jti;
mod signer;
mod ssh;
mod sudo;
mod unsigned;

#[cfg(feature = "software-keys")]
pub mod software;

pub use device::DeviceTokenBuilder;
pub use dpop::DpopProofBuilder;
pub use enrollment::EnrollmentBuilder;
#[cfg(feature = "epy")]
pub use epy::{EPHEMERAL_IKM_LEN, EphemeralKeyMaterial, EpySealer, ServerEncryptionKey};
pub use error::{MintError, SignerError};
pub use exchange::exchange_request_body;
pub use httpsig::{DEFAULT_SIGNATURE_LABEL, RequestSignature, RequestSignatureBuilder, UnsignedRequestSignature};
pub use jti::{DpopJti, Jti, MAX_JTI_BYTES, MIN_DPOP_JTI_BYTES, MIN_JTI_BYTES};
pub use keris_core::{DeviceSecret, MAX_ENROLLMENT_BYTES, MAX_TOKEN_BYTES, TokenType};
pub use signer::{CompositeSigner, Es256Signer, PivSigner, SshSigner, piv_field};
pub use ssh::SshTokenBuilder;
pub use sudo::SudoTokenBuilder;
pub use unsigned::{UnsignedCompositeToken, UnsignedDpopProof, UnsignedSshToken};

#[cfg(all(feature = "wsl-tpm", target_os = "linux"))]
pub mod wsl;

#[cfg(all(feature = "piv", not(target_arch = "wasm32")))]
pub mod piv;

#[cfg(all(feature = "secure-enclave", target_os = "macos"))]
pub mod enclave;
