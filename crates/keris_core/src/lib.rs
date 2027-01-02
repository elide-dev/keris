//! Shared building blocks for Keris, the Elide Cloud token library.
//!
//! This crate holds everything the minter and the verifier must agree on byte for byte in the
//! [token specification](https://elide-dev.github.io/keris/):
//!
//! - [`Compact`] framing and the size limit, and strict unpadded [`base64url`].
//! - The closed [`Algorithm`] allowlist and the [`TokenType`] values, with which algorithms
//!   each type may use.
//! - Typed protected headers ([`JwsHeader`], [`DpopHeader`]) and [`Kid`] forms.
//! - Typed [`claims`] for every token and proof, serialized deterministically in the member
//!   order of the test vectors, with the lifetime limits as constants.
//! - JSON Web Keys, RFC 7638 thumbprints and composite key identifiers ([`CompositePublicKey`]).
//! - The SSHSIG wire format and the data an SSH key signs ([`SshSig`], [`signed_data`]).
//! - Composite signature layout ([`CompositeSignature`]) and ML-DSA context strings.
//! - The signed server key set ([`SignedKeySet`], [`KeySet`]) and its DNS CERT form.
//! - HTTP message signatures (RFC 9421): the Structured Fields subset of `Signature-Input` and
//!   `Signature`, and the signature base ([`signature_base`]).
//! - DPoP `ath` and mTLS `x5t#S256` values, and `Content-Digest`.
//! - The `epy` JWE layout, its header and plaintext rules ([`EncryptedPayload`]), and the
//!   [`DeviceSecret`] that keys it, read from the [`EnrollmentResponse`].
//! - [`decode_unverified`], which parses a token without checking its signature.
//!
//! It performs no I/O, reads no clock, draws no randomness, and contains no signing, signature
//! verification or encryption code. Every parser rejects malformed input with an error and never
//! panics.

pub mod base64url;
pub mod claims;
pub mod piv;

mod alg;
mod binding;
mod composite;
mod device_secret;
mod digest;
mod enrollment_response;
mod epy;
mod framing;
mod hash;
mod header;
mod httpsig;
mod json;
mod jwk;
mod keyset;
mod kid;
mod metadata;
mod origin;
mod sshsig;
mod token;
mod typ;

pub use alg::{
  Algorithm, ES256_SIGNATURE_LEN, ES384_SIGNATURE_LEN, ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN,
  UnknownAlgorithm,
};
pub use base64url::Base64Error;
pub use binding::{ath, certificate_thumbprint, client_cert_field, parse_client_cert_field, x5t_s256};
pub use claims::{Claims, ClaimsError, Confirmation, LifetimeError, Subject, check_lifetime};
pub use composite::{CompositeError, CompositeSignature, HTTPSIG_CONTEXT};
pub use device_secret::{DEVICE_SECRET_LEN, DeviceSecret, DeviceSecretLengthError};
pub use digest::{ContentDigest, ContentDigestError};
pub use enrollment_response::{EnrollmentResponse, EnrollmentResponseError, EnrollmentResponseJson, EnrollmentSecret};
pub use epy::{
  ENCAPSULATED_KEY_LEN, EncryptedPayload, EpyError, EpyHeader, HPKE_INFO, MAX_PLAINTEXT_LEN, MAX_PSK_ID_LEN,
  MIN_PSK_ID_BYTES, PLAINTEXT_PADDING_BLOCK, RESERVED_PLAINTEXT_CLAIMS, check_plaintext, pad_plaintext,
};
pub use framing::{Compact, FramingError, MAX_ENROLLMENT_BYTES, MAX_TOKEN_BYTES};
pub use header::{DpopHeader, HeaderError, JwsHeader, ProtectedHeader};
pub use httpsig::{
  HttpMessage, HttpSignatureError, MAX_COVERED_COMPONENTS, MAX_SIGNATURE_FIELD_LEN, MAX_SIGNATURE_INPUT_LEN,
  ParamValue, SIGNATURE_TAG, SignatureParams, parse_signature, parse_signature_input, signature_base, signature_field,
  signature_input_field,
};
pub use jwk::{CompositePublicKey, Curve, EcPublicJwk, KeyError, MlDsa87PublicJwk};
pub use keyset::{
  CERT_TYPE_URI_PRIVATE, CERT_URI, EncryptionKey, IssuerKey, KEY_SET_MAX_LIFETIME, KEY_SET_TYPE, KeySet, KeySetError,
  MAX_KEY_SET_BYTES, MAX_KEY_SET_KEYS, MAX_ROOT_SIGNATURES, ROOT_ML_DSA_CONTEXT, RootAlgorithm, RootKey, RootSignature,
  SignedKeySet, cert_rdata, key_set_from_cert_rdata,
};
pub use kid::{CompositeKeyId, KeyRole, Kid, KidError, MAX_SERVER_KID_LEN, ServerKeyId, SshFingerprint};
pub use metadata::{MAX_METADATA_BYTES, METADATA_PATH, MetadataError, ServerMetadata, TOKEN_EXCHANGE_GRANT_TYPE};
pub use origin::is_https_origin;
pub use sshsig::{
  ENROLL_NAMESPACE, HASH_ALGORITHM, JWT_NAMESPACE, MAX_RSA_BITS, MIN_RSA_BITS, Namespace, SshPublicKey, SshSig,
  SshSignature, SshsigError, signed_data,
};
pub use token::{DecodeError, Unverified, decode_unverified, peek_type};
pub use typ::{TokenType, UnknownTokenType};

/// Seals [`Claims`] and [`ProtectedHeader`]: only this crate's types implement them.
mod sealed {
  pub trait Sealed {}
}
