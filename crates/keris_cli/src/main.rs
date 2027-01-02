//! The `keris` command: mint, verify and issue Elide Cloud tokens, locally and from files.
//!
//! Every external fact a server would look up (an account's SSH keys, the pin store, the signed
//! key set, the replay record) comes from a file named on the command line; nothing is fetched.
//! Exit status: 0 when the token or request was accepted or produced, 1 when it was refused
//! (the check that failed is named on standard error), 2 for a usage error, 3 when a file or
//! standard input could not be read or written or does not hold what it should.

#[cfg(target_os = "macos")]
mod enclave;
mod error;
mod files;
mod inputs;
mod issue;
mod jti_store;
mod keys;
mod mint;
mod ssh;
mod verify;

use std::path::PathBuf;
use std::process::ExitCode;

use usage_rs::{Args, Cli, Subcommands};

use crate::error::CliResult;
use crate::keys::{KeyRef, Role};

/// Mint, verify and issue Elide Cloud tokens
///
/// Local and file-driven: nothing is fetched over the network. Tokens are read from standard
/// input when not given as an argument, which keeps them out of shell history and process
/// listings. Exit status: 0 accepted or produced, 1 refused, 2 usage error, 3 input or output
/// error.
#[derive(Cli, Debug)]
#[usage(bin = "keris", version = env!("CARGO_PKG_VERSION"), arg_required_else_help)]
struct Keris {
  #[usage(subcommand)]
  command: Command,
}

#[derive(Subcommands, Debug)]
enum Command {
  Verify(Verify),
  Mint(Mint),
  Issue(Issue),
  Keys(Keys),
}

/// Verify a token as a resource server or the issuer would
///
/// The token's `typ` says what it is. An SSH token or enrollment statement needs `--account`; a
/// device or sudo token, or a renewal statement, needs `--pin`; an access token needs
/// `--key-set`, `--root`, `--issuer` and `--pin`, and the signed request. Prints the verified
/// header and claims as JSON. A single-use token's `jti` is recorded in `--jti-store`; without
/// one, nothing is recorded and the output says so.
#[derive(Args, Debug)]
pub(crate) struct Verify {
  /// The token; read from standard input when omitted
  token: Option<String>,
  /// The audience this verifier answers for: its origin, or the enrollment or token endpoint
  #[usage(long)]
  aud: String,
  /// The time to verify at, in seconds since the epoch, for reproducible runs
  #[usage(long)]
  now: Option<u64>,
  /// The authorization scheme the token arrived under: Bearer or DPoP
  #[usage(long, default = "Bearer")]
  scheme: String,
  /// The GitHub account JSON with sub, login and an array of authorized_keys lines named keys
  #[usage(long)]
  account: Option<PathBuf>,
  /// The pin record `keris issue enroll` wrote
  #[usage(long)]
  pin: Option<PathBuf>,
  /// A file holding the possession-proof device token that came with an enrollment statement
  #[usage(long)]
  device_token: Option<PathBuf>,
  /// The request method
  #[usage(long)]
  method: Option<String>,
  /// The request's target URI
  #[usage(long)]
  uri: Option<String>,
  /// A file holding the request body
  #[usage(long)]
  body: Option<PathBuf>,
  /// A request header, `Name: value`; repeat for each
  #[usage(long, var)]
  header: Vec<String>,
  /// A file holding the DPoP proof, for `--scheme DPoP`
  #[usage(long)]
  dpop: Option<PathBuf>,
  /// A DPoP nonce the server accepts now; repeat for each
  #[usage(long, var)]
  dpop_nonce: Vec<String>,
  /// The nonce the server demanded for the request signature (Accept-Signature)
  #[usage(long)]
  nonce: Option<String>,
  /// The client certificate of the TLS connection, DER or PEM
  #[usage(long)]
  client_cert: Option<PathBuf>,
  /// The signed key set document
  #[usage(long)]
  key_set: Option<PathBuf>,
  /// A key set root public key (JWK); give both roots
  #[usage(long, var)]
  root: Vec<PathBuf>,
  /// The issuer identifier access tokens must carry
  #[usage(long)]
  issuer: Option<String>,
  /// The server's epy encryption key file, to open a device token's sealed claims
  #[usage(long)]
  epy_key: Option<PathBuf>,
  /// The replay record, a JSON file created owner-only
  #[usage(long)]
  jti_store: Option<PathBuf>,
}

/// Mint a token or proof as a client would
#[derive(Args, Debug)]
pub(crate) struct Mint {
  #[usage(subcommand)]
  kind: MintKind,
}

#[derive(Subcommands, Debug)]
pub(crate) enum MintKind {
  Ssh(MintSsh),
  Enroll(MintEnroll),
  Device(MintDevice),
  Sudo(MintSudo),
  Exchange(MintExchange),
  Dpop(MintDpop),
  Request(MintRequest),
  Piv(MintPiv),
}

/// Mint a Keris-PIV approval field with a YubiKey
///
/// The enterprise PIV approval of an enrollment, a renewal or one privileged request, for a
/// single-use server challenge. Asks for the PIN, unless KERIS_PIV_PIN holds it, and needs a touch. Prints the field
/// value; never reuse it across retries.
#[derive(Args, Debug)]
pub(crate) struct MintPiv {
  /// For sudo and access: the sudo or access token; read from standard input when omitted
  token: Option<String>,
  /// The approval key, `piv:<file>`, from `keris keys create --role approval`
  #[usage(long)]
  key: KeyRef,
  /// enroll, renew, sudo (a direct sudo token) or access (an exchanged access token)
  #[usage(long)]
  action: String,
  /// The server challenge's nonce: 32 bytes as base64url
  #[usage(long)]
  nonce: String,
  /// The server challenge's issuance time, in seconds since the epoch
  #[usage(long)]
  issued_at: u64,
  /// For enroll and renew: a file holding the signed statement
  #[usage(long)]
  statement: Option<PathBuf>,
  /// For enroll and renew: a file holding the device possession proof
  #[usage(long)]
  device_token: Option<PathBuf>,
  /// For enroll and renew: the certificate request, DER or PEM
  #[usage(long)]
  csr: Option<PathBuf>,
  /// For access: a file holding exactly the request's signature base, as `keris mint request`
  /// prints it in signature_base
  #[usage(long)]
  signature_base: Option<PathBuf>,
  /// For sudo and access: the mTLS client certificate, DER or PEM
  #[usage(long)]
  client_cert: Option<PathBuf>,
}

/// Mint an SSH token, signed by `ssh-keygen -Y sign`
///
/// The private key never passes through keris: ssh-keygen reads it, or asks ssh-agent when
/// `--ssh-key` names a public key the agent holds. Prints the token.
#[derive(Args, Debug)]
pub(crate) struct MintSsh {
  /// The SSH key: a private key file (its `.pub` beside it), or a public key held by ssh-agent
  #[usage(long)]
  ssh_key: PathBuf,
  /// The subject, `github:<id>`
  #[usage(long)]
  sub: String,
  /// The GitHub login
  #[usage(long)]
  login: String,
  /// The audience: the resource server's origin
  #[usage(long)]
  aud: String,
  /// The issue time, in seconds since the epoch
  #[usage(long)]
  now: Option<u64>,
  /// The lifetime in seconds
  #[usage(long)]
  lifetime: Option<u64>,
  /// Bind the token to this DPoP key (`se:<file>` or `test:<file>`)
  #[usage(long)]
  dpop_key: Option<KeyRef>,
  /// Bind the token to this client certificate, DER or PEM
  #[usage(long)]
  client_cert: Option<PathBuf>,
  /// The ssh-keygen to run
  #[usage(long, default = "ssh-keygen")]
  ssh_keygen: String,
}

/// Mint an enrollment statement and its possession-proof device token
///
/// A first enrollment is signed by an SSH key (`--ssh-key`); a renewal by the current device key
/// (`--current-key`). Prints {"statement": …, "device_token": …}.
#[derive(Args, Debug)]
pub(crate) struct MintEnroll {
  /// The new device key
  #[usage(long)]
  device_key: KeyRef,
  /// The new sudo key
  #[usage(long)]
  sudo_key: KeyRef,
  /// For a first enrollment: the SSH key that signs the statement
  #[usage(long)]
  ssh_key: Option<PathBuf>,
  /// For a renewal: the current device key, which signs the statement
  #[usage(long)]
  current_key: Option<KeyRef>,
  /// The subject, `github:<id>`
  #[usage(long)]
  sub: String,
  /// The GitHub login
  #[usage(long)]
  login: String,
  /// The enrollment endpoint
  #[usage(long)]
  aud: String,
  /// The device's name
  #[usage(long)]
  device_name: String,
  /// The device's platform: macos, linux or windows
  #[usage(long)]
  platform: String,
  /// The issue time, in seconds since the epoch
  #[usage(long)]
  now: Option<u64>,
  /// The ssh-keygen to run
  #[usage(long, default = "ssh-keygen")]
  ssh_keygen: String,
}

/// Mint a device token
#[derive(Args, Debug)]
pub(crate) struct MintDevice {
  /// The device key
  #[usage(long)]
  key: KeyRef,
  /// The subject, `github:<id>`
  #[usage(long)]
  sub: String,
  /// The audience: the resource server's origin
  #[usage(long)]
  aud: String,
  /// The GitHub login, carried as preferred_username
  #[usage(long)]
  login: Option<String>,
  /// The issue time, in seconds since the epoch
  #[usage(long)]
  now: Option<u64>,
  /// The lifetime in seconds
  #[usage(long)]
  lifetime: Option<u64>,
  /// Bind the token to this client certificate, DER or PEM
  #[usage(long)]
  client_cert: Option<PathBuf>,
  /// A file holding private claims, a JSON object, to seal into `epy`
  #[usage(long)]
  epy: Option<PathBuf>,
  /// For `--epy`: the sealed enrollment file (or the enrollment response with a test key)
  #[usage(long)]
  enrollment: Option<PathBuf>,
  /// For `--epy`: the server's encryption key, {"kid": …, "jwk": …}, from the verified key set
  #[usage(long)]
  server_key: Option<PathBuf>,
}

/// Mint a sudo token, for one request or for the token exchange
#[derive(Args, Debug)]
pub(crate) struct MintSudo {
  /// The sudo key
  #[usage(long)]
  key: KeyRef,
  /// The subject, `github:<id>`
  #[usage(long)]
  sub: String,
  /// The audience: the resource server's origin, or the token endpoint with --exchange
  #[usage(long)]
  aud: String,
  /// The issue time, in seconds since the epoch
  #[usage(long)]
  now: Option<u64>,
  /// The lifetime in seconds
  #[usage(long)]
  lifetime: Option<u64>,
  /// Bind the token to this client certificate, DER or PEM
  #[usage(long)]
  client_cert: Option<PathBuf>,
  /// The request method (direct form)
  #[usage(long)]
  method: Option<String>,
  /// The request's target URI (direct form)
  #[usage(long)]
  uri: Option<String>,
  /// A file holding the request body (direct form)
  #[usage(long)]
  body: Option<PathBuf>,
  /// Mint the exchange form, for the token endpoint
  #[usage(long)]
  exchange: bool,
  /// The scopes to request, space-separated (exchange form)
  #[usage(long)]
  scope: Option<String>,
  /// The resource server's origin (exchange form)
  #[usage(long)]
  resource: Option<String>,
}

/// Write the token exchange request body for a sudo token in the exchange form
#[derive(Args, Debug)]
pub(crate) struct MintExchange {
  /// The sudo token; read from standard input when omitted
  token: Option<String>,
}

/// Mint a DPoP proof for a DPoP-bound SSH token
#[derive(Args, Debug)]
pub(crate) struct MintDpop {
  /// The SSH token the proof goes with; read from standard input when omitted
  token: Option<String>,
  /// The delegated key
  #[usage(long)]
  key: KeyRef,
  /// The request method
  #[usage(long)]
  method: String,
  /// The request's target URI
  #[usage(long)]
  uri: String,
  /// The DPoP-Nonce the server sent
  #[usage(long)]
  nonce: Option<String>,
  /// The issue time, in seconds since the epoch
  #[usage(long)]
  now: Option<u64>,
}

/// Sign a request with the device key for an access token
///
/// Prints the header fields to send, as JSON.
#[derive(Args, Debug)]
pub(crate) struct MintRequest {
  /// The access token; read from standard input when omitted
  token: Option<String>,
  /// The device key
  #[usage(long)]
  key: KeyRef,
  /// The request method
  #[usage(long)]
  method: String,
  /// The request's target URI
  #[usage(long)]
  uri: String,
  /// A file holding the request body
  #[usage(long)]
  body: Option<PathBuf>,
  /// Another header to sign, `Name: value`; repeat for each
  #[usage(long, var)]
  header: Vec<String>,
  /// The nonce the server demanded (Accept-Signature)
  #[usage(long)]
  nonce: Option<String>,
  /// The signature time, in seconds since the epoch
  #[usage(long)]
  now: Option<u64>,
}

/// Simulate the issuer: accept an enrollment, exchange a sudo token, publish a key set
#[derive(Args, Debug)]
pub(crate) struct Issue {
  #[usage(subcommand)]
  kind: IssueKind,
}

#[derive(Subcommands, Debug)]
pub(crate) enum IssueKind {
  Enroll(IssueEnroll),
  Exchange(IssueExchange),
  KeySet(IssueKeySet),
}

/// Accept an enrollment, as the enrollment endpoint would
///
/// Writes the pin record and the enrollment response, both owner-only; prints a summary without
/// the device secret.
#[derive(Args, Debug)]
pub(crate) struct IssueEnroll {
  /// The enrollment statement; read from standard input when omitted
  statement: Option<String>,
  /// A file holding the possession-proof device token
  #[usage(long)]
  device_token: PathBuf,
  /// The GitHub account, as for `keris verify`
  #[usage(long)]
  account: PathBuf,
  /// The enrollment endpoint
  #[usage(long)]
  aud: String,
  /// For a renewal: the current enrollment's pin record, revoked once the new one is written
  #[usage(long)]
  current: Option<PathBuf>,
  /// Where to write the new pin record; it must not exist
  #[usage(long)]
  pin: PathBuf,
  /// Where to write the enrollment response, which holds the device secret
  #[usage(long)]
  response: PathBuf,
  /// The enrollment lifetime in seconds, at most 90 days
  #[usage(long, default = "7776000")]
  lifetime: u64,
  /// Issue a device secret, for the epy profile
  #[usage(long)]
  epy: bool,
  /// The verification time, in seconds since the epoch
  #[usage(long)]
  now: Option<u64>,
  /// The replay record
  #[usage(long)]
  jti_store: PathBuf,
}

/// Exchange a sudo token for an access token, as the token endpoint would
///
/// Prints the token response; on refusal, the error response, and exits 1.
#[derive(Args, Debug)]
pub(crate) struct IssueExchange {
  /// The form-encoded request body; read from standard input when omitted
  form: Option<String>,
  /// The pin record of the enrollment the sudo key belongs to
  #[usage(long)]
  pin: PathBuf,
  /// The token endpoint
  #[usage(long)]
  aud: String,
  /// The TLS client certificate for a certificate-bound sudo token, DER or PEM
  #[usage(long)]
  client_cert: Option<PathBuf>,
  /// The issuer identifier
  #[usage(long)]
  issuer: String,
  /// The issuer signing key file
  #[usage(long)]
  issuer_key: PathBuf,
  /// The policy JSON names the resource origin, account sub, resource_scopes and account_scopes
  #[usage(long)]
  policy: PathBuf,
  /// The access token lifetime in seconds, at most 60
  #[usage(long, default = "60")]
  lifetime: u64,
  /// The verification time, in seconds since the epoch
  #[usage(long)]
  now: Option<u64>,
  /// The replay record
  #[usage(long)]
  jti_store: PathBuf,
}

/// Build and sign the key set
///
/// With `--root-key`, signs with software roots and writes the document. With `--root` (public
/// keys) and no `--signature`, prints what each root must sign; run again with one
/// `--signature` per root, in the same order, to assemble the document.
#[derive(Args, Debug)]
pub(crate) struct IssueKeySet {
  /// An issuer signing key: its key file, or `keris keys create` output; repeat for each
  #[usage(long, var)]
  signing: Vec<PathBuf>,
  /// An epy encryption key: its key file, or `keris keys create` output; repeat for each
  #[usage(long, var)]
  encryption: Vec<PathBuf>,
  /// A software root key file; give both roots
  #[usage(long, var)]
  root_key: Vec<PathBuf>,
  /// A root public key, for signing elsewhere; give both roots
  #[usage(long, var)]
  root: Vec<PathBuf>,
  /// A root signature, base64url, in the order of --root
  #[usage(long, var, allow_hyphen_values)]
  signature: Vec<String>,
  /// The key set's iat, in seconds since the epoch
  #[usage(long)]
  now: Option<u64>,
  /// The key set's lifetime in seconds
  #[usage(long, default = "604800")]
  lifetime: u64,
  /// Where to write the signed document
  #[usage(long)]
  out: Option<PathBuf>,
}

/// Manage keys
#[derive(Args, Debug)]
pub(crate) struct Keys {
  #[usage(subcommand)]
  kind: KeysKind,
}

#[derive(Subcommands, Debug)]
pub(crate) enum KeysKind {
  Create(KeysCreate),
  SealEnrollment(SealEnrollment),
}

/// Seal an enrollment response from standard input to its macOS device key
#[derive(Args, Debug)]
pub(crate) struct SealEnrollment {
  /// The device key that enrolled
  #[usage(long)]
  key: KeyRef,
  /// Where to store the sealed response
  #[usage(long)]
  out: PathBuf,
}

/// Create a key
///
/// Writes the key file owner-only and prints the public key as JSON.
#[derive(Args, Debug)]
pub(crate) struct KeysCreate {
  /// device, sudo, dpop, approval (a YubiKey PIV approval key; needs --slot; asks for the PIN unless KERIS_PIV_PIN holds it),
  /// issuer, root-es384, root-ml-dsa-87 or encryption
  #[usage(long)]
  role: Role,
  /// For device, sudo and dpop keys: test (needs insecure-test-keys), se, or piv for a
  /// YubiKey (device and sudo only; needs --slot, and KERIS_PIV_PIN if the slot asks for a PIN)
  #[usage(long, default = "se")]
  backend: String,
  /// For the piv backend and the approval role: the slot holding a P-384 key generated on the token, such as 9a or 82
  #[usage(long)]
  slot: Option<String>,
  /// For issuer and encryption keys: the key ID the key set publishes
  #[usage(long)]
  kid: Option<String>,
  /// Where to write the key file; it must not exist
  #[usage(long)]
  out: PathBuf,
}

fn main() -> ExitCode {
  // Prints help, the version or a usage error itself, and exits with the matching status.
  let cli = Keris::parse();
  let result: CliResult = match cli.command {
    Command::Verify(args) => verify::run(&args),
    Command::Mint(Mint { kind }) => mint::run(kind),
    Command::Issue(Issue { kind }) => issue::run(kind),
    Command::Keys(Keys {
      kind: KeysKind::SealEnrollment(args),
    }) => keys::seal_enrollment(&args.key, &args.out),
    Command::Keys(Keys {
      kind: KeysKind::Create(args),
    }) => keys::create(
      args.role,
      &args.backend,
      &args.out,
      args.kid.as_deref(),
      args.slot.as_deref(),
    )
    .and_then(|public| files::print_json(&public)),
  };
  match result {
    Ok(()) => ExitCode::SUCCESS,
    Err(error) => {
      files::warn(&error.to_string());
      error.exit_code()
    }
  }
}
