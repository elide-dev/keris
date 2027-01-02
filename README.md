# keris

Developer authentication for Elide Cloud: tokens signed with a developer's SSH key or with hardware-held device keys.

## Contents

- [`spec/index.bs`](spec/index.bs): the Elide Cloud token specification, version 1, as a [Bikeshed](https://speced.github.io/bikeshed/) document. It is published at <https://elide-dev.github.io/keris/>.
- [`spec/diagrams/`](spec/diagrams): the Mermaid sources of the diagrams the specification embeds.
- [`vectors/elide-cloud-token-vectors.json`](vectors/elide-cloud-token-vectors.json): test vectors for the Core, Extended and Full levels.
- [`vectors/gen_vectors.py`](vectors/gen_vectors.py): the script that generates and self-verifies the vectors.
- [`crates/`](crates): the Rust implementation.
- [`fuzz/`](fuzz): libFuzzer targets and their seed inputs.

## Crates

| Crate | What it is |
| --- | --- |
| `keris_core` | Everything both sides must agree on byte for byte: JWS framing and limits, the `alg` allowlist, typed headers and claims for every token, JWKs, thumbprints and key IDs, the SSHSIG wire format, composite signature layout, DPoP and mTLS binding values, `Content-Digest`, the `epy` layout, the device secret type with its enrollment-response parser, the signed server key set with its DNS CERT form, and the Structured Fields subset and signature base of RFC 9421 HTTP message signatures. Rust library only; no I/O, no signing, no verification, no encryption. |
| `keris_verifier` | The server side. Depends on `keris_core` only and contains no signing code. Verifies device tokens, direct-form sudo tokens and enrollment statements in both forms, with the mTLS certificate binding, and, with the `ssh` feature, SSH tokens for every allowed SSH key type, DPoP-bound SSH tokens with their proofs included; ML-DSA-87 runs through the pure-Rust `ml-dsa` crate or, with the `aws-lc` feature on targets other than WASM, through AWS-LC. The `es384` feature adds the `ES384+ML-DSA-87` composite, the `epy` feature opens the `epy` claim of a verified device token, the `key-set` feature verifies the signed server key set against the root keys the caller ships, and the `access` feature verifies access tokens and the HTTP message signature on the request each one authorizes. |
| `keris_minter` | The client side: builders for every client-minted token, with two-step signing for hardware keys and SSH agents. Depends on `keris_core` only. It also signs the request an access token is used on (RFC 9421), with the same two steps. The `epy` feature seals private claims into a device token with HPKE-1. The `software-keys` feature adds software keys for tests; never enable it in a release build. |
| `keris_issuer` | Server-side issuance: accepting enrollments, exchanging sudo tokens for access tokens, and publishing the root-signed server key set. Builds on `keris_verifier`. |
| `keris_cli` | Native `keris` and `git-keris` commands. |

Every library crate builds for `wasm32-unknown-unknown`, the target of browsers and Cloudflare Workers, and CI keeps it so.

`keris_core` is complete for the Core, Extended and Full token formats, and every committed vector decodes through it and re-encodes byte for byte. `keris_minter` mints every client-side token (SSH token, enrollment statement, device token, sudo token, DPoP proof); with its test keys it reproduces the Ed25519-signed vectors byte for byte, and it seals `epy` byte for byte as the independent HPKE implementation in `vectors/gen_vectors.py` does. `keris_verifier` verifies SSH tokens of all seven key types, enrollment statements with their possession proof, device tokens and sudo tokens of both forms against every committed vector, with both ML-DSA backends, checks the DPoP and mTLS bindings, opens `epy`, verifies the signed server key set against its root keys, and verifies access tokens with the RFC 9421 request signature that accompanies them; `keris_minter` signs that request. `keris_issuer` accepts enrollments and renewals, writing the specification's example enrollment response byte for byte, and assembles the signed key set, rebuilding the committed one byte for byte from its signatures. It writes the RFC 8414 metadata, and exchanges sudo tokens for access tokens for the resource server each sudo token was approved for, building the committed access token's signing input byte for byte; `keris_verifier` accepts what it issues, and `keris_minter` writes the exchange request from the sudo token itself. The CLI exposes these operations through local files.

## CLI

Build with `cargo build -p keris_cli --release`. The binaries are `target/release/keris` and `target/release/git-keris`.
Run `keris mint --help`, `keris verify --help`, or `keris issue --help` for arguments and input formats.

On macOS 26 with a Secure Enclave and the macOS 26 Swift toolchain installed:

```sh
keris keys create --role device --out device.key
keris keys create --role sudo --out sudo.key
keris mint enroll --device-key se:device.key --sudo-key se:sudo.key \
  --ssh-key ~/.ssh/id_ed25519 --sub github:171284 --login sgammon \
  --platform macos --device-name laptop --aud https://auth.elide.cloud/enroll
```

Enrollment prints a signed statement and its device possession proof. Pass the statement on stdin to
`keris issue enroll` and the proof in `--device-token`. Reuse the same `--jti-store` for an issuer.
Keep its adjacent pin index in place. Renewal switches the active device and sudo keys together.
The local issuer writes secrets to owner-only files on Unix and inherits directory ACLs on Windows.
Its files simulate server storage. A deployed issuer supplies its own pin store and KMS through the library.

For encrypted claims, pipe the enrollment response to
`keris keys seal-enrollment --key se:device.key --out enrollment.sealed`. Pass the sealed file to
`keris mint device --enrollment` with `--epy` and `--server-key`. A sudo signature requires user presence.
Software client keys require an explicit test build with `--features insecure-test-keys` and `--backend test`.

A YubiKey can hold the classical half of a device or sudo key as P-384, paired with a Secure Enclave ML-DSA-87 key
(`ES384+ML-DSA-87`). Generate the key on the token first, for example with
`ykman piv keys generate --algorithm ECCP384 --pin-policy never --touch-policy never 82 -`. Keris refuses imported
keys and never writes to the token. Then adopt the slot and use the key file as `piv:<file>`:

```sh
keris keys create --role device --backend piv --slot 82 --out device.key
keris mint device --key piv:device.key --sub github:171284 --aud https://api.elide.cloud
```

Set `KERIS_PIV_PIN` when the slot's PIN policy asks for a PIN. A sudo key needs a slot with touch policy `always` or
`cached`, or PIN policy `always`.

For [enterprise PIV approval](#enterprise-piv-approval), keep the device and sudo keys in the Secure Enclave and use
the YubiKey only to approve. Generate a P-384 key with PIN policy `always` and touch policy `always`, adopt it once,
and register the printed public key and attestation certificate with the enterprise:

```sh
ykman piv keys generate --algorithm ECCP384 --pin-policy always --touch-policy always 82 -
keris keys create --role approval --slot 82 --out approval.key
```

Each approval answers one server challenge, asks for the PIN and waits for a touch. The PIN prompt is hidden, on
the terminal or in a system dialog when there is none; set `KERIS_PIV_PIN` to skip it in scripts. Send the printed value in the
`Keris-PIV` field, once:

```sh
keris mint sudo … | keris mint piv --key piv:approval.key --action sudo \
  --nonce "$NONCE" --issued-at "$ISSUED_AT" --client-cert device.crt
```

`--action enroll` and `renew` take `--statement`, `--device-token` and `--csr`. `--action access` takes the access
token, `--client-cert` and `--signature-base`, a file holding exactly the `signature_base` that `keris mint request`
prints.

For token exchange, pipe `keris mint sudo --exchange` to `keris mint exchange`, then to
`keris issue exchange`. The policy file binds the allowed scopes to one account and resource:

```json
{"resource":"https://admin.elide.cloud","sub":"github:171284","resource_scopes":["admin:cache.purge"],"account_scopes":["admin:cache.purge"]}
```

Publish the issuer's signing key with `keris issue key-set`. For offline signing, use the same
`--now`, lifetime, keys and root order in both steps and base64url-decode each signing input before signing.
Use `keris mint request` to sign the resource request. Supply its signature headers, the issuer,
the signed key set, its trusted roots, and the enrollment pin to `keris verify`.
Pass `--jti-store` to record single-use tokens and reject replays across invocations.

## Release downloads

Each [GitHub Release](https://github.com/elide-dev/keris/releases) includes five archives.

| Archive suffix | Contents |
| --- | --- |
| `linux-amd64`, `linux-arm64`, `macos-arm64` | Native `keris` and `git-keris` commands. Extract the archive, run `./keris --version`, and put both on your `PATH`. |
| `wasm32-unknown-unknown`, `wasm32-wasip1` | Rust libraries for the target, with their compiled dependencies. The release bundles are built for use with a Linux AMD64 compiler host. Match the compiler recorded in `rustc-version.txt`, install the named Rust target, and pass the bundle and its `deps/` directory as dependency search paths to rustc. See [the link check](tools/release-consumer.rs). |
| `wasm-js` | ES module, WebAssembly binary, and TypeScript declarations for browsers and JS runtimes with WebAssembly. |

The JavaScript module exports `classifyToken(scheme, token)` for unverified routing and `verifySshBearer` for plain SSH bearer authentication.
Load the module once and pass account data from a trusted lookup:

```js
import init, { verifySshBearer } from './keris.js';

await init();
const subject = verifySshBearer(token, expectedAudience, BigInt(Math.floor(Date.now() / 1000)),
  account.subject, account.login, account.authorizedKeys);
```

In Node, pass the bytes to `init({ module_or_path: bytes })`. Verification throws on failure.

The shared build-infra releaser opens a version PR from conventional commits on `main`.
Merging that PR creates a signed tag and draft release. CI builds from the tagged commit, tests each archive,
then signs the archives and `SHA256SUMS` with OpenPGP and Sigstore before publishing the draft.
To resume an interrupted upload, dispatch the **Release** workflow on `main` with the existing tag.
Verify a downloaded archive against the signed checksum file with `sha256sum --check --ignore-missing SHA256SUMS`.
Use a trusted Elide public key for the detached signature, or check the Sigstore bundle against the
[pinned shared signing workflow](https://github.com/elide-dev/build-infra/blob/b92090c2407487ab5571c1bf8a6e4993fa4efb12/actions/release-please/README.md).

## Development

Rust, its components and its WASM targets are pinned in `rust-toolchain.toml`. [mise](https://mise.jdx.dev) reads that file and pins every other tool in `mise.toml` and `mise.lock`. CI runs the same tasks.

```
mise install          # Rust and all tools at their pinned versions
mise run check        # format, Clippy, tests, docs, dependency audit, spelling, workflow lint
mise run test         # unit, integration and property tests (nextest)
mise run coverage     # tests under llvm-cov; lcov and JUnit land in build/reports
mise run wasm:build   # library crates for wasm32-unknown-unknown
mise run wasm:test    # library tests as WASM in Node, workerd and wasmtime, one after another
                      # (or one runtime: wasm:test:node, wasm:test:workerd, wasm:test:wasi)
mise run miri         # library tests under Miri, host and 32-bit (pinned nightly)
mise run fuzz         # every fuzz target, FUZZ_SECONDS each (default 30; pinned nightly)
mise run bench        # Criterion benchmarks
```

- Library code must not panic on any input: `unwrap`, `expect`, `panic!`, indexing and unchecked arithmetic are Clippy errors outside tests. `unsafe` is forbidden.
- Every function that accepts bytes from outside gets a fuzz target in `fuzz/fuzz_targets` and seeds in `fuzz/seeds`.
- The WASM tests run in Node through `wasm-bindgen-test`, and in workerd, the Cloudflare Workers runtime, through `tools/workerd-test-runner.mjs`. They include WebCrypto tests, one of which signs and verifies with ML-DSA-87; on Workers that needs the `webcrypto_modern_algorithms` compatibility flag. In a test module, `use wasm_bindgen_test::wasm_bindgen_test as test;` under the JS-host `cfg` makes every `#[test]` run there too.
- Miri cannot run a WASM test harness, so it runs on a 32-bit target for WASM's pointer width.
- Miri covers our own byte handling: the parsers, framing, claims, JSON, DER and SSHSIG wire code. It cannot run C or assembly, and interpreting third-party cryptography takes minutes per operation, so tests that sign, verify, seal or open (HPKE, ML-DSA, ECDSA, Ed25519, RSA) are skipped there; cryptographic backends are tested natively and on WASM.
- `--all-features` builds include keris_verifier's `aws-lc` feature, which compiles AWS-LC from C: it needs a C compiler and, on Windows x86-64, [NASM](https://www.nasm.us) on `PATH`. `mise install` provides NASM on Windows.

## Specification

The specification is built by Bikeshed, which uv runs from the locked environment in `spec/uv.lock`. Elide renders the diagrams and serves the local preview.

```
mise run spec:check   # strict build: any Bikeshed warning or lint fails, nothing is written
mise run spec:build   # render the diagrams, then build build/spec/index.html
mise run spec:dev     # rebuild on change and preview at http://localhost:8080
```

- Every pull request builds the specification and uploads the site as the `spec` artifact.
- A push to `main` publishes it to GitHub Pages once verification passes. The `Deploy Pages` workflow does the publishing; it can also be run by hand, or called from another workflow.
- The theme in `spec/theme.include` is shared with the [Rote specification](https://elide-dev.github.io/rote/).

## Test vectors

```
pip install 'cryptography>=50'
cd vectors && python3 gen_vectors.py
```

Keys, claims, Ed25519 signatures and the `epy` ciphertext are deterministic. ECDSA and ML-DSA signatures are randomized, and the mTLS test certificate is ECDSA-signed, so a full rerun changes those bytes. The script therefore keeps every vector already in the committed file byte for byte and adds only missing ones; set `KERIS_REGENERATE=1` to rebuild them all, or `KERIS_REGENERATE=epy` (a comma-separated list of top-level names) to rebuild only those. The committed file is the one the specification quotes.

The keys in the vectors are derived from fixed public seeds. They are test keys only and must never be trusted by a server.

The vectors were generated from the specification's rules, not by a reference implementation. The `epy` vector is sealed by an HPKE-1 implementation written in the script from RFC 9180 with only `cryptography`'s ECDH, HMAC and AES-GCM, which first checks itself against the HPKE-1 example of draft-ietf-jose-hpke-encrypt-22. The token exchange vectors (the signed server key set, the access token and the signed request) are made the same way: the script builds the RFC 9421 signature base itself rather than through an HTTP message signature library.

### Windows TPM signing from WSL

Linux embedders such as Banda can enable `keris_minter/wsl-tpm` and call
`keris_minter::wsl::TpmDevice`. A one-shot Windows PowerShell process receives
the request on stdin. It uses Microsoft Platform Crypto Provider for a
non-exportable, signing-only P-384 key. The script is embedded in the crate.
No Windows service, local agent or raw TPM device is required. Use a trusted
WSL distribution with Windows interoperability and the system drive at /mnt/c.

Run the hardware test explicitly on a Windows host with a capable TPM.

```sh
cargo test -p keris_minter --features wsl-tpm --lib windows_tpm -- --ignored
```

The test uses a temporary key. During enrollment, generate a random 128-bit
handle, call `create` once and persist the handle and public JWK. For subsequent
tokens, use `restore` and `sign_device` on an unsigned ES384 composite token.
The Rust side verifies the signature and checks the pinned public key. Run this
blocking operation away from transport event loops. The Windows user is the
local security boundary. Provider selection alone is insufficient for remote
attestation. The ML-DSA-87 component and enrollment evidence are separate
requirements before granting developer writes.

### Enterprise PIV approval

Use the [optional enterprise PIV profile](https://elide-dev.github.io/keris/#enterprise-piv)
when a second, independent hardware key must approve enrollment, renewal and
each privileged request. Tier 3 sessions keep their ordinary device authentication.
Losing the token does not revoke existing machine access. Revoke the enrollment
and sessions explicitly when reporting a loss.

For the Mac provider, implement `keris_minter::PivSigner` on the approved P-384
slot. Require a fresh PIN and touch per operation. The Secure Enclave device
and sudo keys stay distinct from the PIV key. The minter calls `sign_es384`
with the full input. Hash once for a digest-only API. Convert a DER result
to 96-byte big-endian R || S. Return cancellation as a signer error.

1. Obtain a single-use server challenge and finish the ordinary credentials.
2. Build the corresponding `keris_core::piv::Action`. For exchanged requests,
   pass the bytes from `UnsignedRequestSignature::signature_base()`.
3. Send the result of `keris_minter::piv_field` in one sensitive `Keris-PIV`
   field. Never reuse it across retries.
4. On the server, enable `keris_verifier/es384`. After verifying the primary
   credentials and enterprise policy, call `keris_verifier::piv::verify` with
   the trusted pin, outstanding challenge and action rebuilt from the actual
   request. Commit challenge consumption, primary replay checks and any pin
   changes together. A missing field is a denial on a protected operation.

The embedding service owns attestation, policy selection and durable state.
Existing Core verification APIs do not enable this extension automatically.
The [cross-language fixtures](vectors/enterprise-piv.json) include input bytes,
SHA-384 digests and independently generated signatures for all four operations.

```sh
cargo test --locked -p keris_verifier --features es384 --test piv
```

### YubiKey PIV signing

Enable `keris_minter/piv` and call `keris_minter::piv::PivDevice`. It produces the ES384 half of a composite
device key from a P-384 key in a PIV slot, over Keris's own small PIV client: no Yubico software is needed.
`PcscCard` reaches the token through the system PC/SC service on macOS and Windows. On other platforms, implement
the one-method `Transport` trait over your smart card stack.

An administrator generates the key on the token. `adopt` accepts only a P-384 key that the token generated, as the
slot metadata reports it, or on firmware before 5.3 the slot's attestation certificate. It then requires a signature
over a fresh challenge. Persist the serial number, slot and public JWK; use `restore` and `sign_device` afterwards.
Every signature is verified against the pinned public key before it is returned. Keris never handles the management
key and never writes to the token. `attestation` returns the slot's attestation certificate as enrollment evidence;
checking its chain to the Yubico root is the issuer's task.

For [enterprise PIV approval](#enterprise-piv-approval), wrap the device in `PivApprover`, which implements
`PivSigner`. It accepts only a slot with PIN policy `always` and touch policy `always`, checks that again before
each signature, and asks your callback for the PIN every time. Use a token that holds no device or sudo key:

```sh
ykman piv keys generate --algorithm ECCP384 --pin-policy always --touch-policy always 82 -
```

Run the hardware test against a slot that already holds a generated P-384 key. It only signs, and on a slot with
the approval policy it also mints a `Keris-PIV` field, which needs a touch.

```sh
KERIS_PIV_SLOT=82 KERIS_PIV_PIN=… cargo test -p keris_minter --features piv --lib yubikey -- --ignored
```

### Apple Secure Enclave signing

On macOS, enable `keris_minter/secure-enclave` and call `keris_minter::enclave`. `EnclaveDevice` holds both halves
of an `ES256+ML-DSA-87` device or sudo key in the Secure Enclave and implements `CompositeSigner`; a sudo key asks
for Touch ID or the account password on every signature. `EnclaveKey` is a P-256 key for DPoP, `EnclaveMlDsaKey` is
the ML-DSA-87 half beside a PIV or other classical key, and `EnclaveSealer` seals local state to this Mac.

A one-shot Swift process calls CryptoKit; the script is embedded in the crate. It needs macOS 26 and the Swift
toolchain. Keys are opaque handles that only this Mac's Secure Enclave can use, so no keychain entitlement is
required. Persist the handles and public keys. The Rust side verifies each ES256 signature against the pinned
public key. The hardware test creates throwaway keys and does not prompt.

```sh
cargo test -p keris_minter --features secure-enclave --lib secure_enclave -- --ignored
```

## Renew a GitHub SSH certificate

Install `git-keris` from the native release on your PATH. The Engineering
pilot also requires the separately installed `keris-ssh-renew` helper in
the same directory and an enrolled WSL device. Configure your GitHub
username once, then run the renewal command from any directory.

```sh
git config --global keris.githubUser YOUR_GITHUB_USERNAME
git keris renew
```

Approve the Windows Hello prompt. The helper verifies
and installs the certificate. Repository settings cannot override the
username. The command runs only when invoked.

The default workspace is `elide-dev`. Select a workspace per request with
`git keris renew --tenant GITHUB_ORG`. This selects a tenant authorization
policy for the short-lived SSH certificate. Device credentials remain
unchanged. The current Engineering helper only enables `elide-dev`.
