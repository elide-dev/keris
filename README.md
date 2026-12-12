# keris

Developer authentication for Elide Cloud: tokens signed with a developer's SSH key or with hardware-held device keys.

## Contents

- [`spec/index.bs`](spec/index.bs): the Elide Cloud token specification, version 1, as a [Bikeshed](https://speced.github.io/bikeshed/) document. It is published at <https://elide-dev.github.io/keris/>.
- [`spec/diagrams/`](spec/diagrams): the Mermaid sources of the diagrams the specification embeds.
- [`vectors/elide-cloud-token-vectors.json`](vectors/elide-cloud-token-vectors.json): test vectors for the Core and Extended levels.
- [`vectors/gen_vectors.py`](vectors/gen_vectors.py): the script that generates and self-verifies the vectors.
- [`crates/`](crates): the Rust implementation.
- [`fuzz/`](fuzz): libFuzzer targets and their seed inputs.

## Crates

| Crate | What it is |
| --- | --- |
| `keris_core` | Token types, JWS framing and limits shared by both sides. Rust library only; no I/O, no signing, no verification. |
| `keris_verifier` | The server side. Depends on `keris_core` only and contains no signing code. |
| `keris_minter` | The client side. Depends on `keris_core` only. |
| `keris_issuer` | Server-side issuance: accepting enrollments and exchanging sudo tokens for access tokens. Builds on `keris_verifier`. |
| `keris_cli` | The `keris` binary: `keris verify`, `keris mint` and `keris issue`. Native only. |

Every library crate builds for `wasm32-unknown-unknown`, the target of browsers and Cloudflare Workers, and CI keeps it so.

The crates are a skeleton: framing and token types exist, signing and verification do not yet.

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
- Miri covers the pure-Rust crates. It cannot run C or assembly, so cryptographic backends are tested natively.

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

Keys, claims and Ed25519 signatures are deterministic. ECDSA and ML-DSA signatures are randomized, so a rerun produces different signature bytes that still verify. The mTLS test certificate is ECDSA-signed, so its bytes and `x5t#S256` thumbprint change too. The committed file is the one the specification quotes.

The keys in the vectors are derived from fixed public seeds. They are test keys only and must never be trusted by a server.

The vectors were generated from the specification's rules, not by a reference implementation. There is no vector yet for the Full level (`epy`, token exchange).
