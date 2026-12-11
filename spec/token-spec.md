# Elide Cloud token specification

Dec 11, 2026 · Sam Gammon

## 1. Status, scope and conventions

This document specifies how Elide Cloud clients authenticate: a Core that stands alone, and optional profiles that add stronger or richer features.

- **Status:** Version 1, ready for a first implementation.
- **In scope:** developer machines authenticating to Elide Cloud services (build cache, private artifacts, admin API).
- **Out of scope:** server-to-server authentication, and CI or workload identity. CI is a separate specification, built on the CI platform's own OIDC tokens.

### Conventions

- The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as in BCP 14 (RFC 2119, RFC 8174).
- **Client:** Elide tooling running on a developer machine.
- **Server:** any Elide Cloud service that verifies tokens.
- **Gateway:** a verifying tier that holds no decryption keys.
- **Pin store:** the server-side record of enrolled device keys.
- **Tier:** what a single request proves about its caller.
- **Level:** what a deployment implements: Core, Extended or Full.
- **Profile:** an optional feature set that belongs to a level.

## 2. Design principles and rationale

Eleven principles drive every rule in this document.

- **No single-algorithm trust.** Every enrolled-tier client signature is a composite of a classical hardware key and a post-quantum key. A forger must break both.
  - Rationale: classical curves fall to a quantum attacker, and Rust ML-DSA implementations are young. Three advisories landed against one crate in early 2026.
- **The SSH key is identity at enrollment only.** In the enrolled tiers it proves a GitHub identity once, then steps aside. Only the stateless tiers sign tokens with it.
  - Rationale: OpenSSH post-quantum keys are still experimental. Daily signing must not wait on them.
- **Device keys are hardware-bound.** The classical half never leaves the Secure Enclave or TPM.
  - Rationale: a copied disk or dotfile must be useless.
- **One token format.** Every client token is a signed JWS. Confidential claims travel as one optional encrypted claim.
  - Rationale: gateways verify without holding decryption keys, and there is one verification path to get right.
- **No exchange for routine calls.** Clients mint their own short-lived tokens. Privileged operations use a separate single-use token, and an issuer only where the exchange profile is adopted.
- **Step-up uses a second key.** Privileged requests are signed by a key the hardware releases only on user presence.
- **Closed, fully specified algorithm sets.** No negotiation, no polymorphic identifiers, no fallbacks (RFC 9864, RFC 8725).
- **Quantum-safe confidentiality without ML-KEM in the token.** Encryption mixes a per-device symmetric secret into HPKE.
  - Rationale: 256-bit symmetric secrets resist quantum search, and this avoids depending on any one post-quantum KEM.

* **Four tiers, one floor per endpoint.** Weaker tiers exist for tools that cannot do more, and each endpoint states the weakest tier it accepts.
  - Rationale: build tools need a plain bearer header, while admin operations need hardware, user presence and single use. One level cannot serve both.
* **Standard slots only.** Credentials and proofs travel in registered HTTP fields and schemes. No vendor header is defined.
  - Rationale: vendor values belong in the extension points standards provide, such as `typ`, private claims and key identifiers.

- **Adopt in levels.** The Core is small and complete. Everything else is a profile that can be added later without changing a Core token.
  - Rationale: a first implementation should not have to build encryption, an issuer or key publication to be secure.

## 3. Tiers, levels and profiles

A request authenticates at one of four tiers, and a deployment implements one of three levels. Every token has its own `typ`, so none can be accepted as another.

![tier ladder · 4 tiers, 2 groups](diagrams/tier-ladder.png)

Read left to right: each tier keeps what the one before it has and adds the guarantee named in its box.

### Tiers

| Tier | Name | `Authorization` value | What ties the token to the caller | Level |
| --- | --- | --- | --- | --- |
| 1 | Stateless Bearer | `Bearer <SSH token>` | Nothing; replayable until it expires | Core |
| 2 | Stateless, bound | `DPoP <SSH token>`, or `Bearer <SSH token>` over mTLS | A DPoP proof, or the TLS client certificate | Extended |
| 3 | Enrolled | `Bearer <device token>` | A hardware-held composite signature; single use, or bound by mTLS | Core |
| 4 | Sudo | `Bearer <sudo token>`, or `Bearer <access token>` after an exchange | User presence, single use, tied to one request | Core; the exchange form is Full |

- Every endpoint MUST declare the lowest tier it accepts. The default MUST be tier 3.
- Tier 1 MUST be off unless enabled for a specific endpoint, and SHOULD be limited to read operations.
- Build-cache endpoints MUST require tier 3. CI reaches the cache through its own specification, not through tier 1.
- Among tiers 1 to 3, a higher tier satisfies a lower requirement.
- Privileged operations MUST require tier 4.
- Servers MUST choose the verification path from the `Authorization` scheme and the token's `typ` together, and MUST reject any mismatch.
- A token that carries `cnf` is bound. Servers MUST NOT accept it without verifying its binding.

### Levels and profiles

![adoption levels · 3 levels, 10 profiles](diagrams/adoption-levels.png)

A deployment starts at the Core and adds profiles one at a time. Each profile lists what it depends on.

| Level | Profile | Section | Depends on |
| --- | --- | --- | --- |
| Core | SSH token (tier 1) | 5 | Nothing |
| Core | Enrollment and device token (tier 3) | 4, 6 | Nothing |
| Core | Sudo token, direct form (tier 4) | 7 | Enrollment |
| Extended | DPoP binding (tier 2) | 10 | SSH token |
| Extended | mTLS binding | 11 | Any token |
| Extended | `ES384` composite variant | 8 | Enrollment |
| Full | Encrypted payload, `epy` | 12 | Enrollment, key publication |
| Full | Token exchange and access tokens | 13 | Sudo token, key publication |
| Full | Server key publication and DNS records | 14 | Nothing |

- An implementation MUST implement the whole Core.
- An implementation MAY implement any profile whose dependencies it also implements.
- A profile adds claims, headers or tokens. It MUST NOT change the meaning of a Core claim.
- A server MUST reject a token that carries `cnf` when it does not implement the matching binding profile.
- A server that does not implement the `epy` profile MUST ignore an `epy` claim.

### Tokens and proofs

| Token or proof | `typ` | Tier | Level | Signed by | Lifetime |
| --- | --- | --- | --- | --- | --- |
| SSH token | `vnd.elide.cloud#ssh+jwt` | 1, or 2 when bound | Core | SSH key | 10 minutes; 24 hours when bound by DPoP |
| Enrollment statement | `vnd.elide.cloud#enroll+jwt` | Setup for 3 | Core | SSH key, or the current device key for a renewal | 5 minutes, single use |
| Device token | `vnd.elide.cloud+jwt` | 3 | Core | Device key | 10 minutes; single use unless bound by mTLS |
| Sudo token | `vnd.elide.cloud#sudo+jwt` | 4 | Core | Sudo key, with user presence | 60 seconds, single use |
| DPoP proof | `dpop+jwt` | 2 | Extended | Delegated P-256 key | One request |
| Encrypted payload | `vnd.elide.cloud#epy+jwt` | 3 | Full | HPKE to the server | Same as the enclosing token |
| Access token | `at+jwt` | 4 | Full | Issuer | 60 seconds, single use |
| HTTP message signature | None; carried in headers | 4 | Full | Device key | One request |

### Transport

- Tokens MUST be sent only over TLS 1.3.
- Tokens MUST NOT be sent in TLS early data.
- Tokens MUST NOT appear in URLs, query strings or logs. The `#` in a `typ` value is never URL-safe unescaped.
- A Core request carries exactly one credential: `Authorization: Bearer <token>`.
- Profiles add only registered fields: `DPoP` (RFC 9449), `Signature-Input` and `Signature` (RFC 9421), and `Client-Cert` (RFC 9440). `Content-Digest` (RFC 9530) is used at the Core.
- This specification defines no header fields of its own.
- Authentication failures MUST be reported with `WWW-Authenticate`, using the challenged scheme's registered error codes.
- Servers and proxies MUST accept a single header value of at least 12 KB and at least 24 KB of request headers in total.
  - Rationale: ML-DSA-87 signatures are 4,627 bytes, so a device or sudo token is about 6.7 KB. Common defaults of 8 KB are too small.
- Servers MUST reject any single token larger than 12 KB before parsing it.

# Part I: Core

## 4. Keys and enrollment

Each enrolled machine holds two composite signing keys, bound to a GitHub identity by one SSH-signed statement.

### Keys

| Key | Made of | Protection | Identifier |
| --- | --- | --- | --- |
| Device key | P-256 ECDSA key plus ML-DSA-87 key | Hardware-held, no user prompt | `kid` prefixed `dk:` |
| Sudo key | P-256 ECDSA key plus ML-DSA-87 key | Hardware-held, user presence on every signature | `kid` prefixed `sk:` |
| SSH key | The developer's existing key | ssh-agent or FIDO token | SHA-256 fingerprint |

Profiles add further keys: the delegated key (section 10), the device secret (section 12) and server keys (section 14). The Core has no server keys.

### Key rules

- The P-256 half of each composite key MUST be generated inside the Secure Enclave or TPM and MUST be non-exportable.
- The post-quantum half MUST be ML-DSA-87. No other parameter set is permitted.
  - Rationale: it is the strongest parameter set, the Secure Enclave supports it natively, and on TPM machines the key is software-held, so no hardware limits the choice. The cost over ML-DSA-65 is about 1.8 KB per signature.
- The ML-DSA half MUST be hardware-held where the platform supports it (macOS 26 and later).
- Elsewhere, the ML-DSA seed MUST be sealed under the TPM storage hierarchy, unsealed only to sign, and zeroized after use.
- Where a TPM implements ML-DSA natively (TPM 2.0 library version 1.85), the client SHOULD create the ML-DSA key inside it.
- The sudo key's P-256 half MUST require user presence (biometric or PIN) for every signature.
- Software-only keys MUST NOT be enrolled.
- A `kid` MUST be the prefix followed by base64url(SHA-256(T1 || T2)), where T1 and T2 are the JWK thumbprints of the ECDSA and ML-DSA public keys (RFC 7638, RFC 9964).
- `ES256+ML-DSA-87` is the Core composite algorithm.
  - Rationale: P-256 is the only curve the Secure Enclave offers and the one every TPM 2.0 provides, so it is the classical half that works everywhere.

### Platform support

| Capability | macOS (Secure Enclave) | Windows (TPM 2.0) | Linux (TPM 2.0) |
| --- | --- | --- | --- |
| Hardware P-256 signing key | Native, through CryptoKit `SecureEnclave.P256` | Native, through the NCrypt Platform Crypto Provider | Native, through `tpm2-tss` |
| Hardware P-384 signing key | Not available | Only on chips that report the curve | Only on chips that report the curve |
| ML-DSA-87 key | Native on macOS 26 and later, through `SecureEnclave.MLDSA87` | Software key; seed sealed by the TPM | Software key; seed sealed by the TPM |
| User presence for the sudo key | Touch ID or account password, enforced by the Secure Enclave | Windows Hello PIN or biometric on the TPM key | TPM key authorization PIN |
| Device secret at rest | Keychain item bound to this device | Sealed by the TPM | Sealed by the TPM |
| Delegated key for tier 2 | Secure Enclave P-256 key | TPM P-256 key | TPM P-256 key |
| Hardware attestation | Not available to command-line tools | TPM key certification | TPM key certification |
| Minimum for enrollment | macOS 26 with a Secure Enclave | Windows 11, which requires TPM 2.0 | TPM 2.0 enabled, `tpm2-tss` installed, and user access to the TPM device |

- macOS is the only platform that holds both halves of the composite key in hardware today.
- On Windows and Linux the hardware guarantee comes from the P-256 half. The ML-DSA half is protected at rest by the TPM and is in memory only while signing.
- A machine below the minimum MUST NOT enroll. It can still use tiers 1 and 2.
- On Linux the sudo prompt is a TPM PIN. That is accepted as the user-presence check.
- The Secure Enclave key is created through CryptoKit and stored as an opaque blob, which needs no keychain entitlement and so works from a command-line binary.

### Enrollment flow

1. The client creates the device key and the sudo key.
2. The client builds the enrollment statement, which names both public keys.
3. The SSH key signs the statement.
4. The client signs a device token with the new device key.
5. The client posts the statement, with that device token as the request's credential.
6. The server verifies both, and confirms the SSH public key is registered to the GitHub account named in `sub`.
7. The server pins both public keys and returns the enrollment expiry.

![enrollment sequence · 5 parties, 6 messages](diagrams/enrollment-sequence.png)

The device token proves the client holds the new device key, using code every client already has. Enrollment needs no user prompt.

### Enrollment statement

```json
{ "typ": "vnd.elide.cloud#enroll+jwt", "alg": "SSHSIG-ED25519", "kid": "SHA256:cShdLmbyg+RldEVZza6N0dw+Qub2aaTy0eoS4QK/rc4" }
```

```json
{
  "sub": "github:171284",
  "preferred_username": "sgammon",
  "aud": "https://auth.elide.cloud/enroll",
  "iat": 1797019740,
  "exp": 1797020040,
  "jti": "b4759e534dac4d2cb5819e377439046a",
  "device": { "name": "sam-mbp", "platform": "macos", "hw": "secure-enclave" },
  "keys": {
    "dk": { "alg": "ES256+ML-DSA-87", "ec": { "kty": "EC", "crv": "P-256" }, "pq": { "kty": "AKP", "alg": "ML-DSA-87" } },
    "sk": { "alg": "ES256+ML-DSA-87", "ec": { "kty": "EC", "crv": "P-256" }, "pq": { "kty": "AKP", "alg": "ML-DSA-87" } }
  }
}
```

Public key coordinates are omitted above for length.

### Enrollment rules

- The statement MUST be a compact JWS signed by the SSH key, using the `alg` values of section 5.
- The signature MUST be an SSHSIG over the JWS signing input, with namespace `enroll@elide.cloud` and hash SHA-512.
  - Rationale: the namespace stops the signature from doubling as a git signature, an SSH login or an SSH token.
- The statement MUST expire within 300 seconds, and the server MUST accept each `jti` once.
- The request MUST carry `Authorization: Bearer <device token>`, signed by the device key the statement names, with `aud` set to the enrollment endpoint. The server verifies it against the key in the statement.
  - Rationale: this proves possession of the device key. The sudo key is not proven at enrollment; registering a sudo key the client cannot use gains nothing.
- `sub` MUST be `github:` followed by the numeric account ID.
  - Rationale: GitHub logins can be renamed and reused. Numeric IDs cannot.
- `preferred_username` MUST carry the GitHub login. The server MUST confirm that the login resolves to the ID in `sub`, and MUST reject the statement when it does not.
- The server MUST store the login beside the pin and SHOULD refresh it at each daily recheck.
- `preferred_username` is a display label. Servers MUST NOT make any authorization decision from it.
- The server MUST accept these SSH key types: `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`, and RSA of 3072 bits or more signed with `rsa-sha2-512`.
- The server MUST reject `ssh-dss`, `ssh-rsa` (SHA-1), and RSA keys under 3072 bits.
- The server MAY accept SSH certificates from a configured CA. It MUST then check the validity window and principals.
- An enrollment MUST expire within 90 days.
- A renewal before expiry MAY be signed by the current device key in place of the SSH key. Its header then carries the composite `alg` and the `dk:` key ID.
- After expiry, the client MUST enroll again with the SSH key.
- The server MUST recheck at least daily that the SSH key is still registered to the account, and MUST revoke the enrollment when it is not.
  - Rationale: without this, removing a developer from GitHub leaves their enrolled devices valid until expiry.
- At the same recheck the server MUST refresh the account's GitHub organization and team membership. That membership is the only source of roles; tokens never carry roles.
- `device.hw` is self-reported. A client MAY attach TPM key certification, and a server MAY require it by policy.

## 5. SSH token (tier 1)

An SSH token is a short-lived JWT signed directly by the developer's SSH key. The server checks it against the account's keys on GitHub and keeps no state.

- Rationale: a machine that cannot enroll, such as a remote host or dev container with a forwarded SSH agent, still needs a way to make low-risk calls.
- This tier is classical. It provides no quantum resistance.
- Build caching is not a tier 1 use. Cache endpoints require enrollment.

```json
{ "typ": "vnd.elide.cloud#ssh+jwt", "alg": "SSHSIG-ED25519", "kid": "SHA256:cShdLmbyg+RldEVZza6N0dw+Qub2aaTy0eoS4QK/rc4" }
```

```json
{
  "sub": "github:171284",
  "preferred_username": "sgammon",
  "aud": "https://api.elide.cloud",
  "iat": 1797019740,
  "exp": 1797020340,
  "jti": "f316e0cedf32cebf6aab4e2617d301aa"
}
```

| Claim | Requirement | Rule |
| --- | --- | --- |
| `sub` | MUST | `github:` followed by the numeric account ID |
| `preferred_username` | MUST | The GitHub login; the server MUST confirm it resolves to the ID in `sub` |
| `aud` | MUST | One string: the exact origin of the target service |
| `iat` | MUST | Time of minting |
| `exp` | MUST | Within 600 seconds of `iat` |
| `jti` | MUST | At least 128 bits from the OS CSPRNG |

| SSH key type | `alg` value |
| --- | --- |
| `ssh-ed25519` | `SSHSIG-ED25519` |
| `ecdsa-sha2-nistp256` | `SSHSIG-ECDSA-P256` |
| `ecdsa-sha2-nistp384` | `SSHSIG-ECDSA-P384` |
| `ecdsa-sha2-nistp521` | `SSHSIG-ECDSA-P521` |
| `sk-ssh-ed25519@openssh.com` | `SSHSIG-SK-ED25519` |
| `sk-ecdsa-sha2-nistp256@openssh.com` | `SSHSIG-SK-ECDSA-P256` |
| RSA, 3072 bits or more, `rsa-sha2-512` | `SSHSIG-RSA-SHA512` |

- The JWS signature MUST be the binary SSHSIG structure computed over the JWS signing input, with namespace `jwt@elide.cloud` and hash SHA-512.
- `kid` MUST be the SHA-256 fingerprint of the signing key in OpenSSH form.
- The key-type rules of section 4 apply unchanged, including the rejection of `ssh-dss`, `ssh-rsa` and short RSA keys.
- An SSH token MUST NOT be accepted for enrollment or for any tier 4 operation.
- A client MAY reuse an SSH token until it expires. Servers keep no `jti` record for this tier.
  - Rationale: this tier is the one that works with no server state at all.
- With a FIDO-backed SSH key, every token needs a touch.

### Verification

1. The scheme MUST be `Bearer` and `typ` MUST be `vnd.elide.cloud#ssh+jwt`.
2. `alg` MUST be on the SSH allowlist above.
3. Resolve `sub` to the GitHub account, confirm `preferred_username`, and fetch the account's SSH authentication keys.
4. `kid` MUST match one of those keys. Verify the SSHSIG signature, including its namespace.
5. `aud`, `iat` and `exp` MUST be valid, with at most 60 seconds of clock skew.
6. The token MUST NOT carry `cnf`, unless a binding profile is implemented and its checks pass.

- Servers MAY cache an account's keys for up to 5 minutes. That cache is the revocation delay for this tier.

## 6. Device token (tier 3)

A device token is a compact JWS with a readable payload and one composite signature from the hardware-held device key.

### Header

```json
{ "typ": "vnd.elide.cloud+jwt", "alg": "ES256+ML-DSA-87", "kid": "dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg" }
```

- `typ`, `alg` and `kid` MUST be present. No other header parameter is defined.
- `alg` MUST equal the algorithm recorded for that `kid` at enrollment.
- The header MUST NOT contain `jwk`, `jku`, `x5c`, `x5u` or `crit`. Servers MUST reject tokens that do.
  - Rationale: key material comes only from the pin store, never from the token.

### Claims

```json
{
  "sub": "github:171284",
  "aud": "https://cache.elide.cloud",
  "iat": 1797019740,
  "exp": 1797019800,
  "jti": "a8a8a9cc2cfc627e4e8f7ec94670e971"
}
```

| Claim | Requirement | Rule |
| --- | --- | --- |
| `sub` | MUST | Equal to the enrollment's `sub` |
| `preferred_username` | MAY | GitHub login, for display only; if present, MUST equal the login stored with the pin |
| `aud` | MUST | One string: the exact origin of the target service |
| `iat` | MUST | Time of minting |
| `exp` | MUST | No more than 600 seconds after `iat` |
| `jti` | MUST | At least 128 bits from the OS CSPRNG |

Profiles add two optional claims: `cnf` (section 11) and `epy` (section 12).

- Clients MUST NOT send `nbf`.
- Servers MUST ignore claims they do not recognize.
- A device token MUST be used for one request only. Gateways MUST record each `jti` until `exp` and MUST reject a repeat.
  - Rationale: only some clients can use mTLS. Without it, a captured token would be replayable for its whole lifetime.
- The `jti` record MUST be shared by the gateways of one region. Across regions it MAY be eventually consistent, or not shared at all.
  - Rationale: a strongly consistent global record is not worth its cost. The accepted exposure is a replay in another region before the record arrives, within the token's lifetime.
- Clients SHOULD set `exp` no more than 60 seconds after `iat` for single-use tokens, which keeps the record small and that exposure short.
- Exception: a device token bound to a TLS client certificate (section 11) MAY be reused until it expires, and needs no `jti` record.

### Signature

- The signature MUST be the ECDSA signature followed by the ML-DSA signature, concatenated with no separator.
  - For `ES256+ML-DSA-87` that is 64 bytes then 4,627 bytes.
  - Rationale: both parts are fixed-length, so no length prefix is needed.
- Both parts MUST be computed over the same JWS signing input.
- The ECDSA part MUST use the fixed-width R || S encoding of RFC 7518, not DER.
- The ML-DSA part MUST use pure ML-DSA with the context string set to the ASCII `typ` value.
  - Rationale: the context string separates token types at the signature level, in addition to the signed header.

### Verification

1. Reject a token longer than 12 KB.
2. Parse the header. `typ` MUST be `vnd.elide.cloud+jwt`.
3. `alg` MUST be on the allowlist. Forbidden header parameters MUST cause rejection.
4. Look up `kid` in the pin store. Reject if it is unknown, expired or revoked.
5. `alg` MUST equal the algorithm pinned for that `kid`.
6. Verify both signature parts using only the pinned public keys.
7. `sub` MUST equal the enrollment's `sub`.
8. `aud` MUST exactly equal this service's identifier.
9. `iat` and `exp` MUST be valid with at most 60 seconds of clock skew, and the lifetime MUST be within 600 seconds.
10. `jti` MUST be unused. Record it until `exp`. A certificate-bound token skips this step after its binding is verified.

## 7. Sudo token, direct form (tier 4)

A privileged request carries a sudo token: signed by the sudo key after a user-presence prompt, valid once, and tied to one exact request.

![sudo token binding · 4 claims, 4 checks](diagrams/sudo-token-binding.png)

```json
{ "typ": "vnd.elide.cloud#sudo+jwt", "alg": "ES256+ML-DSA-87", "kid": "sk:melX--GU1RhCBKqF7mIhFLBBI10YOzZvHWur4NmD_No" }
```

```json
{
  "sub": "github:171284",
  "aud": "https://admin.elide.cloud",
  "iat": 1797019740,
  "exp": 1797019800,
  "jti": "e78b7901d00e1d34529b4b6e74ce4f17",
  "htm": "POST",
  "htu": "https://admin.elide.cloud/v1/cache/purge",
  "content_digest": "sha-512=:fcSxdCGgB90A9t9CxcF5+qzjV1+/NppAd+xVFgRE921Pu9IBZhBreN6FLjoG5UrCbbzW3V//b+c9zJyVkqHrsA==:"
}
```

- The token MUST be signed by the sudo key, so `kid` MUST carry the `sk:` prefix. The header and signature rules of section 6 apply.
- `aud` MUST be the exact origin of the privileged service.
- `exp` MUST be no more than 60 seconds after `iat`.
- `htm` and `htu` MUST be the request's method and URI, as RFC 9449 defines them.
- A privileged request MUST NOT carry a query string. Its parameters go in the body.
  - Rationale: `htu` excludes the query, so anything placed there would not be covered by the approval.
- A request with a body MUST carry `Content-Digest` using `sha-512` (RFC 9530), and the token MUST carry `content_digest` equal to that header's value.
- `content_digest` is a private claim of this specification.
- A sudo token authorizes exactly one request. The server MUST record its `jti` until `exp` and MUST reject a second use.
- One approval covers one request. Batch approval is not supported.
- Clients MUST NOT cache or reuse a sudo token.
- The server MUST decide authorization from its own role data for `sub`. The token carries no roles and no scopes.

### Verification

1. The scheme MUST be `Bearer` and `typ` MUST be `vnd.elide.cloud#sudo+jwt`.
2. `kid` MUST be a pinned sudo key that is neither expired nor revoked, and `alg` MUST equal the algorithm pinned for it.
3. Both signature parts MUST verify against the pinned public keys.
4. `sub` MUST equal the enrollment's `sub`.
5. `aud`, `iat` and `exp` MUST be valid, with at most 60 seconds of clock skew.
6. `jti` MUST be unused. Record it until `exp`.
7. `htm` and `htu` MUST match the request, and the request MUST have no query string.
8. If the request has a body, recompute `Content-Digest` and compare it with the header and the claim.
9. The account's roles MUST permit the operation.

- A deployment that wants a central issuer can use the exchange form in section 13 instead. An endpoint MUST state which forms it accepts.

## 8. Cryptographic profile

The profile is a closed list: one required algorithm per job, and everything else forbidden.

### Algorithms

| Use | Algorithm | Level |
| --- | --- | --- |
| SSH tokens and enrollment statements | SSHSIG with SHA-512; one `alg` value per SSH key type (section 5) | Core |
| Device and sudo tokens | `ES256+ML-DSA-87` | Core |
| Request body digest | `sha-512` in `Content-Digest` (RFC 9530) | Core |
| Device and sudo tokens on TPMs that report P-384 | `ES384+ML-DSA-87` | Extended, optional |
| DPoP proofs | `ES256` | Extended |
| TLS client certificates | ECDSA P-256 | Extended |
| Access tokens | `ES384+ML-DSA-87` | Full |
| HTTP message signatures | The composite algorithm pinned for the device key | Full |
| `epy` | `HPKE-1` in PSK mode | Full |

- The composite names are private algorithm identifiers. They are fully specified, in the spirit of RFC 9864.
- A composite signature is valid only if both parts verify. Verifiers MUST check both and MUST NOT accept either alone.
- ML-DSA signing MUST be pure ML-DSA (FIPS 204). HashML-DSA MUST NOT be used.
- ML-DSA signing SHOULD use the hedged (randomized) mode.
- ECDSA verifiers MUST reject R or S values outside the valid range.
- Servers MUST reject `none`, all `HS*`, `RS*` and `PS*` algorithms, and the polymorphic `EdDSA`.
- RSA MUST NOT be used for device, sudo or server keys.
  - Rationale: TPM RSA is slow and adds 384 bytes or more per signature, for no coverage that P-256 lacks.

### Transport security

- All traffic MUST use TLS 1.3.
- A hybrid post-quantum key exchange (X25519MLKEM768) SHOULD be used.

### Key storage

- The ML-DSA seed, where software-held, MUST be sealed by the TPM storage hierarchy on the device that created it.
- At the Core, the pin store holds public keys only.

### Encoding and padding

- All base64url values MUST omit `=` padding (RFC 7515).
- No RSA padding scheme appears in any token.
- The one place RSA can appear is an SSH RSA key. That signature is RSASSA-PKCS1-v1\_5 with SHA-512 (`rsa-sha2-512`), because SSH defines no PSS variant.
- ECDSA signatures MUST be fixed-width R || S. DER encoding MUST be rejected.
- Compression MUST NOT be applied to any token or payload.

### Hashing and randomness

- Key thumbprints MUST use SHA-256.
- `jti` values and nonces MUST come from the operating system CSPRNG.

## 9. Failure handling

Every verifier runs its checks in order, rejects on the first failure, and fails the same way, so a caller learns nothing from a rejection.

- A failed check MUST return `401`, or `403` when the caller is authenticated but not permitted.
- Responses MUST NOT reveal which check failed.
- Verifiers SHOULD log the failing check, the `kid` and the `jti`, and MUST NOT log token contents.

# Part II: Extended profiles

## 10. DPoP binding profile (tier 2)

An SSH token that names a delegated key, presented with a fresh DPoP proof, cannot be replayed by anyone who lacks that key.

![tier 2 trust chain · 4 links](diagrams/tier-2-trust-chain.png)

Tier 1 is the same chain cut short: the SSH token names no key and is accepted as it stands, for 10 minutes.

### Bound SSH token

- The token MUST carry `cnf.jkt`, the SHA-256 JWK thumbprint (RFC 7638) of the delegated key.
- Its `exp` MAY be up to 86,400 seconds after `iat`.
- It MUST be presented with the `DPoP` scheme and a `DPoP` header. Servers MUST reject it under `Bearer`.
- A token without `cnf.jkt` MUST be rejected under the `DPoP` scheme.
- With a FIDO-backed SSH key this form needs one touch per day, where tier 1 needs one per token.

### Delegated key

- The client MUST generate a new P-256 key for each bound SSH token.
- The key SHOULD be hardware-held. It MAY be held in memory. It MUST NOT be written to disk unprotected.
- The key MUST NOT be a device key or a sudo key.
  - Rationale: even an in-memory key limits a stolen token to the lifetime of one process.

### DPoP proof

```json
{
  "typ": "dpop+jwt",
  "alg": "ES256",
  "jwk": {
    "kty": "EC",
    "crv": "P-256",
    "x": "hepf5jh-DT3pYvxbwMdsBypAY86EA3Drvkbf414cw90",
    "y": "fhxa2onOlLWlXSy1yHBBsY17-0yvig0AQgn1Gd-EgOA"
  }
}
```

```json
{
  "jti": "858273cc8f4fa3f8",
  "htm": "GET",
  "htu": "https://api.elide.cloud/v1/projects/elide-dev/elide",
  "iat": 1797019750,
  "ath": "HXxKdYbZZqoro0aMNm9UrqpdXfZs5ydUGZtPK7utsjk"
}
```

The thumbprint of this `jwk` is `s4EHiPy3sorcUBc8KQqDLgKEGjNWWcaHNguntrRUBq8`, which is the value the bound SSH token carries in `cnf.jkt`.

- The proof MUST conform to RFC 9449 section 4.2.
- `alg` MUST be `ES256`.
- A new proof MUST be made for every request, and `iat` MUST be within 60 seconds of the server's clock.
- `ath` MUST be present and MUST be the hash of the SSH token being presented.
- The server MAY require a nonce using the `DPoP-Nonce` header, as RFC 9449 section 8 describes.
- The `jwk` header is permitted here and nowhere else in this specification.
  - Rationale: in this tier the server has never seen the key, which is the case the `jwk` header was designed for. Trust still comes only from the SSH signature over `cnf.jkt`.

### Verification

1. Run steps 2 to 5 of section 5 on the SSH token.
2. Verify the DPoP proof as RFC 9449 section 4.3 requires.
3. The thumbprint of the proof's `jwk` MUST equal the token's `cnf.jkt`.

- Servers SHOULD keep a short `jti` record for DPoP proofs.
- Where server metadata is published (section 14), it MUST list `dpop_signing_alg_values_supported` as `["ES256"]`.

## 11. mTLS binding profile

A token bound to a TLS client certificate is accepted only on a connection authenticated with that certificate, following RFC 8705.

- Rationale: it closes the replay window with no per-request signing, and it works for tools that can present a client certificate but cannot do DPoP.

![mTLS binding · token, certificate, key, pin](diagrams/mtls-binding.png)

For an enrolled device the chain ends at the pinned key. For an unenrolled machine it ends at the certificate, which the SSH signature has vouched for.

### Binding

- The connection MUST use TLS 1.3, with the client certificate presented in the initial handshake.
- Post-handshake client authentication MUST NOT be used.
- A bound token MUST carry `cnf` with `x5t#S256`, the base64url SHA-256 hash of the DER-encoded certificate.
- The server MUST compare that hash with the certificate on the connection, and MUST reject the token when they differ or when no certificate was presented.
- Any token of this specification MAY be bound: SSH, device, sudo and access tokens.
- A token MUST NOT carry both `jkt` and `x5t#S256`. A token is bound one way.
- A bound SSH token counts as tier 2. It is sent with the `Bearer` scheme.
- A bound device token MAY be reused until it expires.

### Certificate

- The certificate MUST be self-signed, with an ECDSA P-256 key.
- Servers MUST NOT validate a certificate chain or any name in the certificate. Only its hash and public key matter.
- On an enrolled machine, the certificate's key MUST be the P-256 half of the device key.
- For a device or sudo token, the server MUST also check that the certificate's public key equals the pinned P-256 key.
  - Rationale: TLS 1.3 prefixes what the client signs with its own context string, so handshake signatures cannot be confused with token signatures. Reusing the hardware key keeps TLS hardware-bound without another key to enroll.
- On an unenrolled machine, the client MUST generate a new P-256 key for each bound SSH token. The key SHOULD be hardware-held.

### Deployment

- Servers MUST request a client certificate as optional, so that clients without this profile still connect.
- A TLS terminator in front of the service MUST accept self-signed client certificates and MUST forward the certificate in the `Client-Cert` header (RFC 9440).
- The terminator MUST remove any `Client-Cert` header sent by the client.
- The hop between terminator and service MUST be authenticated.
- Where server metadata is published (section 14), it MUST set `tls_client_certificate_bound_access_tokens` to `true`.

### Limits

- This binding is classical. It does not add to, or reduce, the quantum resistance of the token's own signature.

# Part III: Full profiles

## 12. Encrypted payload profile (`epy`)

Private claims travel as the `epy` claim: a compact JWE encrypted to the server with HPKE-1 in PSK mode, nested inside the signed token.

- Rationale: the outer signature covers the ciphertext, so a gateway verifies the whole token without a decryption key. Only the service that needs the private claims opens them.

![device token anatomy · 3 parts, nested epy](diagrams/device-token-anatomy.png)

The signature covers everything to its left, including the `epy` ciphertext, so verification never needs a decryption key.

### Layout

The value is a five-part compact JWE. With HPKE integrated encryption, two parts are empty:

```
BASE64URL(header) . BASE64URL(HPKE encapsulated key) . (empty) . BASE64URL(ciphertext) . (empty)
```

### Protected header

```json
{
  "typ": "vnd.elide.cloud#epy+jwt",
  "alg": "HPKE-1",
  "kid": "srv-enc-2026-12",
  "psk_id": "ZGV2LXBzay0wMQ",
  "sub": "github:171284",
  "jti": "a8a8a9cc2cfc627e4e8f7ec94670e971",
  "cnf": { "jkt": "dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg" }
}
```

| Parameter | Requirement | Rule |
| --- | --- | --- |
| `typ` | MUST | Exactly `vnd.elide.cloud#epy+jwt` |
| `alg` | MUST | Exactly `HPKE-1` (P-384, HKDF-SHA384, AES-256-GCM) |
| `kid` | MUST | A current server encryption key |
| `psk_id` | MUST | The device secret's identifier; selects HPKE PSK mode |
| `sub` | MUST | Equal to the outer token's `sub` |
| `jti` | MUST | Equal to the outer token's `jti` |
| `cnf.jkt` | MUST | Equal to the outer token's `kid` |

- `enc` MUST NOT be present. HPKE integrated encryption has no separate content cipher.
- `zip` MUST NOT be present.
  - Rationale: compression before encryption leaks plaintext through length.
- `psk_id` MUST be a random identifier. It MUST NOT be derived from the device secret.

### Plaintext

```json
{ "repo": "elide-dev/elide", "ref": "refs/heads/main", "env": "prod" }
```

The field names above are examples; the private claim set is defined per service.

- The plaintext MUST be a JSON object of private claims.
- It MUST NOT contain `sub`, `aud`, `iat`, `exp` or `jti`.
  - Rationale: lifetime and audience have one source of truth, the signed outer token.
- It SHOULD be padded with trailing ASCII spaces to a multiple of 64 bytes. Receivers MUST accept trailing whitespace.
  - Rationale: AES-GCM reveals plaintext length. Bucketing hides small differences.
- It MUST NOT exceed 1,024 bytes after padding.

### Binding and handling

- The decrypting service MUST reject the payload unless `sub`, `jti` and `cnf.jkt` match the outer token.
  - Rationale: without this, a captured `epy` could be embedded in another validly signed token.
- The `psk_id` MUST belong to the same enrollment as the outer token's `kid`.
- An `epy` value MUST NOT be accepted outside a verified outer token.
- Tokens without `epy` are valid. Gateways MUST NOT require it and MUST NOT attempt to decrypt it.

### Device secret

- A server that implements this profile MUST return a device secret and its `psk_id` in the enrollment response.
- The device secret MUST be 32 bytes from the server's CSPRNG and MUST be unique per enrollment.
- The client MUST seal it with the Secure Enclave or TPM. The pin store MUST envelope-encrypt it under a KMS or HSM key.
- Only the decrypting service MAY read device secrets. Gateways MUST NOT have access.
- The enrollment exchange MUST then run over TLS 1.3 with a hybrid post-quantum key exchange, and its response MUST be sent with `Cache-Control: no-store`.
  - Rationale: the response carries the secret, so a recorded classical session would expose it later.
- A renewal MUST rotate the device secret.
- A machine that enrolled before the server adopted this profile MUST renew its enrollment to obtain a device secret.

### Algorithms

| Use | Algorithm | Requirement |
| --- | --- | --- |
| `epy` | `HPKE-1`, integrated encryption, PSK mode | MUST; no alternative |
| HPKE KEM | DHKEM(P-384, HKDF-SHA384) | Fixed by `HPKE-1` |
| HPKE KDF | HKDF-SHA384 | Fixed by `HPKE-1` |
| HPKE AEAD | AES-256-GCM | Fixed by `HPKE-1` |
| Transport | TLS 1.3 | MUST |
| Transport key exchange | Hybrid post-quantum (X25519MLKEM768) | MUST for enrollment; SHOULD elsewhere |

- Servers MUST reject any `epy` whose `alg` is not `HPKE-1`.
- HPKE base mode (no `psk_id`) MUST NOT be used.
  - Rationale: the device secret is what makes `epy` resist a quantum attacker. P-384 alone does not.
- `dir`, `ECDH-ES`, RSA-OAEP, AES key wrap and PBES2 MUST NOT be used.
- Implementations MUST target draft-ietf-jose-hpke-encrypt revision 22 until it is published as an RFC.

### Verification

1. The outer token MUST already have passed every check in section 6.
2. `typ` and `alg` MUST match this section exactly.
3. `psk_id` MUST belong to the same enrollment as the outer `kid`.
4. `sub`, `jti` and `cnf.jkt` MUST match the outer token.
5. Decrypt with HPKE-1 in PSK mode. Any failure MUST reject the whole request.
6. Parse the plaintext as JSON, ignoring trailing whitespace. Reject if it contains a reserved claim.

## 13. Token exchange profile (tier 4)

A deployment that wants a central issuer can exchange a sudo token for a single-use access token, then sign the privileged request with the device key.

![sudo sequence · 4 parties, 6 messages](diagrams/sudo-sequence.png)

Step 1 is the only user prompt. The sudo key signs the exchange request, and the device key signs the privileged request itself.

### Sudo token for the exchange

The sudo token is as in section 7, with three differences: `aud` is the issuer's token endpoint, it carries `scope`, and it omits `htm`, `htu` and `content_digest`.

```json
{
  "sub": "github:171284",
  "aud": "https://auth.elide.cloud/token",
  "iat": 1797019740,
  "exp": 1797019800,
  "jti": "7c2e91aa04d54f1bb6e0c3d9a8f71e25",
  "scope": "admin:cache.purge"
}
```

- It MUST be signed by the sudo key, so `kid` MUST carry the `sk:` prefix.
- `aud` MUST be the issuer's token endpoint.
- `exp` MUST be no more than 60 seconds after `iat`.
- `scope` MUST be present and MUST list exactly the scopes being requested.
  - Rationale: the user-presence approval then covers a specific privilege, not a blank cheque.
- Clients MUST NOT cache or reuse a sudo token.

### Exchange

The exchange follows OAuth 2.0 Token Exchange (RFC 8693).

1. The client signs a sudo token. The hardware prompts for user presence.
2. The client sends `POST /token` with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token=<sudo token>`, `subject_token_type=urn:ietf:params:oauth:token-type:jwt`, and `scope`.
3. The issuer verifies the sudo token as in section 7, without the request-binding checks.
4. The issuer checks that the `jti` is unused and records it until `exp`.
5. The issuer checks policy: the account holds the role for every requested scope.
6. The issuer returns an access token bound to the enrollment's device key.

- The issuer MUST reject the request if the `scope` parameter differs from the sudo token's `scope` claim.
- The issuer MUST enforce single use of the sudo token's `jti`.
- The issuer MUST NOT issue a scope the policy does not grant, even in part.

### Access token

```json
{ "typ": "at+jwt", "alg": "ES384+ML-DSA-87", "kid": "srv-sig-2026-12" }
```

```json
{
  "iss": "https://auth.elide.cloud",
  "sub": "github:171284",
  "preferred_username": "sgammon",
  "aud": "https://admin.elide.cloud",
  "iat": 1797019745,
  "exp": 1797019805,
  "jti": "e91b5d7733a94c0c9a2f6b8e14d0c7aa",
  "scope": "admin:cache.purge",
  "cnf": { "jkt": "dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg" }
}
```

- It MUST follow the JWT access token profile (RFC 9068) and be signed with `ES384+ML-DSA-87`, in the composite encoding of section 6.
  - Rationale: a composite signature here removes the last place a single algorithm was trusted, for 96 extra bytes.
- `exp` MUST be no more than 60 seconds after `iat`.
- It MUST be single use (see below).
- `cnf.jkt` MUST be the `kid` of the device key from the same enrollment as the sudo key.
  - Rationale: binding to the device key, not the sudo key, lets the client sign the request without a second prompt.
- It SHOULD carry `preferred_username`, taken from the pin store, as a display label.
- The issuer MUST publish its signing keys as described in section 14.

### Using the access token

- An access token authorizes exactly one request. The resource server MUST record its `jti` until `exp` and MUST reject a second use.
  - Rationale: a privileged token that works once cannot be replayed or quietly reused. The cost is one exchange, and one user-presence approval, per privileged operation.
- The request MUST carry an HTTP message signature (RFC 9421) made with the device key named in `cnf.jkt`.
- The covered components MUST include `@method`, `@target-uri` and `authorization`, and MUST include `content-digest` when the request has a body.
- A request with a body MUST carry `Content-Digest` using `sha-512` (RFC 9530).
- The signature parameters MUST include `created`, `keyid` and `tag`.
  - `keyid` MUST equal the access token's `cnf.jkt`.
  - `tag` MUST be `vnd.elide.cloud`.
  - `created` MUST be within 60 seconds of the server's clock.
- The `alg` parameter MUST be omitted. The algorithm is the one pinned for the key.
  - Rationale: RFC 9421 lets the key determine the algorithm, so the composite signature needs no registry entry.
- The signature value MUST be the composite signature of section 6, computed over the RFC 9421 signature base.
- The ML-DSA part MUST use the context string `vnd.elide.cloud#httpsig`.
- A server MAY demand a nonce by answering `401` with an `Accept-Signature` header that names one. The client MUST then retry with that `nonce` parameter.
  - Rationale: a stolen access token is useless without the device's hardware key, and the signature ties it to one method, one URI and one body.

### Verification

1. `typ` MUST be `at+jwt` and `alg` MUST be `ES384+ML-DSA-87`.
2. Verify both signature parts against the issuer keys for `kid`, taken from a verified key set (section 14).
3. `iss`, `aud`, `iat` and `exp` MUST be valid, with at most 60 seconds of clock skew.
4. `jti` MUST be unused. Record it until `exp`.
5. Verify the HTTP message signature: `keyid` equals `cnf.jkt`, the key is pinned and not revoked, the covered components and `created` are valid, and both signature parts verify.
6. If the request has a body, recompute `Content-Digest` and compare.
7. The requested operation MUST be covered by `scope`.

## 14. Server key publication profile

Server public keys are published over HTTPS at a well-known location and signed by an offline root key that ships in the client. DNS is a published side channel that clients may check.

![server key trust chain · root, key set, 2 keys, 2 channels](diagrams/server-key-trust-chain.png)

The channel that delivers the key set does not need to be trusted, because the root signatures travel with it.

### Discovery

- The issuer MUST publish OAuth authorization server metadata (RFC 8414) at `https://auth.elide.cloud/.well-known/oauth-authorization-server`.
- The metadata MUST include `issuer`, `token_endpoint`, `jwks_uri`, `signed_jwks_uri`, and a `grant_types_supported` list containing the token-exchange grant.
- The metadata MUST include `enrollment_endpoint`, an Elide extension.
- `jwks_uri` SHOULD be `https://auth.elide.cloud/.well-known/jwks.json`.
- Clients and servers MUST discover every other location from the metadata and MUST NOT hard-code paths.
  - Rationale: `oauth-authorization-server` is a registered well-known name (RFC 8615). One fixed entry point keeps everything else movable.

### Key set

| Key | `kty` | `use` | `alg` |
| --- | --- | --- | --- |
| Access token signing, classical half | `EC` (P-384) | `sig` | `ES384+ML-DSA-87` |
| Access token signing, post-quantum half | `AKP` | `sig` | `ES384+ML-DSA-87` |
| `epy` encryption | `EC` (P-384) | `enc` | `HPKE-1` |

- The two halves of the signing key MUST share one `kid`.

* Every key MUST carry `kid`, `use` and `alg`.
* The key set MUST contain public keys only.
* A key MUST be used for exactly one purpose.

### Root of trust

- The document at `signed_jwks_uri` MUST be a JWS in General JSON Serialization whose payload is the key set plus `iat` and `exp`.
- It MUST carry two signatures from offline root keys: one `ES384` and one `ML-DSA-87`.
- The root public keys MUST ship inside the client and server binaries.
- Verifiers MUST check both signatures before using any server key, and MUST reject a set past its `exp`.
- `exp` MUST be no more than 7 days after `iat`.
  - Rationale: TLS certificates and DNSSEC are both classical. A root key baked into the binary keeps server keys trustworthy even if those fall, and two signatures keep the no-single-algorithm rule.
- A new root key MUST be introduced by a client release and MUST be cross-signed by the current roots.
- The plain `jwks_uri` document is for tooling and debugging. Elide clients and servers MUST NOT trust it alone.

### Rotation and caching

- Server signing and encryption keys MUST rotate at least every 90 days.
- A new key MUST be published at least 24 hours before first use.
- A retired key MUST stay published for at least 1 hour after its last use.
- Responses MUST set `Cache-Control: max-age` to 3,600 seconds or less.
- On an unknown `kid`, a verifier MAY refetch, but no more than once per 60 seconds.

### DNS records

| Record | Owner name | Content | Server | Client |
| --- | --- | --- | --- | --- |
| DNSSEC | The whole zone | Algorithm 13 (ECDSA P-256) or 15 (Ed25519) | MUST sign | Relied on as a side-channel signal |
| CERT (RFC 4398) | `_keys.auth.elide.cloud` | The complete signed key set | MUST publish | MAY cross-check |
| TLSA (RFC 6698) | `_443._tcp.<host>` for every service host | `3 1 2`: SHA-512 of the host's TLS public key | MUST publish | MAY check |
| CAA (RFC 8659) | Zone apex | The one permitted CA, bound to Elide's account (RFC 8657) | MUST publish | None |
| HTTPS (RFC 9460) | Every service host | ALPN list and Encrypted ClientHello configuration | SHOULD publish | MAY use |
| SSHFP (RFC 4255) | Hosts that serve SSH | Ed25519 host key, SHA-256 fingerprint | MUST publish for those hosts | MAY check |

- Rationale for the whole suite: Elide ships both the client and the server, so resolver and library support for a record type is not a constraint. Each record is chosen because it is the right one for its job.

**CERT: the key set in DNS**

- The CERT record MUST use certificate type 253 (URI private), with the algorithm and key tag fields set to zero.
- The certificate field MUST be the null-terminated URI `https://elide.cloud/spec/signed-jwks/v1`, followed by the exact bytes served at `signed_jwks_uri`.
- Clients MAY fetch the DNS copy and compare it with the HTTPS copy.
- A client that finds a difference MAY reject the key set or MAY continue and report it. The choice is client policy.
- A client that uses the DNS copy MUST verify its root signatures exactly as on the HTTPS copy.
- Clients MUST reject a key set, from either channel, whose `iat` is older than the last one they accepted.
  - Rationale: when checked, the DNS copy means an attacker must compromise the web host and the DNS zone at once to substitute keys. The root signatures remain the actual guarantee.
- The record is about 10 KB, so it MUST be queried over TCP, DNS over TLS or DNS over HTTPS.
- CERT is the standard record for application keys. TLSA cannot carry these keys, because it only describes TLS endpoints.

**TLSA: pinning TLS**

- Clients MAY check a host's TLS public key against its TLSA record.
- A client that finds a mismatch MAY refuse the connection or MAY continue and report it. The choice is client policy.
- A client that checks SHOULD validate DNSSEC locally. It MAY instead rely on a validating resolver.
- Service hosts MUST present a publicly trusted certificate, which is the baseline every client verifies.
- A new TLSA record MUST be published at least two TTLs before the TLS key changes.
  - Rationale: a checked TLSA record catches a mis-issued certificate. Leaving enforcement to the client avoids breaking on networks that strip DNSSEC records.

**The remaining records**

- CAA limits which authority can issue certificates for the zone at all, which protects the tools that do rely on public certificates.
- The HTTPS record lets clients hide the requested hostname with Encrypted ClientHello.
- SSHFP is defined only for SSH host keys. It MUST NOT be used for token or HPKE keys, which is a limit of the record type, not of support.

**Limits**

- DNS MUST NOT be the only trust anchor for any token key. The root keys in the binary remain the anchor.
  - Rationale: DNSSEC signatures are classical. For now they are accepted as a side-channel signal, not as a source of quantum resistance.
- The DNS provider MUST be able to serve CERT records of this size. Not every managed provider can.

# Part IV: Examples and reference

## 15. HTTP exchange examples

The Core and Extended examples below use real values: every token was generated with throwaway keys and its signature verified. The complete tokens are in [`vectors/elide-cloud-token-vectors.json`](../vectors/elide-cloud-token-vectors.json).

- The SSH token and the DPoP proof are shown whole. Tokens with an ML-DSA signature are about 6.6 KB, so their signature is cut in the middle with `...`; the header and payload are complete.
- Long values are wrapped here for reading. On the wire each header is one line.
- The vectors were generated from this document's rules, not by a reference implementation. A disagreement with an implementation is a question to resolve, not automatically a bug in the implementation.
- The Full-level example uses placeholder signatures and is not in the vector file.

The test SSH public key, registered to the example account:

```
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKxXuvaqi20rW9HmwEmb6urdOMxSPURBR3CEMdYGchYq test-vector@elide.cloud
```

### Core: tier 1, SSH token

A client on an unenrolled machine reads project metadata.

```http
GET /v1/projects/elide-dev/elide HTTP/1.1
Host: api.elide.cloud
Authorization: Bearer eyJ0eXAiOiJ2bmQuZWxpZGUuY2xvdWQjc3NoK2p3dCIsImFsZyI6IlNTSFNJRy1FRDI1NTE5Iiwia2lkIjoi
    U0hBMjU2OmNTaGRMbWJ5ZytSbGRFVlp6YTZOMGR3K1F1YjJhYVR5MGVvUzRRSy9yYzQifQ.eyJzdWIiOiJna
    XRodWI6MTcxMjg0IiwicHJlZmVycmVkX3VzZXJuYW1lIjoic2dhbW1vbiIsImF1ZCI6Imh0dHBzOi8vYXBpL
    mVsaWRlLmNsb3VkIiwiaWF0IjoxNzk3MDE5NzQwLCJleHAiOjE3OTcwMjAzNDAsImp0aSI6ImYzMTZlMGNlZ
    GYzMmNlYmY2YWFiNGUyNjE3ZDMwMWFhIn0.U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgrFe69
    qqLbStb0ebASZvq6t04zFI9REFHcIQx1gZyFioAAAAPand0QGVsaWRlLmNsb3VkAAAAAAAAAAZzaGE1MTIAA
    ABTAAAAC3NzaC1lZDI1NTE5AAAAQJGqZQHC5Um9J29ie3WkVEVLf_pnURzweFkQ0h4pJXv-EtBuLviS3KNkQ
    I0wXmUp78ifRmptiSMX_bxdgLODhQk
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{ "project": "elide-dev/elide", "visibility": "private" }
```

Every failed check, at every tier, returns the same generic challenge:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="invalid_token"
```

### Core: enrollment

The body is the SSH-signed statement, about 10.5 KB because it carries both ML-DSA public keys. The credential is a device token signed by the new device key.

```http
POST /enroll HTTP/1.1
Host: auth.elide.cloud
Content-Type: application/jwt
Authorization: Bearer eyJ0eXAiOiJ2bmQuZWxpZGUuY2xvdWQrand0IiwiYWxnIjoiRVMyNTYrTUwtRFNBLTg3Iiwia2lkIjoiZGs6
    QXFCalVmV21mZDQ4WFY3RmNXNWhURmhmMnBXOVVmN1U5TmY0MnFPVzVXZyJ9.eyJzdWIiOiJnaXRodWI6MTc
    xMjg0IiwiYXVkIjoiaHR0cHM6Ly9hdXRoLmVsaWRlLmNsb3VkL2Vucm9sbCIsImlhdCI6MTc5NzAxOTc0MCw
    iZXhwIjoxNzk3MDE5ODAwLCJqdGkiOiIzN2I2YTRlZWRhOThmZjQyNmY4YjgyMWVjMjg1YjExMCJ9.tv9Sq0
    6H-K2lQgrG_y4IoG-AGHDUC02BTlU5tXPN...AAAAADRQbJzA4PUY

eyJ0eXAiOiJ2bmQuZWxpZGUuY2xvdWQjZW5yb2xsK2p3dCIsImFsZyI6IlNTSFNJRy1FRDI1NTE5Iiwia2lk
    IjoiU0hBMjU2OmNTaGRMbWJ5ZytSbGRFVlp6YTZOMGR3K1F1YjJhYVR5MGVvUzRRSy9yYzQifQ.eyJzdWIiO
    iJnaXRodWI6MTcxMjg0IiwicHJlZmVycmVkX3VzZXJuYW1lIjoi...URi15cFdlOG9VLWtuIn19fX0.U1NIU
    0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkA...GJWi9y16Mhw1DXQ4
```

```http
HTTP/1.1 201 Created
Content-Type: application/json
Cache-Control: no-store

{
  "sub": "github:171284",
  "preferred_username": "sgammon",
  "dk": "dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg",
  "sk": "sk:melX--GU1RhCBKqF7mIhFLBBI10YOzZvHWur4NmD_No",
  "expires_at": 1804795740
}
```

A server that implements the `epy` profile adds `psk_id` and `psk` to this response.

### Core: tier 3, device token

```http
PUT /v1/cas/9f2c1e HTTP/1.1
Host: cache.elide.cloud
Content-Type: application/octet-stream
Content-Length: 48213
Authorization: Bearer eyJ0eXAiOiJ2bmQuZWxpZGUuY2xvdWQrand0IiwiYWxnIjoiRVMyNTYrTUwtRFNBLTg3Iiwia2lkIjoiZGs6
    QXFCalVmV21mZDQ4WFY3RmNXNWhURmhmMnBXOVVmN1U5TmY0MnFPVzVXZyJ9.eyJzdWIiOiJnaXRodWI6MTc
    xMjg0IiwiYXVkIjoiaHR0cHM6Ly9jYWNoZS5lbGlkZS5jbG91ZCIsImlhdCI6MTc5NzAxOTc0MCwiZXhwIjo
    xNzk3MDE5ODAwLCJqdGkiOiJhOGE4YTljYzJjZmM2MjdlNGU4ZjdlYzk0NjcwZTk3MSJ9.C23z9SFLtz-Ydq
    Bz3X9--2ZB97QKMVFg1XX3NS67...lAAAACBEYHyY1QUg
```

```http
HTTP/1.1 201 Created
```

Sending the same token again returns the generic `401`, because its `jti` has been recorded.

### Core: tier 4, sudo token

The client signs a sudo token, which prompts for user presence, and sends the one privileged request. The token's `content_digest` claim equals the `Content-Digest` header.

```http
POST /v1/cache/purge HTTP/1.1
Host: admin.elide.cloud
Content-Type: application/json
Content-Length: 44
Content-Digest: sha-512=:fcSxdCGgB90A9t9CxcF5+qzjV1+/NppAd+xVFgRE921Pu9IBZhBreN6FLjoG5UrCbbzW3V//b+c9zJyVkqHrsA==:
Authorization: Bearer eyJ0eXAiOiJ2bmQuZWxpZGUuY2xvdWQjc3Vkbytqd3QiLCJhbGciOiJFUzI1NitNTC1EU0EtODciLCJraWQi
    OiJzazptZWxYLS1HVTFSaENCS3FGN21JaEZMQkJJMTBZT3padkhXdXI0Tm1EX05vIn0.eyJzdWIiOiJnaXRo
    dWI6MTcxMjg0IiwiYXVkIjoiaHR0cHM6Ly9hZG1pbi5lbGlkZS5jbG91ZCIsImlhdCI6MTc5NzAxOTc0MCwi
    ZXhwIjoxNzk3MDE5ODAwLCJqdGkiOiJlNzhiNzkwMWQwMGUxZDM0NTI5YjRiNmU3NGNlNGYxNyIsImh0bSI6
    IlBPU1QiLCJodHUiOiJodHRwczovL2FkbWluLmVsaWRlLmNsb3VkL3YxL2NhY2hlL3B1cmdlIiwiY29udGVu
    dF9kaWdlc3QiOiJzaGEtNTEyPTpmY1N4ZENHZ0I5MEE5dDlDeGNGNStxempWMSsvTnBwQWQreFZGZ1JFOTIx
    UHU5SUJaaEJyZU42Rkxqb0c1VXJDYmJ6VzNWLy9iK2M5ekp5VmtxSHJzQT09OiJ9.ZP3pgUap2bjvo8Hsfc5
    XNKTVzOcqi_zFLIhoOgtJ...AAAAAAgsRGiIqMz0

{"project":"elide-dev/elide","prefix":"ci/"}
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{ "purged": 1284 }
```

### Extended: tier 2, DPoP

The SSH token names a delegated key in `cnf.jkt`, and the proof is signed by that key. Its `ath` is the hash of the token beside it.

```http
GET /v1/projects/elide-dev/elide HTTP/1.1
Host: api.elide.cloud
Authorization: DPoP eyJ0eXAiOiJ2bmQuZWxpZGUuY2xvdWQjc3NoK2p3dCIsImFsZyI6IlNTSFNJRy1FRDI1NTE5Iiwia2lkIjoi
    U0hBMjU2OmNTaGRMbWJ5ZytSbGRFVlp6YTZOMGR3K1F1YjJhYVR5MGVvUzRRSy9yYzQifQ.eyJzdWIiOiJna
    XRodWI6MTcxMjg0IiwicHJlZmVycmVkX3VzZXJuYW1lIjoic2dhbW1vbiIsImF1ZCI6Imh0dHBzOi8vYXBpL
    mVsaWRlLmNsb3VkIiwiaWF0IjoxNzk3MDE5NzQwLCJleHAiOjE3OTcxMDYxNDAsImp0aSI6IjQ5NDEwMzI4Z
    GQzMTg2OTliOGVlYjU5MDcwMDQyOTdhIiwiY25mIjp7ImprdCI6InM0RUhpUHkzc29yY1VCYzhLUXFETGdLR
    UdqTldXY2FITmd1bnRyUlVCcTgifX0.U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgrFe69qqLb
    Stb0ebASZvq6t04zFI9REFHcIQx1gZyFioAAAAPand0QGVsaWRlLmNsb3VkAAAAAAAAAAZzaGE1MTIAAABTA
    AAAC3NzaC1lZDI1NTE5AAAAQPxbsjTj0ZA8smNLQVqfQIZkzsA9rl_iZwGNkYntVqPTRAUkw8HXueUO46A2_
    zuSVeguHuHE3wjqPOJq-S3R0g4
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwiY3J2IjoiUC0yNTYi
    LCJ4IjoiaGVwZjVqaC1EVDNwWXZ4YndNZHNCeXBBWTg2RUEzRHJ2a2JmNDE0Y3c5MCIsInkiOiJmaHhhMm9u
    T2xMV2xYU3kxeUhCQnNZMTctMHl2aWcwQVFnbjFHZC1FZ09BIn19.eyJqdGkiOiI4NTgyNzNjYzhmNGZhM2Y
    4IiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cHM6Ly9hcGkuZWxpZGUuY2xvdWQvdjEvcHJvamVjdHMvZWxpZGU
    tZGV2L2VsaWRlIiwiaWF0IjoxNzk3MDE5NzUwLCJhdGgiOiJIWHhLZFliWlpxb3JvMGFNTm05VXJxcGRYZlp
    zNXlkVUdadFBLN3V0c2prIn0.XZxUu4LAdthE5MmUVEoI7FiHA3smsS7s_57KjHO6kYANUBUghcrexqLS5cn
    PEmV4Ufv2tIn5irC0FAyBvyW97Q
```

A server that wants a fresh nonce answers first with a challenge. The client repeats the request with a `nonce` claim in a new proof.

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: DPoP error="use_dpop_nonce", algs="ES256"
DPoP-Nonce: eyJ7S_zG.eyJH0-Z.HX4w-7v
```

### Extended: mTLS binding

The client connects over TLS 1.3 with a self-signed certificate for the device key's P-256 half. The device token carries that certificate's hash, so it can be reused for its 10-minute lifetime:

```json
{
  "sub": "github:171284",
  "aud": "https://cache.elide.cloud",
  "iat": 1797019740,
  "exp": 1797020340,
  "jti": "e52bda7cadb55b3f4af898d09738f0fe",
  "cnf": { "x5t#S256": "SWUfF2F-tjzRC20k5rDRoD3RPZVWCUPgJRw2OBQ56zs" }
}
```

This is the request as the service sees it. The `Client-Cert` header was added by the TLS terminator, not by the client.

```http
GET /v1/cas/9f2c1e HTTP/1.1
Host: cache.elide.cloud
Authorization: Bearer eyJ0eXAiOiJ2bmQuZWxpZGUuY2xvdWQrand0IiwiYWxnIjoiRVMyNTYrTUwtRFNBLTg3Iiwia2lkIjoiZGs6
    QXFCalVmV21mZDQ4WFY3RmNXNWhURmhmMnBXOVVmN1U5TmY0MnFPVzVXZyJ9.eyJzdWIiOiJnaXRodWI6MTc
    xMjg0IiwiYXVkIjoiaHR0cHM6Ly9jYWNoZS5lbGlkZS5jbG91ZCIsImlhdCI6MTc5NzAxOTc0MCwiZXhwIjo
    xNzk3MDIwMzQwLCJqdGkiOiJlNTJiZGE3Y2FkYjU1YjNmNGFmODk4ZDA5NzM4ZjBmZSIsImNuZiI6eyJ4NXQ
    jUzI1NiI6IlNXVWZGMkYtdGp6UkMyMGs1ckRSb0QzUlBaVldDVVBnSlJ3Mk9CUTU2enMifX0.weEiP3D0RTb
    RcsjEY77xhPlv_Gc5Qmj7vJfHfsmf...AAAAADRYaKS42PEQ
Client-Cert: :MIIBXjCCAQWgAwIBAgIBATAKBggqhkjOPQQDAjA5MTcwNQYDVQQDDC5kazpBcUJqVWZXbWZkNDhYVjdGY1c
    1aFRGaGYycFc5VWY3VTlOZjQycU9XNVdnMB4XDTI2MTIxMTAwMDAwMFoXDTI3MDMxMTAwMDAwMFowOTE3MDU
    GA1UEAwwuZGs6QXFCalVmV21mZDQ4WFY3RmNXNWhURmhmMnBXOVVmN1U5TmY0MnFPVzVXZzBZMBMGByqGSM4
    9AgEGCCqGSM49AwEHA0IABC03jzsC1AgBKsDixVpAojdWyUdm9evw3W0jzUJxbIH/u0oUBZ5jKQr+iQ318fi
    dny58VBDMUILOh9wWdcPhj+cwCgYIKoZIzj0EAwIDRwAwRAIhALWg6rQaFb64MJpCzDtzb1MvEa9E7aXtHxA
    PoHnqKjhPAh9YnczL7IpkT48Hv1ZRH4SPyzXSof3sMy10VaVns3Xh:
```

### Full: tier 4 with token exchange

Step 1. The client exchanges a sudo token for an access token.

```http
POST /token HTTP/1.1
Host: auth.elide.cloud
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange
&subject_token=eyJ0eXAiOiJ2bmQuZWxpZGUuY2xvdWQjc3Vkbytqd3QiLCJhbGciOiJFUzI1NitNTC1EU0EtODciLCJraWQiOiJzazo...
&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt
&scope=admin%3Acache.purge
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store

{
  "access_token": "eyJ0eXAiOiJhdCtqd3QiLCJhbGciOiJFUzM4NCtNTC1EU0EtODciLCJraWQiOiJzcnYtc2lnLTIwMjYtMTIifQ...",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 60,
  "scope": "admin:cache.purge"
}
```

Step 2. The client makes the one privileged request, signed with the device key.

```http
POST /v1/cache/purge HTTP/1.1
Host: admin.elide.cloud
Authorization: Bearer eyJ0eXAiOiJhdCtqd3QiLCJhbGciOiJFUzM4NCtNTC1EU0EtODciLCJraWQiOiJzcnYtc2lnLTIwMjYtMTIifQ...
Content-Type: application/json
Content-Length: 44
Content-Digest: sha-512=:fcSxdCGgB90A9t9CxcF5+qzjV1+/NppAd+xVFgRE921Pu9IBZhBreN6FLjoG5UrCbbzW3V//b+c9zJyVkqHrsA==:
Signature-Input: sig1=("@method" "@target-uri" "authorization" "content-digest");
    created=1797019750;keyid="dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg";tag="vnd.elide.cloud"
Signature: sig1=:k7Jq2c...3wA=:

{"project":"elide-dev/elide","prefix":"ci/"}
```

The signature base the client signs, per RFC 9421:

```
"@method": POST
"@target-uri": https://admin.elide.cloud/v1/cache/purge
"authorization": Bearer eyJ0eXAiOiJhdCtqd3QiLCJhbGciOiJFUzM4NCtNTC1EU0EtODciLCJraWQiOiJzcnYtc2lnLTIwMjYtMTIifQ...
"content-digest": sha-512=:fcSxdCGgB90A9t9CxcF5+qzjV1+/NppAd+xVFgRE921Pu9IBZhBreN6FLjoG5UrCbbzW3V//b+c9zJyVkqHrsA==:
"@signature-params": ("@method" "@target-uri" "authorization" "content-digest");created=1797019750;keyid="dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg";tag="vnd.elide.cloud"
```

## 16. Security considerations and known limits

These are the limits the design accepts, each with what bounds it.

**Core**

- **Tier 1 is classical and replayable.** Its only trust anchor is the SSH key on GitHub, and a captured token works against the same `aud` for up to 10 minutes. This is why tier 1 is off by default, meant for reads, and never used for build caching.
- **Stateless revocation lags by the key cache.** Removing an SSH key from GitHub stops tier 1 and 2 tokens within 5 minutes.
- **Enrollment is only as strong as the SSH key.** The SSH signature is classical. Enrolled tokens stay safe against a later quantum attacker only if the device was enrolled before SSH keys became forgeable.
- **Single-use device tokens cost one signature per request.** Each request needs a fresh token of about 6.6 KB and a hardware signature. This cost is accepted; clients that need less use the mTLS profile, which lifts the single-use rule.
- **Single use holds within a region.** The `jti` record is not guaranteed across regions, so a captured token could be replayed once in another region before it expires. Short lifetimes bound this.
- **One approval per privileged operation.** Every tier 4 request needs its own user-presence prompt.
- **The ML-DSA seed is in process memory while signing on TPM machines.** The hardware P-256 half covers this against today's attackers. macOS 26 and later hold both halves in hardware.
- **User presence is enforced, not attested.** The server trusts that the sudo key was created with a presence requirement. On Linux the prompt is a TPM PIN, which is accepted.
- **Enrolled offboarding lags by up to a day.** Removing a GitHub SSH key, or a role, takes effect at the next recheck.
- **Tokens are large.** Proxies with 8 KB header limits will reject device and sudo tokens unless reconfigured.

**Extended**

- **Both bindings are classical.** DPoP and mTLS use P-256. They stop replay by today's attackers and add no quantum resistance.
- **mTLS depends on the proxy path.** A terminator that cannot request optional self-signed client certificates, or cannot forward them, disables the profile for the services behind it.

**Full**

- **One ML-KEM dependency.** The device secret is delivered over TLS, whose post-quantum strength today comes from an ML-KEM hybrid. It is a hybrid, so it is never weaker than X25519, and the dependency is accepted.
- **PSK-mode quantum resistance is expected, not proven.** The HPKE specification treats it as a design property without a formal proof.
- **With `epy`, the pin store holds secrets.** A breach exposes `epy` confidentiality for affected devices. It does not allow token forgery, since signing keys never leave the devices.
- **Some identifiers are private or not yet final.** The composite and `SSHSIG-*` algorithm names are private, and HPKE for JWE is in the RFC Editor queue.

## 17. Decisions and open questions

Eleven questions are decided; one is open.

### Decisions

| Question | Decision |
| --- | --- |
| Composite signature on access tokens | Yes. Access tokens use `ES384+ML-DSA-87`. |
| Batch approval at tier 4 | Not supported. One approval covers one request. |
| Transparency log for key sets | Deferred until third parties verify Elide's keys. |
| Enrollment lifetime | 90 days, with renewal signed by the device key. |
| TPM attestation at enrollment | Optional. `device.hw` is self-reported; servers may require certification by policy. |
| Organization and team membership | Server-side only, refreshed from GitHub at the daily recheck. Tokens never carry roles. |
| `jti` record for device tokens | Mandatory. Device tokens are single use unless bound by mTLS. |
| Consistency of the `jti` record | Shared within a region. No guarantee across regions; eventual consistency is acceptable. |
| User presence on Linux | A TPM PIN is enough for the sudo key. |
| Build caching | Requires enrollment (tier 3). The per-request signature cost is accepted, with mTLS binding as the lighter path. |
| CI and workloads | A separate specification, using the CI platform's OIDC tokens. |

### Open question

- [ ] Which load balancers and proxies on the request path can request optional self-signed client certificates and forward them? The mTLS profile depends on the answer.

## 18. Implementation notes (non-normative)

The JOSE surface here is small enough to hand-roll; the cryptography comes from a few Rust crates and platform APIs.

| Job | Candidate | Check before committing |
| --- | --- | --- |
| SSH keys, certificates, SSHSIG | `ssh-key` (RustCrypto) | FIDO `sk-` key verification coverage |
| SSH agent | `ssh-agent-client-rs` or `ssh-agent-lib` | Windows named-pipe support |
| ML-DSA and ECDSA | `aws-lc-rs` | Whether ML-DSA is still behind the `unstable` feature |
| HPKE | `hpke` crate | P-384, AES-256-GCM and PSK mode together; compatibility with the revised HPKE spec |
| TPM | `tss-esapi` (Linux), NCrypt Platform Crypto Provider (Windows) | P-384 availability per chip |
| Secure Enclave | CryptoKit through a small Swift shim | ML-DSA access-control options for the sudo key |
| JWS and JWE framing | `serde` plus a base64url crate | None; about 200 lines |

- CryptoKit returns an opaque key blob that only the issuing Secure Enclave can use. Storing that blob avoids the keychain entitlements a bare CLI binary cannot claim.
- The pure-Rust `ml-dsa` crate is unaudited and had three advisories in early 2026. Prefer `aws-lc-rs` for verification on the server.
- Mainstream JOSE crates have closed algorithm sets and cannot express the composite `alg` values. Do not build on them.
- Test vectors SHOULD be generated once and shared between the client and server implementations.

* DNS lookups need a resolver library that validates DNSSEC locally and can query CERT, TLSA and HTTPS records over TCP or DNS over HTTPS. `hickory-resolver` is the candidate; check its DNSSEC validation and large-record handling before committing.

- Tier 2 proofs are standard DPoP, so the server can verify them with an existing DPoP library. Only the SSH token's signature needs Elide code.
- The RFC 9421 signature base is simple to build by hand. Share its test vectors between client and server, since a one-byte difference fails verification.

* For the mTLS profile, the TLS stack must let the handshake signature come from the Secure Enclave or TPM. `rustls` supports a custom signing key; check it against the hardware signing APIs on each platform.
* The `jti` record needs only set-if-absent with an expiry. Any shared key-value store with that operation is enough.
* Build order: Core first, then mTLS binding, since it removes the per-request signing cost for clients that can use it.

- The vector file `elide-cloud-token-vectors.json` holds every Core and Extended example token in full, with the public keys needed to verify them. Use it as the first interoperability test for a new implementation.

## 19. References

- [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174): requirement key words
- [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515): JSON Web Signature
- [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516): JSON Web Encryption
- [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518): JSON Web Algorithms
- [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519): JSON Web Token
- [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638): JWK Thumbprint
- [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693): OAuth 2.0 Token Exchange
- [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725): JWT Best Current Practices
- [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068): JWT Profile for OAuth 2.0 Access Tokens
- [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180): Hybrid Public Key Encryption
- [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449): Demonstrating Proof of Possession (DPoP)
- [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html): Fully-Specified Algorithms for JOSE and COSE
- [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/): ML-DSA for JOSE and COSE
- [draft-ietf-jose-hpke-encrypt-22](https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-encrypt/): Use of HPKE with JWE (RFC Editor queue)
- [draft-ietf-sshm-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/): Post-Quantum Composite Signatures in SSH
- [draft-prabel-jose-pq-composite-sigs](https://datatracker.ietf.org/doc/draft-prabel-jose-pq-composite-sigs/): composite signatures for JOSE
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final): Module-Lattice-Based Digital Signature Standard
- [PROTOCOL.sshsig](https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.sshsig?annotate=HEAD): OpenSSH signature format
- [IANA JWT claims registry](https://www.iana.org/assignments/jwt/jwt.xhtml) and [IANA JOSE registry](https://www.iana.org/assignments/jose/jose.xhtml): checked 2026-12-11; `epy` is unregistered in both
- [Apple: Protecting keys with the Secure Enclave](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave)
- [TCG: TPM 2.0 v1.85 post-quantum announcement](https://trustedcomputinggroup.org/?p=123344)

* [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414): OAuth 2.0 Authorization Server Metadata
* [RFC 8615](https://www.rfc-editor.org/rfc/rfc8615): Well-Known URIs
* [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698): DANE TLSA
* [RFC 4255](https://www.rfc-editor.org/rfc/rfc4255): SSHFP records
* [RFC 4398](https://www.rfc-editor.org/rfc/rfc4398): CERT records

- [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659) and [RFC 8657](https://www.rfc-editor.org/rfc/rfc8657): CAA records and account binding
- [RFC 9460](https://www.rfc-editor.org/rfc/rfc9460): SVCB and HTTPS records

* [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421): HTTP Message Signatures
* [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530): Digest Fields (`Content-Digest`)
* [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110): HTTP Semantics (`Authorization`, `WWW-Authenticate`)
* [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750): Bearer Token Usage
* [RFC 7800](https://www.rfc-editor.org/rfc/rfc7800): Proof-of-Possession Key Semantics (`cnf`)

- [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705): OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens
- [RFC 9440](https://www.rfc-editor.org/rfc/rfc9440): Client-Cert HTTP Header Field
