# keris

Developer authentication for Elide Cloud: tokens signed with a developer's SSH key or with hardware-held device keys.

## Contents

- [`spec/token-spec.md`](spec/token-spec.md): the Elide Cloud token specification, version 1.
- [`spec/diagrams/`](spec/diagrams): the diagrams the specification embeds.
- [`vectors/elide-cloud-token-vectors.json`](vectors/elide-cloud-token-vectors.json): test vectors for the Core and Extended levels.
- [`vectors/gen_vectors.py`](vectors/gen_vectors.py): the script that generates and self-verifies the vectors.

## Test vectors

```
pip install 'cryptography>=50'
cd vectors && python3 gen_vectors.py
```

Keys, claims and Ed25519 signatures are deterministic. ECDSA and ML-DSA signatures are randomized, so a rerun produces different signature bytes that still verify. The mTLS test certificate is ECDSA-signed, so its bytes and `x5t#S256` thumbprint change too. The committed file is the one the specification quotes.

The keys in the vectors are derived from fixed public seeds. They are test keys only and must never be trusted by a server.

The vectors were generated from the specification's rules, not by a reference implementation. There is no vector yet for the Full level (`epy`, token exchange).
