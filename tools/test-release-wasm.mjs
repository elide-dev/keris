import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const dir = resolve(process.argv[2]);
const { default: init, classifyToken, verifySshBearer, verifyDeviceMtls } = await import(pathToFileURL(resolve(dir, 'keris.js')));
await init({ module_or_path: await readFile(resolve(dir, 'keris_bg.wasm')) });

const vectors = JSON.parse(await readFile(new URL('../vectors/elide-cloud-token-vectors.json', import.meta.url)));
const { token, payload, header } = vectors.tier1_ssh_token;
assert.equal(classifyToken('Bearer', token), header.typ);
const verify = (audience) => verifySshBearer(token, audience, BigInt(payload.iat), payload.sub,
  payload.preferred_username, [vectors.ssh_public_key]);
assert.equal(verify(payload.aud), payload.sub);
assert.throws(() => verify('https://wrong.example'));

const bound = vectors.mtls.bound_device_token;
const { ec, pq } = vectors.device_key;
const device = (platform, certificate, value = bound.token) => verifyDeviceMtls(
  value, bound.payload.aud, BigInt(bound.payload.iat), bound.payload.sub,
  JSON.stringify({ alg: 'ES256+ML-DSA-87', ec, pq }), BigInt(bound.payload.exp), platform, certificate,
);
const peer = Buffer.from(vectors.mtls.certificate_der_base64, 'base64');
assert.equal(device('apple-secure-enclave', peer), bound.payload.sub);
for (const platform of ['piv', 'tpm2', 'unknown']) assert.throws(() => device(platform, peer));
assert.throws(() => device('apple-secure-enclave', peer.subarray(1)));
assert.throws(() => device('apple-secure-enclave', peer, vectors.tier3_device_token.token));
