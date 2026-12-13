import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const dir = resolve(process.argv[2]);
const { default: init, classifyToken, verifySshBearer } = await import(pathToFileURL(resolve(dir, 'keris.js')));
await init({ module_or_path: await readFile(resolve(dir, 'keris_bg.wasm')) });

const vectors = JSON.parse(await readFile(new URL('../vectors/elide-cloud-token-vectors.json', import.meta.url)));
const { token, payload, header } = vectors.tier1_ssh_token;
assert.equal(classifyToken('Bearer', token), header.typ);
const verify = (audience) => verifySshBearer(token, audience, BigInt(payload.iat), payload.sub,
  payload.preferred_username, [vectors.ssh_public_key]);
assert.equal(verify(payload.aud), payload.sub);
assert.throws(() => verify('https://wrong.example'));
