// Checks the browser proof-of-work worker against the reference SHA-256 of Node.js.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../web/js/pow-worker.js', import.meta.url), 'utf8');
for (const length of [1, 30, 54, 55, 60, 63, 64, 100, 119]) {
  const challenge = randomBytes(60).toString('hex').slice(0, length);
  let solution = '';
  const self = { postMessage: (value) => { solution = value; } };
  vm.runInNewContext(source, { self, TextEncoder });
  self.onmessage({ data: { challenge, bits: 10 } });
  assert.match(solution, /^\d{1,20}$/);
  const digest = createHash('sha256').update(`${challenge}:${solution}`).digest();
  assert.ok(Math.clz32(digest.readUInt32BE(0)) >= 10, `challenge of ${length} characters`);
}
console.log('pow_worker: ok');
