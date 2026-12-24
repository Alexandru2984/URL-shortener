'use strict';
// Finds digits such that SHA-256(challenge + ":" + digits) starts with enough zero bits.
const K = new Int32Array(64);
const INITIAL = new Int32Array(8);
(() => {
  const fraction = (x) => ((x - Math.floor(x)) * 4294967296) | 0;
  let found = 0;
  for (let n = 2; found < 64; n++) {
    let prime = true;
    for (let d = 2; d * d <= n; d++) if (n % d === 0) { prime = false; break; }
    if (!prime) continue;
    if (found < 8) INITIAL[found] = fraction(Math.sqrt(n));
    K[found++] = fraction(Math.cbrt(n));
  }
})();
const W = new Int32Array(64);
function compress(state, block, offset, out) {
  for (let i = 0; i < 16; i++, offset += 4) W[i] = (block[offset] << 24) | (block[offset + 1] << 16) | (block[offset + 2] << 8) | block[offset + 3];
  for (let i = 16; i < 64; i++) {
    const x = W[i - 15], y = W[i - 2];
    W[i] = (W[i - 16] + ((x >>> 7 | x << 25) ^ (x >>> 18 | x << 14) ^ (x >>> 3)) + W[i - 7] + ((y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ (y >>> 10))) | 0;
  }
  let a = state[0], b = state[1], c = state[2], d = state[3], e = state[4], f = state[5], g = state[6], h = state[7];
  for (let i = 0; i < 64; i++) {
    const t1 = (h + ((e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7)) + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
    const t2 = (((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  out[0] = (state[0] + a) | 0; out[1] = (state[1] + b) | 0; out[2] = (state[2] + c) | 0; out[3] = (state[3] + d) | 0;
  out[4] = (state[4] + e) | 0; out[5] = (state[5] + f) | 0; out[6] = (state[6] + g) | 0; out[7] = (state[7] + h) | 0;
}
self.onmessage = (event) => {
  let prefix = event.data.challenge + ':';
  let lead = '';
  // Digits that complete a block let the fixed part be hashed only once.
  while ((prefix.length + lead.length) % 64 !== 0 && lead.length < 6) lead += '1';
  if ((prefix.length + lead.length) % 64 !== 0) lead = '';
  prefix += lead;
  const bytes = new TextEncoder().encode(prefix);
  const whole = bytes.length - (bytes.length % 64);
  const mid = Int32Array.from(INITIAL);
  for (let i = 0; i < whole; i += 64) compress(mid, bytes, i, mid);
  const rest = bytes.subarray(whole);
  const block = new Uint8Array(128);
  const out = new Int32Array(8);
  const bits = event.data.bits;
  for (let n = 0; ; n++) {
    const digits = String(n);
    const used = rest.length + digits.length;
    const size = used + 9 > 64 ? 128 : 64;
    block.fill(0);
    block.set(rest);
    for (let i = 0; i < digits.length; i++) block[rest.length + i] = digits.charCodeAt(i);
    block[used] = 0x80;
    const total = (whole + used) * 8;
    block[size - 4] = total >>> 24; block[size - 3] = total >>> 16; block[size - 2] = total >>> 8; block[size - 1] = total;
    compress(mid, block, 0, out);
    if (size === 128) compress(out, block, 64, out);
    if (Math.clz32(out[0]) >= bits) { self.postMessage(lead + digits); return; }
  }
};
