// Synchronous SHA-256 (FIPS 180-4) in plain JavaScript, for code that must run unchanged in
// Node and in a browser (js/v5-codec.mjs). Web Crypto's digest() is asynchronous, which does
// not fit a codec; this file has no imports. tests/v5-codec.test.mjs checks it against
// node:crypto on many lengths. Not constant-time (it hashes public data only).

const K = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

function compress(H, W, block, at) {
  for (let i = 0; i < 16; i++, at += 4)
    W[i] = (block[at] << 24) | (block[at + 1] << 16) | (block[at + 2] << 8) | block[at + 3];
  for (let i = 16; i < 64; i++) {
    const x = W[i - 15],
      y = W[i - 2];
    W[i] =
      (W[i - 16] +
        (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) +
        W[i - 7] +
        (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10))) |
      0;
  }
  let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
  for (let i = 0; i < 64; i++) {
    const t1 =
      (h +
        (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) +
        ((e & f) ^ (~e & g)) +
        K[i] +
        W[i]) |
      0;
    const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
  H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
}

/** Incremental SHA-256: new Sha256().update(bytes)...digest() -> Uint8Array(32). */
export class Sha256 {
  constructor() {
    this.H = Int32Array.from(IV);
    this.W = new Int32Array(64);
    this.buffer = new Uint8Array(64);
    this.fill = 0;
    this.length = 0; // bytes, < 2^53
    this.done = false;
  }
  update(data) {
    if (this.done) throw Error("SHA-256 already finalised");
    if (!(data instanceof Uint8Array)) throw Error("SHA-256 input must be bytes");
    let at = 0;
    this.length += data.length;
    if (this.fill) {
      const take = Math.min(64 - this.fill, data.length);
      this.buffer.set(data.subarray(0, take), this.fill);
      this.fill += take;
      at = take;
      if (this.fill < 64) return this;
      compress(this.H, this.W, this.buffer, 0);
      this.fill = 0;
    }
    for (; at + 64 <= data.length; at += 64) compress(this.H, this.W, data, at);
    if (at < data.length) {
      this.buffer.set(data.subarray(at), 0);
      this.fill = data.length - at;
    }
    return this;
  }
  digest() {
    if (this.done) throw Error("SHA-256 already finalised");
    this.done = true;
    const bits = this.length * 8,
      pad = new Uint8Array(this.fill < 56 ? 64 - this.fill : 128 - this.fill);
    pad[0] = 0x80;
    const hi = Math.floor(bits / 2 ** 32),
      lo = bits >>> 0,
      n = pad.length;
    pad[n - 8] = hi >>> 24; pad[n - 7] = (hi >>> 16) & 255; pad[n - 6] = (hi >>> 8) & 255; pad[n - 5] = hi & 255;
    pad[n - 4] = lo >>> 24; pad[n - 3] = (lo >>> 16) & 255; pad[n - 2] = (lo >>> 8) & 255; pad[n - 1] = lo & 255;
    this.done = false;
    this.length -= n; // update() adds the padding length back
    this.update(pad);
    this.done = true;
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      const w = this.H[i];
      out[4 * i] = w >>> 24;
      out[4 * i + 1] = (w >>> 16) & 255;
      out[4 * i + 2] = (w >>> 8) & 255;
      out[4 * i + 3] = w & 255;
    }
    return out;
  }
}

/** SHA-256 of the concatenation of the given byte arrays. */
export function sha256(...parts) {
  const h = new Sha256();
  for (const part of parts) h.update(part);
  return h.digest();
}
