// Statement v4 note tree (staging/v4/vectors/FORMAT.md sections 2.3 and 2.4).
//
// Depth 32, append-only. A tree node is ONE SHA-256 compression with a
// tag-derived initial value:
//
//   NODE_BLOCK = 0x13 ‖ "Lathen/v4/tree-node" ‖ 44 zero bytes
//   IV_node    = SHA256Compress(IV_sha256, NODE_BLOCK)
//   node(l, r) = SHA256Compress(IV_node, l ‖ r), 8 state words big-endian
//
// This is an unfinalised SHA-256 state, which node:crypto cannot produce, so
// the compression function is implemented here in plain JavaScript (ported
// from staging/v4/tools/tree-hash-reference.mjs, the frozen reference, and
// cross-checked against it and against node:crypto by tests/v4-tree.test.mjs).
//
// Contents:
//   treeNode / EMPTY / rootFromPath   hashing
//   Frontier                          O(depth) validator state: append + root
//   IncrementalTree                   frontier + optional cache of every node
//   IncrementalWitness                wallet-side path for ONE leaf, updated
//                                     incrementally as later leaves arrive
//   WitnessSet                        a frontier plus the witnesses of the
//                                     leaves a wallet tracks; serialisable
//   RootWindow                        note-tree root after each of the last
//                                     N block heights (the accepted anchors)
//
// The frontier, witness and root-window algorithms are the ones prototyped in
// shielded-core/chain-next; only the node function and the empty-leaf value
// differ (FORMAT.md 2.4).
import { createHash } from "node:crypto";

export const DEPTH = 32;
export const HASH_BYTES = 32;
export const CAPACITY = 2 ** DEPTH; // 4294967296 leaves; a position is a u32
export const NODE_TAG = "Lathen/v4/tree-node";
export const EMPTY_LEAF_TAG = "Lathen/v4/empty-leaf";

// ---------------------------------------------------------------------------
// SHA-256 compression (FIPS 180-4), 32-bit integer arithmetic throughout.
// ---------------------------------------------------------------------------
const K = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
export const SHA256_IV = Object.freeze([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
  0x1f83d9ab, 0x5be0cd19,
]);
const W = new Int32Array(64);

/**
 * One compression: `state` (Int32Array(8)) is updated in place with the 64
 * bytes made of `a[aOffset..aOffset+32]` followed by `b[bOffset..bOffset+32]`.
 */
function compress(state, a, aOffset, b, bOffset) {
  for (let i = 0, p = aOffset; i < 8; i++, p += 4)
    W[i] = (a[p] << 24) | (a[p + 1] << 16) | (a[p + 2] << 8) | a[p + 3];
  for (let i = 8, p = bOffset; i < 16; i++, p += 4)
    W[i] = (b[p] << 24) | (b[p + 1] << 16) | (b[p + 2] << 8) | b[p + 3];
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
  let s0 = state[0],
    s1 = state[1],
    s2 = state[2],
    s3 = state[3],
    s4 = state[4],
    s5 = state[5],
    s6 = state[6],
    s7 = state[7];
  for (let i = 0; i < 64; i++) {
    const t1 =
      (s7 +
        (((s4 >>> 6) | (s4 << 26)) ^
          ((s4 >>> 11) | (s4 << 21)) ^
          ((s4 >>> 25) | (s4 << 7))) +
        ((s4 & s5) ^ (~s4 & s6)) +
        K[i] +
        W[i]) |
      0;
    const t2 =
      ((((s0 >>> 2) | (s0 << 30)) ^
        ((s0 >>> 13) | (s0 << 19)) ^
        ((s0 >>> 22) | (s0 << 10))) +
        ((s0 & s1) ^ (s0 & s2) ^ (s1 & s2))) |
      0;
    s7 = s6;
    s6 = s5;
    s5 = s4;
    s4 = (s3 + t1) | 0;
    s3 = s2;
    s2 = s1;
    s1 = s0;
    s0 = (t1 + t2) | 0;
  }
  state[0] = (state[0] + s0) | 0;
  state[1] = (state[1] + s1) | 0;
  state[2] = (state[2] + s2) | 0;
  state[3] = (state[3] + s3) | 0;
  state[4] = (state[4] + s4) | 0;
  state[5] = (state[5] + s5) | 0;
  state[6] = (state[6] + s6) | 0;
  state[7] = (state[7] + s7) | 0;
}

/** Raw compression of one 64-byte block from an 8-word state (for tests). */
export function sha256Compress(stateWords, block) {
  if (!(block instanceof Uint8Array) || block.length !== 64)
    throw Error("A compression block is 64 bytes");
  const state = Int32Array.from(stateWords);
  compress(state, block, 0, block, 32);
  return Array.from(state, (w) => w >>> 0);
}

/** The 64-byte tag block: length byte, tag, zero padding. */
export const NODE_BLOCK = Buffer.alloc(64);
NODE_BLOCK[0] = NODE_TAG.length;
NODE_BLOCK.write(NODE_TAG, 1, "ascii");
const NODE_IV = Int32Array.from(SHA256_IV);
compress(NODE_IV, NODE_BLOCK, 0, NODE_BLOCK, 32);
/** IV_node as 32 big-endian bytes (FORMAT.md 2.3 constants table). */
export const NODE_IV_BYTES = Buffer.alloc(32);
for (let i = 0; i < 8; i++) NODE_IV_BYTES.writeInt32BE(NODE_IV[i], 4 * i);

// Counter used only by benchmarks and tests to report hash work.
export const stats = { nodeCalls: 0 };
const scratch = new Int32Array(8);

/** node(left, right): one compression from IV_node. Returns a new 32-byte Buffer. */
export function treeNode(left, right) {
  if (
    !(left instanceof Uint8Array) ||
    !(right instanceof Uint8Array) ||
    left.length !== 32 ||
    right.length !== 32
  )
    throw Error("Tree node children must be 32 bytes");
  stats.nodeCalls++;
  scratch.set(NODE_IV);
  compress(scratch, left, 0, right, 0);
  const out = Buffer.allocUnsafe(32);
  for (let i = 0, p = 0; i < 8; i++, p += 4) {
    const w = scratch[i];
    out[p] = w >>> 24;
    out[p + 1] = (w >>> 16) & 255;
    out[p + 2] = (w >>> 8) & 255;
    out[p + 3] = w & 255;
  }
  return out;
}

/** EMPTY_LEAF = TH("Lathen/v4/empty-leaf", ""). */
export const EMPTY_LEAF = createHash("sha256")
  .update(Buffer.from([EMPTY_LEAF_TAG.length]))
  .update(EMPTY_LEAF_TAG, "ascii")
  .digest();
/** EMPTY[k] = root of an empty subtree of height k; EMPTY[32] is the empty-tree root. */
export const EMPTY = [EMPTY_LEAF];
for (let k = 0; k < DEPTH; k++) EMPTY.push(treeNode(EMPTY[k], EMPTY[k]));
Object.freeze(EMPTY);
stats.nodeCalls = 0;
export const EMPTY_ROOT_HEX = EMPTY[DEPTH].toString("hex");

export function emptyHash(level) {
  if (!Number.isInteger(level) || level < 0 || level > DEPTH)
    throw Error("Invalid tree level");
  return EMPTY[level];
}

import { createTreeKit } from "./tree-core.mjs";
export const { toNode, rootFromPath, Frontier, IncrementalTree, IncrementalWitness, WitnessSet, RootWindow } = createTreeKit({
  treeNode,
  EMPTY,
  witnessFormat: "lathen-v4-witness-set/1",
});
