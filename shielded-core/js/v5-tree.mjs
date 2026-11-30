// Statement v5 note tree (staging/v5/FORMAT.md section 4): depth 32, append-only,
// node(l, r) = H_5(l ‖ r) (one Poseidon2 permutation), EMPTY[0] = H_9(), EMPTY[k+1] =
// node(EMPTY[k], EMPTY[k]). The frontier / witness / root-window algorithms are exactly those
// of js/v4-tree.mjs (shared through js/tree-core.mjs); only the node function and the 33
// constants differ. Every child must be a canonical Digest: a non-canonical value throws
// (`noncanonical field element`) instead of being hashed.
//
// Batched hashing: installTreeAcceleratorV5(api) plugs in the shipped wasm module's
// merklePathNodes (the same Poseidon2 node, computed in wasm) for full-depth roots, edges and
// path roots. It is checked against the pure-JS node before it is installed (refused on any
// difference); without it everything stays pure JS.
import { nodeElems, digestToBytes, EMPTY as EMPTY_BYTES, P } from "./poseidon2-koalabear.mjs";
import { createTreeKit, DEPTH, HASH_BYTES } from "./tree-core.mjs";

export { DEPTH, HASH_BYTES };
export const CAPACITY = 2 ** DEPTH;
export const stats = { nodeCalls: 0 };

const left = new Array(8),
  right = new Array(8);
function limbs(bytes, out) {
  for (let i = 0, o = 0; i < 8; i++, o += 4) {
    const v = (bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16)) + bytes[o + 3] * 16777216;
    if (v >= P) throw Error("noncanonical field element");
    out[i] = v;
  }
}
/** node(left, right) = H_5(left ‖ right). Returns a new 32-byte Buffer. */
export function treeNode(l, r) {
  if (!(l instanceof Uint8Array) || !(r instanceof Uint8Array) || l.length !== 32 || r.length !== 32)
    throw Error("Tree node children must be 32 bytes");
  stats.nodeCalls++;
  limbs(l, left);
  limbs(r, right);
  const d = digestToBytes(nodeElems(left, right));
  return Buffer.from(d.buffer, d.byteOffset, 32);
}

/** EMPTY[k]: the vendored constants, recomputed here and required to match (fail closed). */
export const EMPTY = Object.freeze(EMPTY_BYTES.map((b) => Buffer.from(b)));
for (let k = 0; k < DEPTH; k++)
  if (!treeNode(EMPTY[k], EMPTY[k]).equals(EMPTY[k + 1])) throw Error("v5 empty-subtree constants do not recompute");
stats.nodeCalls = 0;
export const EMPTY_LEAF = EMPTY[0];
export const EMPTY_ROOT_HEX = EMPTY[DEPTH].toString("hex");
export function emptyHash(level) {
  if (!Number.isInteger(level) || level < 0 || level > DEPTH) throw Error("Invalid tree level");
  return EMPTY[level];
}

const accel = { pathNodes: null, source: null };

export const { toNode, rootFromPath, Frontier, IncrementalTree, IncrementalWitness, WitnessSet, RootWindow } = createTreeKit({
  treeNode,
  EMPTY,
  witnessFormat: "lathen-v5-witness-set/1",
  accel,
});

function jsPathNodes(leaf, index, siblings) {
  const out = [Buffer.from(leaf)];
  let node = out[0];
  for (let l = 0; l < DEPTH; l++) {
    node = Math.floor(index / 2 ** l) % 2 === 0 ? treeNode(node, siblings[l]) : treeNode(siblings[l], node);
    out.push(node);
  }
  return out;
}
const asBuffer = (u8) => Buffer.from(u8.buffer, u8.byteOffset, 32);

/**
 * Installs the module's batched path hashing (`api.merklePathNodes(leaf, index, siblings[32])`
 * -> 33 values; `api.nodesBatch(pairs)` is checked too when present) after checking it against
 * the pure-JS node on the empty tree and on pseudo-random paths. Returns true when installed;
 * THROWS when the module computes anything different (a module that disagrees about the tree
 * must not be used at all). Without merklePathNodes nothing is installed and false is returned.
 */
export function installTreeAcceleratorV5(api, { label = "v5 module" } = {}) {
  if (!api || typeof api.merklePathNodes !== "function") return false;
  const pathNodes = (leaf, index, siblings) => api.merklePathNodes(leaf, index, siblings).map(asBuffer);
  const same = (a, b) => a.length === b.length && a.every((x, i) => Buffer.compare(x, b[i]) === 0);
  const probes = [[EMPTY[0], 0, EMPTY.slice(0, DEPTH)]];
  let seed = 0x9e3779b9;
  const digest = () => {
    const b = Buffer.alloc(32);
    for (let i = 0; i < 8; i++) {
      seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
      b.writeUInt32LE(seed % P, 4 * i);
    }
    return b;
  };
  for (const index of [1, 2 ** 31 + 12345, 2 ** 32 - 1, 77777]) probes.push([digest(), index, Array.from({ length: DEPTH }, digest)]);
  for (const [leaf, index, siblings] of probes) {
    let fast;
    try {
      fast = pathNodes(leaf, index, siblings);
    } catch (error) {
      throw Error(`The ${label}'s merklePathNodes failed its self-check (${String(error?.message ?? error).slice(0, 120)})`);
    }
    if (!same(fast, jsPathNodes(leaf, index, siblings))) throw Error(`The ${label}'s merklePathNodes differs from the pure-JS v5 tree; refusing it`);
  }
  if (typeof api.nodesBatch === "function") {
    const pairs = Buffer.concat(probes.slice(1).map(([l, , s]) => Buffer.concat([l, s[0]]))),
      out = api.nodesBatch(pairs);
    probes.slice(1).forEach(([l, , s], i) => {
      if (Buffer.compare(Buffer.from(out.subarray(32 * i, 32 * i + 32)), treeNode(l, s[0])) !== 0)
        throw Error(`The ${label}'s nodesBatch differs from the pure-JS v5 tree; refusing it`);
    });
  }
  stats.nodeCalls = 0;
  accel.pathNodes = pathNodes;
  accel.source = label;
  return true;
}
/** Back to pure JS (tests). */
export function uninstallTreeAcceleratorV5() {
  accel.pathNodes = null;
  accel.source = null;
}
/** null (pure JS) or the label of the installed accelerator. */
export const treeAcceleratorV5 = () => accel.source;
