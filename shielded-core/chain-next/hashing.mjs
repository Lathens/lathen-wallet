// Hashing used by the v3 store.
//
// Tree hashing convention. This is deliberately byte-identical to the
// convention that is part of the proven relation today:
//   js/primitives.mjs  parent(left,right) = SHA-256("Lathen/tree/v1" || left || right)
//   relation/src/lib.rs parent()          (same bytes)
// and an empty leaf is 32 zero bytes (js/primitives.mjs tree()).
// Nothing here may change without a new guest image and a signed upgrade.
import { createHash } from "node:crypto";

export const HASH_BYTES = 32;
// The relation stores a leaf position in a u32 (relation/src/lib.rs Input.index),
// so 32 is the largest depth that needs no witness-encoding change.
export const MAX_DEPTH = 32;
export const TREE_TAG = Buffer.from("Lathen/tree/v1");

const scratch = Buffer.alloc(TREE_TAG.length + 2 * HASH_BYTES);
TREE_TAG.copy(scratch);

// Counter used only by benchmarks and tests to report hash work.
export const stats = { parentCalls: 0 };

export function parent(left, right) {
  stats.parentCalls++;
  scratch.set(left, TREE_TAG.length);
  scratch.set(right, TREE_TAG.length + HASH_BYTES);
  return createHash("sha256").update(scratch).digest();
}

// Strictly validated conversion of an external value into a 32-byte Buffer copy.
export function toNode(value) {
  if (typeof value === "string") {
    if (!/^[0-9a-f]{64}$/.test(value)) throw Error("Invalid 32-byte hex node");
    return Buffer.from(value, "hex");
  }
  if (value instanceof Uint8Array && value.length === HASH_BYTES)
    return Buffer.from(value);
  throw Error("Invalid 32-byte node");
}

export const isZero = (node) => {
  for (let i = 0; i < HASH_BYTES; i++) if (node[i] !== 0) return false;
  return true;
};

// ZERO[l] is the root of an empty subtree of height l. ZERO[0] is the empty leaf.
const ZERO = [Buffer.alloc(HASH_BYTES)];
for (let l = 0; l < MAX_DEPTH; l++) ZERO.push(parent(ZERO[l], ZERO[l]));
stats.parentCalls = 0;
export const zeroHash = (level) => {
  if (!Number.isInteger(level) || level < 0 || level > MAX_DEPTH)
    throw Error("Invalid tree level");
  return ZERO[level];
};

export function checkDepth(depth) {
  if (!Number.isInteger(depth) || depth < 0 || depth > MAX_DEPTH)
    throw Error("Unsupported tree depth");
  return depth;
}

// Same fold as relation/src/lib.rs membership_from_commitment().
export function rootFromPath(leaf, index, path) {
  if (!Number.isInteger(index) || index < 0 || index >= 2 ** path.length)
    throw Error("Invalid leaf index");
  let node = leaf;
  for (let level = 0; level < path.length; level++)
    node =
      ((index >>> level) & 1) === 0
        ? parent(node, path[level])
        : parent(path[level], node);
  return node;
}
