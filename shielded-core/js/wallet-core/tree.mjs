// Note tree for the wallet (FORMAT.md v5 section 4): depth 32, node = H_5(left ‖ right)
// (Poseidon2), EMPTY[0] = H_9(). Append-only.
//
//   Frontier   O(depth) state: append and root. Used to recompute a block's signed note root
//              from the leaves a node served, on a copy, before anything is applied.
//   WitnessSet a frontier plus authentication paths for the positions the wallet tracks
//              (its own unspent notes). For a tracked position p, the sibling at a level
//              where p's bit is 1 is a complete left subtree, fixed when p is appended; the
//              siblings at levels where p's bit is 0 are right subtrees that fill in order of
//              increasing level, each built by a small frontier of its own ("cursor").
// Every path the wallet uses is checked with the codec's merkleRoot against the frontier
// root before it is put into a witness.
import { node as P2node, EMPTY } from "../poseidon2-koalabear.mjs";
import { bytesToHex, hexToBytes } from "./bytes.mjs";

export const DEPTH = 32;
const asBytes = (v) => (typeof v === "string" ? hexToBytes(v) : v);

export class Frontier {
  constructor(depth = DEPTH) {
    this.depth = depth;
    this.size = 0;
    this.filled = new Array(depth).fill(null);
  }
  append(leaf) {
    if (this.size >= 2 ** this.depth) throw Error("note tree is full");
    let node = asBytes(leaf),
      idx = this.size,
      stored = false;
    for (let level = 0; level < this.depth; level++) {
      if ((idx & 1) === 0) {
        this.filled[level] = node;
        stored = true;
        break;
      }
      node = P2node(this.filled[level], node);
      idx = Math.floor(idx / 2);
    }
    if (!stored) this.top = node; // the last leaf completed the whole tree
    this.size++;
  }
  root() {
    if (this.isComplete()) return this.top;
    let cur = null,
      idx = this.size;
    for (let level = 0; level < this.depth; level++) {
      if (idx & 1) cur = P2node(this.filled[level], cur ?? EMPTY[level]);
      else if (cur) cur = P2node(cur, EMPTY[level]);
      idx = Math.floor(idx / 2);
    }
    return cur ?? EMPTY[this.depth];
  }
  rootHex() {
    return bytesToHex(this.root());
  }
  isComplete() {
    return this.size === 2 ** this.depth;
  }
  clone() {
    const c = new Frontier(this.depth);
    c.size = this.size;
    c.filled = this.filled.slice();
    c.top = this.top;
    return c;
  }
  toJSON() {
    return { depth: this.depth, size: this.size, filled: this.filled.map((n) => (n ? bytesToHex(n) : null)), top: this.top ? bytesToHex(this.top) : null };
  }
  static fromJSON(j) {
    const f = new Frontier(j.depth);
    if (!Number.isSafeInteger(j.size) || j.size < 0 || !Array.isArray(j.filled) || j.filled.length !== j.depth) throw Error("bad frontier");
    f.size = j.size;
    f.filled = j.filled.map((n) => (n ? hexToBytes(n) : null));
    if (j.top) f.top = hexToBytes(j.top);
    return f;
  }
}

/** Lowest level >= from where bit `level` of `position` is 0 (a right sibling is pending). */
function nextZero(position, from) {
  for (let l = from; l < DEPTH; l++) if ((Math.floor(position / 2 ** l) & 1) === 0) return l;
  return DEPTH;
}

class Witness {
  constructor(position, leaf, frontier) {
    this.position = position;
    this.leaf = asBytes(leaf);
    this.left = new Array(DEPTH).fill(null); // fixed left siblings
    this.right = new Array(DEPTH).fill(null); // completed right siblings
    for (let l = 0; l < DEPTH; l++) if (Math.floor(position / 2 ** l) & 1) this.left[l] = frontier.filled[l];
    this.level = nextZero(this.position, 0);
    this.cursor = this.level < DEPTH ? new Frontier(this.level) : null;
  }
  append(leaf) {
    if (!this.cursor) return;
    if (this.level === 0) {
      this.right[0] = asBytes(leaf);
      this.level = nextZero(this.position, 1);
      this.cursor = this.level < DEPTH ? new Frontier(this.level) : null;
      return;
    }
    this.cursor.append(leaf);
    if (this.cursor.isComplete()) {
      this.right[this.level] = this.cursor.root();
      this.level = nextZero(this.position, this.level + 1);
      this.cursor = this.level < DEPTH ? new Frontier(this.level) : null;
    }
  }
  path() {
    const out = [];
    for (let l = 0; l < DEPTH; l++) {
      if (this.left[l]) out.push(this.left[l]);
      else if (this.right[l]) out.push(this.right[l]);
      else if (l === this.level && this.cursor && this.cursor.size > 0) out.push(this.cursor.root());
      else out.push(EMPTY[l]);
    }
    return out.map(bytesToHex);
  }
  toJSON() {
    const h = (n) => (n ? bytesToHex(n) : null);
    return { position: this.position, leaf: bytesToHex(this.leaf), left: this.left.map(h), right: this.right.map(h), level: this.level, cursor: this.cursor?.toJSON() ?? null };
  }
  static fromJSON(j) {
    const w = Object.create(Witness.prototype),
      b = (n) => (n ? hexToBytes(n) : null);
    w.position = j.position;
    w.leaf = hexToBytes(j.leaf);
    w.left = j.left.map(b);
    w.right = j.right.map(b);
    w.level = j.level;
    w.cursor = j.cursor ? Frontier.fromJSON(j.cursor) : null;
    return w;
  }
}

export class WitnessSet {
  constructor() {
    this.frontier = new Frontier(DEPTH);
    this.witnesses = new Map();
  }
  get size() {
    return this.frontier.size;
  }
  /** Appends a leaf; `track` keeps its path. Returns its position. */
  append(leaf, track = false) {
    const bytes = asBytes(leaf),
      position = this.frontier.size;
    for (const w of this.witnesses.values()) w.append(bytes);
    if (track) this.witnesses.set(position, new Witness(position, bytes, this.frontier));
    this.frontier.append(bytes);
    return position;
  }
  has(position) {
    return this.witnesses.has(position);
  }
  forget(position) {
    this.witnesses.delete(position);
  }
  /** 32 sibling digests (hex), leaf level first, for the current root. */
  path(position) {
    const w = this.witnesses.get(position);
    if (!w) throw Error("position is not tracked");
    return w.path();
  }
  rootHex() {
    return this.frontier.rootHex();
  }
  toJSON() {
    return { frontier: this.frontier.toJSON(), witnesses: [...this.witnesses.values()].map((w) => w.toJSON()) };
  }
  static fromJSON(j) {
    const s = new WitnessSet();
    s.frontier = Frontier.fromJSON(j.frontier);
    for (const w of j.witnesses) {
      const witness = Witness.fromJSON(w);
      if (witness.position >= s.frontier.size) throw Error("witness beyond the frontier");
      s.witnesses.set(witness.position, witness);
    }
    return s;
  }
}
