// Shared note-tree algorithms (frontier, incremental witnesses, witness set, root window),
// parameterised by the node hash and the empty-subtree constants. Statement v4
// (js/v4-tree.mjs, SHA-256 compression) and statement v5 (js/v5-tree.mjs, Poseidon2) are two
// instances of the SAME code; only treeNode, EMPTY and the witness-set format label differ.
// Moved here unchanged from js/v4-tree.mjs.
export const DEPTH = 32;
export const HASH_BYTES = 32;

/**
 * @param treeNode      (left, right) -> 32-byte Buffer
 * @param EMPTY         EMPTY[0..DEPTH] as 32-byte Buffers (EMPTY[0] = empty leaf)
 * @param witnessFormat format label of a serialised WitnessSet
 * @param accel         optional mutable holder { pathNodes: null | (leaf, index, siblings[DEPTH])
 *                      -> DEPTH + 1 Buffers (level 0 = leaf ... level DEPTH = root) }: a batched
 *                      implementation of the SAME node function (v5: the wasm module's
 *                      merklePathNodes). Used for full-depth roots and paths only; it must return
 *                      exactly what treeNode would (js/v5-tree.mjs checks that before installing).
 */
export function createTreeKit({ treeNode, EMPTY, witnessFormat, accel = null }) {
  /** The DEPTH + 1 nodes from `leaf` at `index` up `siblings`, through the accelerator; null without one. */
  function fastPath(leaf, index, siblings) {
    if (!accel?.pathNodes || siblings.length !== DEPTH) return null;
    try {
      return accel.pathNodes(leaf, index, siblings);
    } catch {
      return null; // e.g. a non-canonical child: the pure-JS code below raises the proper error
    }
  }
  /** Strictly validated conversion of an external value into a 32-byte Buffer copy. */
  function toNode(value) {
    if (typeof value === "string") {
      if (!/^[0-9a-f]{64}$/.test(value)) throw Error("Invalid 32-byte hex node");
      return Buffer.from(value, "hex");
    }
    if (value instanceof Uint8Array && value.length === HASH_BYTES)
      return Buffer.from(value);
    throw Error("Invalid 32-byte node");
  }
  function checkDepth(depth) {
    if (!Number.isInteger(depth) || depth < 0 || depth > DEPTH)
      throw Error("Unsupported tree depth");
    return depth;
  }
  function checkPosition(index, depth = DEPTH) {
    if (!Number.isInteger(index) || index < 0 || index >= 2 ** depth)
      throw Error("Invalid leaf index");
    return index;
  }

  /**
   * Root reached from `leaf` at position `index` along `path` (leaf level
   * first). FORMAT.md 2.4: bit `level` of the index 0 = running value is the
   * left child. `path.length` is the depth (32 for the note tree).
   */
  function rootFromPath(leaf, index, path) {
    if (!Array.isArray(path) || path.length > DEPTH) throw Error("Invalid path");
    checkPosition(index, path.length);
    const fast = fastPath(leaf, index, path);
    if (fast) return fast[DEPTH];
    let node = leaf;
    for (let level = 0; level < path.length; level++)
      node =
        Math.floor(index / 2 ** level) % 2 === 0
          ? treeNode(node, path[level])
          : treeNode(path[level], node);
    return node;
  }

  // ---------------------------------------------------------------------------
  // Frontier: the validator's whole tree state.
  // ---------------------------------------------------------------------------
  class Frontier {
    constructor(depth = DEPTH) {
      this.depth = checkDepth(depth);
      this.capacity = 2 ** depth;
      this.size = 0;
      // nodes[l] is the most recent completed left node at level l;
      // nodes[depth] is the root once the tree is full.
      this.nodes = new Array(depth + 1).fill(null);
      // True only directly after a leaf append (IncrementalWitness.fromFrontier).
      this.lastLeafLive = false;
    }
    append(leaf) {
      const position = this.appendNode(0, leaf);
      this.lastLeafLive = true;
      return position;
    }
    /**
     * Appends the root of a completed subtree of 2^level leaves. The current
     * size must be aligned to that subtree. Level 0 is an ordinary leaf.
     */
    appendNode(level, node, sink = null) {
      if (!Number.isInteger(level) || level < 0 || level > this.depth)
        throw Error("Invalid subtree level");
      if (!(node instanceof Uint8Array) || node.length !== HASH_BYTES)
        throw Error("Invalid 32-byte node");
      const span = 2 ** level;
      if (this.size % span !== 0) throw Error("Subtree is not aligned");
      if (this.size + span > this.capacity) throw Error("Tree is full");
      const position = this.size;
      let index = this.size / span,
        l = level,
        placed = false;
      for (; l < this.depth; l++) {
        if (index % 2 === 0) {
          this.nodes[l] = node;
          placed = true;
          break;
        }
        node = treeNode(this.nodes[l], node);
        if (sink) sink[l + 1].push(node);
        index = Math.floor(index / 2);
      }
      if (!placed) this.nodes[this.depth] = node;
      this.size += span;
      this.lastLeafLive = false;
      return position;
    }
    /**
     * edges()[l] is the root of the level-l subtree containing position `size`
     * (the next free leaf), padded with empty leaves; edges()[depth] is the root.
     */
    edges() {
      const out = new Array(this.depth + 1);
      if (this.size === this.capacity) {
        for (let l = 0; l < this.depth; l++) out[l] = EMPTY[l];
        out[this.depth] = this.nodes[this.depth];
        return out;
      }
      if (this.depth === DEPTH) {
        const fast = fastPath(EMPTY[0], this.size, this.#siblings());
        if (fast) return fast;
      }
      let node = EMPTY[0],
        empty = true,
        s = this.size;
      out[0] = node;
      for (let l = 0; l < this.depth; l++) {
        if (s % 2 === 1) {
          node = treeNode(this.nodes[l], node);
          empty = false;
        } else node = empty ? EMPTY[l + 1] : treeNode(node, EMPTY[l]);
        out[l + 1] = node;
        s = Math.floor(s / 2);
      }
      return out;
    }
    /** Siblings of the next free position: the completed left node where a bit is set, else EMPTY. */
    #siblings() {
      const out = new Array(this.depth);
      for (let l = 0, s = this.size; l < this.depth; l++, s = Math.floor(s / 2)) out[l] = s % 2 === 1 ? this.nodes[l] : EMPTY[l];
      return out;
    }
    root() {
      if (this.size === this.capacity) return this.nodes[this.depth];
      if (this.depth === DEPTH) {
        const fast = fastPath(EMPTY[0], this.size, this.#siblings());
        if (fast) return fast[DEPTH];
      }
      let node = EMPTY[0],
        empty = true,
        s = this.size;
      for (let l = 0; l < this.depth; l++) {
        if (s % 2 === 1) {
          node = treeNode(this.nodes[l], node);
          empty = false;
        } else node = empty ? EMPTY[l + 1] : treeNode(node, EMPTY[l]);
        s = Math.floor(s / 2);
      }
      return node;
    }
    rootHex() {
      return this.root().toString("hex");
    }
    clone() {
      const copy = new Frontier(this.depth);
      copy.size = this.size;
      copy.nodes = this.nodes.slice(); // node Buffers are never mutated
      copy.lastLeafLive = this.lastLeafLive;
      return copy;
    }
    #meaningful(level) {
      return level === this.depth
        ? this.size === this.capacity
        : Math.floor(this.size / 2 ** level) % 2 === 1;
    }
    /**
     * Canonical form: only the nodes determined by `size` (one per set bit), so
     * two nodes with the same history serialise identically.
     */
    toJSON() {
      const nodes = [];
      for (let l = 0; l <= this.depth; l++)
        nodes.push(this.#meaningful(l) ? this.nodes[l].toString("hex") : null);
      return { depth: this.depth, size: this.size, nodes };
    }
    static fromJSON(value) {
      if (!value || typeof value !== "object") throw Error("Invalid frontier");
      const frontier = new Frontier(value.depth);
      if (
        !Number.isSafeInteger(value.size) ||
        value.size < 0 ||
        value.size > frontier.capacity ||
        !Array.isArray(value.nodes) ||
        value.nodes.length !== frontier.depth + 1
      )
        throw Error("Invalid frontier");
      frontier.size = value.size;
      for (let l = 0; l <= frontier.depth; l++) {
        const meaningful = frontier.#meaningful(l);
        if (meaningful !== (value.nodes[l] !== null))
          throw Error("Non-canonical frontier");
        frontier.nodes[l] = meaningful ? toNode(value.nodes[l]) : null;
      }
      return frontier;
    }
  }

  // Growable flat store of 32-byte nodes (no per-node JS object).
  class NodeStore {
    constructor() {
      this.buffer = Buffer.alloc(HASH_BYTES * 16);
      this.count = 0;
    }
    push(node) {
      const offset = this.count * HASH_BYTES;
      if (offset === this.buffer.length) {
        const grown = Buffer.alloc(this.buffer.length * 2);
        this.buffer.copy(grown);
        this.buffer = grown;
      }
      this.buffer.set(node, offset);
      this.count++;
    }
    get(index) {
      if (index < 0 || index >= this.count) throw Error("Node not cached");
      return Buffer.from(
        this.buffer.subarray(index * HASH_BYTES, (index + 1) * HASH_BYTES),
      );
    }
  }

  /**
   * Frontier plus (with `cache: true`) every completed node, so a membership
   * path can be produced for ANY leaf. An archive / test / single-wallet
   * convenience: 64 bytes per leaf. A validator uses a bare Frontier.
   */
  class IncrementalTree {
    constructor(depth = DEPTH, { cache = false } = {}) {
      this.frontier = new Frontier(depth);
      this.depth = this.frontier.depth;
      this.levels = cache
        ? Array.from({ length: this.depth + 1 }, () => new NodeStore())
        : null;
    }
    get size() {
      return this.frontier.size;
    }
    append(leaf) {
      const node = toNode(leaf);
      if (this.frontier.size >= this.frontier.capacity) throw Error("Tree is full");
      if (this.levels) this.levels[0].push(node);
      const position = this.frontier.appendNode(0, node, this.levels);
      this.frontier.lastLeafLive = true;
      return position;
    }
    root() {
      return this.frontier.root();
    }
    rootHex() {
      return this.root().toString("hex");
    }
    leaf(index) {
      if (!this.levels) throw Error("Tree was created without a node cache");
      return this.levels[0].get(index);
    }
    /** Membership path for the CURRENT root: { index, leaf, path[depth] }, leaf level first. */
    witness(index) {
      if (!this.levels) throw Error("Tree was created without a node cache");
      if (!Number.isInteger(index) || index < 0 || index >= this.size)
        throw Error("Invalid leaf index");
      const edges = this.frontier.edges(),
        path = [];
      for (let l = 0; l < this.depth; l++) {
        const position = Math.floor(index / 2 ** l),
          sibling = position % 2 === 0 ? position + 1 : position - 1,
          complete = Math.floor(this.size / 2 ** l);
        path.push(
          sibling < complete
            ? this.levels[l].get(sibling)
            : sibling === complete
              ? edges[l]
              : EMPTY[l],
        );
      }
      return { index, leaf: this.levels[0].get(index), path };
    }
  }

  // ---------------------------------------------------------------------------
  // Wallet-side incremental witness for one leaf.
  //
  // For a leaf at position p the sibling at level l is
  //   - to the LEFT when bit l of p is 1: final when the leaf is appended;
  //   - to the RIGHT when bit l of p is 0: filled by later appends, strictly in
  //     increasing level order. At most one is "in progress" and it is tracked
  //     with a Frontier of that height (the cursor).
  // ---------------------------------------------------------------------------
  class IncrementalWitness {
    constructor(depth, position, leaf) {
      this.depth = checkDepth(depth);
      this.position = checkPosition(position, depth);
      this.leaf = leaf;
      this.treeSize = position + 1;
      this.fixed = new Array(depth).fill(null);
      this.cursorLevel = this.#nextRightLevel(0);
      this.cursor =
        this.cursorLevel < depth ? new Frontier(this.cursorLevel) : null;
    }
    #bit(level) {
      return Math.floor(this.position / 2 ** level) % 2;
    }
    #nextRightLevel(from) {
      for (let l = from; l < this.depth; l++) if (this.#bit(l) === 0) return l;
      return this.depth;
    }
    /** Must be called directly after `frontier.append(leaf)` for that same leaf. */
    static fromFrontier(frontier, leaf) {
      if (!frontier.lastLeafLive || frontier.size === 0)
        throw Error("Witness must be captured directly after the leaf append");
      const witness = new IncrementalWitness(
        frontier.depth,
        frontier.size - 1,
        toNode(leaf),
      );
      for (let l = 0; l < frontier.depth; l++)
        if (witness.#bit(l) === 1) witness.fixed[l] = Buffer.from(frontier.nodes[l]);
      return witness;
    }
    /** Feed the next leaf of the tree (every leaf after this one, in order). */
    append(leaf) {
      return this.appendNode(0, leaf);
    }
    appendNode(level, node) {
      if (!(node instanceof Uint8Array) || node.length !== HASH_BYTES)
        throw Error("Invalid 32-byte node");
      if (this.cursor === null) throw Error("Tree is full");
      if (level > this.cursorLevel)
        throw Error("Subtree is not aligned with this witness");
      this.cursor.appendNode(level, node);
      this.treeSize += 2 ** level;
      if (this.cursor.size === this.cursor.capacity) {
        this.fixed[this.cursorLevel] = this.cursor.root();
        this.cursorLevel = this.#nextRightLevel(this.cursorLevel + 1);
        this.cursor =
          this.cursorLevel < this.depth ? new Frontier(this.cursorLevel) : null;
      }
    }
    /** The 32 siblings, leaf level first, for the tree of `treeSize` leaves. */
    path() {
      const path = [];
      for (let l = 0; l < this.depth; l++)
        path.push(
          this.fixed[l] ?? (l === this.cursorLevel ? this.cursor.root() : EMPTY[l]),
        );
      return path;
    }
    root() {
      return rootFromPath(this.leaf, this.position, this.path());
    }
    toJSON() {
      return {
        depth: this.depth,
        position: this.position,
        leaf: this.leaf.toString("hex"),
        treeSize: this.treeSize,
        fixed: this.fixed.map((n) => (n ? n.toString("hex") : null)),
        cursor: this.cursor ? this.cursor.toJSON() : null,
      };
    }
    static fromJSON(value) {
      if (!value || typeof value !== "object") throw Error("Invalid witness");
      const witness = new IncrementalWitness(
        value.depth,
        value.position,
        toNode(value.leaf),
      );
      if (!Array.isArray(value.fixed) || value.fixed.length !== witness.depth)
        throw Error("Invalid witness");
      // Replay the level bookkeeping instead of trusting stored cursor fields.
      for (let l = 0; l < witness.depth; l++) {
        const stored = value.fixed[l] === null ? null : toNode(value.fixed[l]);
        if (witness.#bit(l) === 1) {
          if (!stored) throw Error("Invalid witness");
          witness.fixed[l] = stored;
        } else if (stored) {
          if (l !== witness.cursorLevel) throw Error("Invalid witness");
          witness.fixed[l] = stored;
          witness.treeSize += 2 ** l;
          witness.cursorLevel = witness.#nextRightLevel(l + 1);
        }
      }
      if (witness.cursorLevel < witness.depth) {
        const cursor = Frontier.fromJSON(value.cursor);
        if (cursor.depth !== witness.cursorLevel || cursor.size >= cursor.capacity)
          throw Error("Invalid witness");
        witness.cursor = cursor;
        witness.treeSize += cursor.size;
      } else {
        if (value.cursor !== null) throw Error("Invalid witness");
        witness.cursor = null;
      }
      if (witness.treeSize !== value.treeSize) throw Error("Invalid witness");
      return witness;
    }
  }

  /**
   * What a wallet keeps: the public frontier and one IncrementalWitness per
   * leaf it tracks. Feed it EVERY leaf of the chain in order (GET /effects);
   * `track = true` for the wallet's own notes. `path(position)` is then the
   * membership path against `rootHex()`, the note root after the last leaf fed.
   * To prove against the note root of block h, call path() after feeding
   * exactly the leaves up to and including block h.
   */
  class WitnessSet {
    constructor(depth = DEPTH) {
      this.frontier = new Frontier(depth);
      this.witnesses = new Map(); // position -> IncrementalWitness
    }
    get size() {
      return this.frontier.size;
    }
    append(leaf, track = false) {
      const node = toNode(leaf);
      for (const witness of this.witnesses.values()) witness.append(node);
      const position = this.frontier.append(node);
      if (track)
        this.witnesses.set(
          position,
          IncrementalWitness.fromFrontier(this.frontier, node),
        );
      return position;
    }
    has(position) {
      return this.witnesses.has(position);
    }
    /** Stop tracking a leaf (for example once its note is spent). */
    forget(position) {
      return this.witnesses.delete(position);
    }
    path(position) {
      const witness = this.witnesses.get(position);
      if (!witness) throw Error("Leaf is not tracked");
      return witness.path();
    }
    leaf(position) {
      const witness = this.witnesses.get(position);
      if (!witness) throw Error("Leaf is not tracked");
      return Buffer.from(witness.leaf);
    }
    root() {
      return this.frontier.root();
    }
    rootHex() {
      return this.frontier.rootHex();
    }
    toJSON() {
      return {
        format: witnessFormat,
        frontier: this.frontier.toJSON(),
        witnesses: [...this.witnesses.values()].map((w) => w.toJSON()),
      };
    }
    static fromJSON(value) {
      if (
        !value ||
        typeof value !== "object" ||
        value.format !== witnessFormat ||
        !Array.isArray(value.witnesses)
      )
        throw Error("Invalid witness set");
      const set = new WitnessSet(value.frontier?.depth);
      set.frontier = Frontier.fromJSON(value.frontier);
      const root = set.frontier.rootHex();
      for (const entry of value.witnesses) {
        const witness = IncrementalWitness.fromJSON(entry);
        // Fail closed: a stored witness must describe the same tree.
        if (
          witness.depth !== set.frontier.depth ||
          witness.treeSize !== set.frontier.size ||
          set.witnesses.has(witness.position) ||
          witness.root().toString("hex") !== root
        )
          throw Error("Invalid witness set");
        set.witnesses.set(witness.position, witness);
      }
      return set;
    }
  }

  // ---------------------------------------------------------------------------
  // Accepted-root window, by block height (never wall-clock time).
  // ---------------------------------------------------------------------------
  /**
   * Holds the note-tree root after each of the last `capacity` heights (height
   * 0 is the empty tree). A statement is admissible only if its `root` is in
   * the window; `heightOf(root)` is its anchor height.
   */
  class RootWindow {
    constructor(capacity) {
      if (!Number.isSafeInteger(capacity) || capacity < 1 || capacity > 65536)
        throw Error("Invalid root window capacity");
      this.capacity = capacity;
      this.entries = []; // { height, root(hex) } oldest first
      this.heights = new Map(); // root(hex) -> most recent height
    }
    push(height, root) {
      const hex = typeof root === "string" ? toNode(root).toString("hex") : toNode(root).toString("hex"),
        last = this.entries.at(-1);
      if (!Number.isSafeInteger(height) || height < 0 || (last && height !== last.height + 1))
        throw Error("Root window heights must be consecutive");
      this.entries.push({ height, root: hex });
      this.heights.set(hex, height);
      while (this.entries.length > this.capacity) {
        const old = this.entries.shift();
        if (this.heights.get(old.root) === old.height) this.heights.delete(old.root);
      }
    }
    has(root) {
      return this.heights.has(root);
    }
    /** Most recent height at which `root` (hex) was the note root, or null. */
    heightOf(root) {
      return this.heights.get(root) ?? null;
    }
    latest() {
      return this.entries.at(-1) || null;
    }
    oldest() {
      return this.entries[0] || null;
    }
    clone() {
      const copy = new RootWindow(this.capacity);
      copy.entries = this.entries.slice();
      copy.heights = new Map(this.heights);
      return copy;
    }
    toJSON() {
      return { capacity: this.capacity, entries: this.entries.map((e) => ({ ...e })) };
    }
    static fromJSON(value) {
      if (!value || !Array.isArray(value.entries)) throw Error("Invalid root window");
      const window = new RootWindow(value.capacity);
      if (value.entries.length > window.capacity) throw Error("Invalid root window");
      for (const entry of value.entries) window.push(entry.height, entry.root);
      return window;
    }
  }

  return { toNode, rootFromPath, Frontier, IncrementalTree, IncrementalWitness, WitnessSet, RootWindow };
}
