// On-disk set / map of 32-byte keys with bounded memory.
//
//   <name>.seq                 every entry in CHAIN ORDER (key ‖ value), append-only.
//                              This is the data; it is what a snapshot ships.
//   <name>-<start>-<count>.seg immutable SORTED copy of seq entries
//                              [start, start+count), with a fence index (first
//                              key of every page) and a Bloom filter. Derived:
//                              any segment can be deleted and rebuilt from .seq.
//   memory                     the entries of .seq not yet covered by a segment
//                              (bounded by the flush threshold plus one
//                              checkpoint interval), and per segment 10 bits
//                              of filter + 0.25 byte of fence per key.
//
// Lookup: memory table, then each segment newest first: Bloom filter (no
// I/O), binary search of the fence (no I/O), ONE page read. The hot query of
// a validator is absence, which the filters answer from memory.
//
// Crash safety: segments are written to a temporary name, fsync'd and renamed;
// a segment only ever covers entries that are already under a checkpoint. A
// merge writes the merged segment first and deletes its inputs afterwards; on
// open a segment contained in another one is deleted.
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { FlatFile, CorruptStoreError, StoreError, writeFully, readFully, syncDirectory } from "./files.mjs";

const KEY = 32;
const PAGE = 128; // entries per fence page
const BLOOM_BITS_PER_KEY = 10;
const BLOOM_K = 7;
const SEG_MAGIC = "LNSEG001";
const HEADER = 64;
const TRAILER = 64;

function toKey(key) {
  if (typeof key === "string") {
    if (!/^[0-9a-f]{64}$/.test(key)) throw new StoreError("A 32-byte key is required");
    return Buffer.from(key, "hex");
  }
  if (!(key instanceof Uint8Array) || key.length !== KEY) throw new StoreError("A 32-byte key is required");
  return Buffer.isBuffer(key) ? key : Buffer.from(key.buffer, key.byteOffset, key.length);
}

// Keys are outputs of a cryptographic hash, so their own bytes are the filter
// hashes. (A caller probing with chosen keys gains nothing a salt would stop:
// a key that IS present always costs one page read.)
function bloomSet(bits, nbits, key, offset) {
  const h1 = key.readUInt32LE(offset + 8),
    h2 = (key.readUInt32LE(offset + 12) | 1) >>> 0;
  for (let i = 0; i < BLOOM_K; i++) {
    const b = (h1 + i * h2) % nbits;
    bits[b >>> 3] |= 1 << (b & 7);
  }
}
function bloomHas(bits, nbits, key) {
  const h1 = key.readUInt32LE(8),
    h2 = (key.readUInt32LE(12) | 1) >>> 0;
  for (let i = 0; i < BLOOM_K; i++) {
    const b = (h1 + i * h2) % nbits;
    if (!(bits[b >>> 3] & (1 << (b & 7)))) return false;
  }
  return true;
}

/** Sorts `count` fixed-size entries of `buffer` by key; returns a new buffer. */
export function sortEntries(buffer, entryBytes, count) {
  const order = new Uint32Array(count),
    prefix = new Float64Array(count);
  for (let i = 0; i < count; i++) {
    order[i] = i;
    prefix[i] = buffer.readUIntBE(i * entryBytes, 6);
  }
  order.sort((a, b) => {
    const d = prefix[a] - prefix[b];
    if (d !== 0) return d;
    return buffer.compare(buffer, b * entryBytes, b * entryBytes + KEY, a * entryBytes, a * entryBytes + KEY);
  });
  const out = Buffer.allocUnsafe(count * entryBytes);
  for (let i = 0; i < count; i++)
    buffer.copy(out, i * entryBytes, order[i] * entryBytes, (order[i] + 1) * entryBytes);
  return out;
}

class SegmentWriter {
  constructor(file, entryBytes, start, count) {
    this.file = file;
    this.tmp = `${file}.tmp`;
    this.entryBytes = entryBytes;
    this.start = start;
    this.count = count;
    this.nbits = Math.max(64, count * BLOOM_BITS_PER_KEY);
    if (this.nbits >= 2 ** 32) throw new StoreError("Segment too large");
    this.bloom = Buffer.alloc(Math.ceil(this.nbits / 8));
    this.fence = Buffer.alloc(Math.ceil(count / PAGE) * KEY);
    this.fd = fs.openSync(this.tmp, "w");
    this.position = HEADER;
    this.written = 0;
    this.bodyHash = createHash("sha256");
    this.last = null;
  }
  /** `sorted` holds whole entries in ascending key order, continuing the previous call. */
  write(sorted) {
    const n = sorted.length / this.entryBytes;
    for (let i = 0; i < n; i++) {
      const at = i * this.entryBytes;
      if (this.last && this.last.compare(sorted, at, at + KEY) >= 0)
        throw new CorruptStoreError("Duplicate or unordered key while building a segment");
      this.last = Buffer.from(sorted.subarray(at, at + KEY));
      if (this.written % PAGE === 0) sorted.copy(this.fence, (this.written / PAGE) * KEY, at, at + KEY);
      bloomSet(this.bloom, this.nbits, sorted, at);
      this.written++;
    }
    this.bodyHash.update(sorted);
    writeFully(this.fd, sorted, this.position);
    this.position += sorted.length;
  }
  finish(sync) {
    if (this.written !== this.count) throw new CorruptStoreError("Segment entry count mismatch");
    const header = Buffer.alloc(HEADER);
    header.write(SEG_MAGIC, 0, 8, "latin1");
    header.writeUInt32LE(this.entryBytes, 8);
    header.writeUInt32LE(PAGE, 12);
    header.writeBigUInt64LE(BigInt(this.start), 16);
    header.writeBigUInt64LE(BigInt(this.count), 24);
    header.writeUInt32LE(this.nbits, 32);
    header.writeUInt32LE(BLOOM_K, 36);
    const body = this.bodyHash.digest(),
      seal = createHash("sha256").update(header).update(this.fence).update(this.bloom).update(body).digest();
    writeFully(this.fd, header, 0);
    writeFully(this.fd, Buffer.concat([this.fence, this.bloom, body, seal]), this.position);
    if (sync) fs.fsyncSync(this.fd);
    fs.closeSync(this.fd);
    fs.renameSync(this.tmp, this.file);
    if (sync) syncDirectory(path.dirname(this.file));
  }
  abort() {
    try {
      fs.closeSync(this.fd);
    } catch {}
    fs.rmSync(this.tmp, { force: true });
  }
}

class Segment {
  /** Loads only the index (fence + filter + seal); the body stays on disk. */
  static open(file, entryBytes) {
    const fd = fs.openSync(file, "r");
    try {
      const size = fs.fstatSync(fd).size;
      if (size < HEADER + TRAILER) throw Error("too short");
      const header = readFully(fd, HEADER, 0);
      if (header.toString("latin1", 0, 8) !== SEG_MAGIC) throw Error("magic");
      const seg = new Segment();
      seg.file = file;
      seg.fd = fd;
      seg.entryBytes = header.readUInt32LE(8);
      seg.start = Number(header.readBigUInt64LE(16));
      seg.count = Number(header.readBigUInt64LE(24));
      seg.nbits = header.readUInt32LE(32);
      const fenceBytes = Math.ceil(seg.count / PAGE) * KEY,
        bloomBytes = Math.ceil(seg.nbits / 8),
        bodyBytes = seg.count * seg.entryBytes;
      if (
        seg.entryBytes !== entryBytes ||
        header.readUInt32LE(12) !== PAGE ||
        size !== HEADER + bodyBytes + fenceBytes + bloomBytes + TRAILER
      )
        throw Error("layout");
      const tail = readFully(fd, fenceBytes + bloomBytes + TRAILER, HEADER + bodyBytes);
      seg.fence = tail.subarray(0, fenceBytes);
      seg.bloom = tail.subarray(fenceBytes, fenceBytes + bloomBytes);
      seg.bodyHash = tail.subarray(fenceBytes + bloomBytes, fenceBytes + bloomBytes + 32);
      const seal = createHash("sha256").update(header).update(seg.fence).update(seg.bloom).update(seg.bodyHash).digest();
      if (!seal.equals(tail.subarray(tail.length - 32))) throw Error("seal");
      seg.bytes = size;
      return seg;
    } catch (error) {
      fs.closeSync(fd);
      throw new CorruptStoreError(`Invalid segment ${path.basename(file)}: ${error.message}`);
    }
  }
  get end() {
    return this.start + this.count;
  }
  get memoryBytes() {
    return this.fence.length + this.bloom.length;
  }
  /** The entry for `key`, or null. At most one page read. */
  find(key, stats) {
    if (!bloomHas(this.bloom, this.nbits, key)) return null;
    // Last page whose first key is <= key.
    let lo = 0,
      hi = this.fence.length / KEY - 1,
      page = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (this.fence.compare(key, 0, KEY, mid * KEY, (mid + 1) * KEY) <= 0) {
        page = mid;
        lo = mid + 1;
      } else hi = mid - 1;
    }
    if (page < 0) return null;
    const n = Math.min(PAGE, this.count - page * PAGE),
      eb = this.entryBytes,
      buffer = readFully(this.fd, n * eb, HEADER + page * PAGE * eb);
    if (stats) stats.pageReads++;
    lo = 0;
    hi = n - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1,
        c = buffer.compare(key, 0, KEY, mid * eb, mid * eb + KEY);
      if (c === 0) return buffer.subarray(mid * eb, (mid + 1) * eb);
      if (c < 0) lo = mid + 1;
      else hi = mid - 1;
    }
    return null;
  }
  /** Sequential reader of the sorted body, for merges and audits. */
  *chunks(entries = 16384) {
    for (let at = 0; at < this.count; at += entries) {
      const n = Math.min(entries, this.count - at);
      yield readFully(this.fd, n * this.entryBytes, HEADER + at * this.entryBytes);
    }
  }
  close() {
    if (this.fd !== null) {
      try {
        fs.closeSync(this.fd);
      } catch {}
      this.fd = null;
    }
  }
}

/** Open-addressing table over an entry buffer: the not-yet-segmented tail of .seq. */
class MemTable {
  constructor(entryBytes) {
    this.entryBytes = entryBytes;
    this.count = 0;
    this.entries = Buffer.allocUnsafe(1024 * entryBytes);
    this.slots = new Int32Array(4096).fill(-1);
  }
  #slot(key, offset) {
    const mask = this.slots.length - 1,
      eb = this.entryBytes;
    let i = key.readUInt32LE(offset + 16) & mask;
    for (;;) {
      const at = this.slots[i];
      if (at === -1) return { i, at };
      if (this.entries.compare(key, offset, offset + KEY, at * eb, at * eb + KEY) === 0) return { i, at };
      i = (i + 1) & mask;
    }
  }
  find(key) {
    const { at } = this.#slot(key, 0);
    return at === -1 ? null : this.entries.subarray(at * this.entryBytes, (at + 1) * this.entryBytes);
  }
  add(buffer) {
    const eb = this.entryBytes,
      n = buffer.length / eb;
    if ((this.count + n) * eb > this.entries.length) {
      const grown = Buffer.allocUnsafe(Math.max(this.entries.length * 2, (this.count + n) * eb));
      this.entries.copy(grown, 0, 0, this.count * eb);
      this.entries = grown;
    }
    buffer.copy(this.entries, this.count * eb);
    for (let k = 0; k < n; k++) {
      if ((this.count + 1) * 2 > this.slots.length) this.#grow();
      const { i, at } = this.#slot(this.entries, this.count * eb);
      if (at !== -1) throw new CorruptStoreError("Duplicate key in a never-repeat set");
      this.slots[i] = this.count++;
    }
  }
  #grow() {
    const count = this.count;
    this.slots = new Int32Array(this.slots.length * 2).fill(-1);
    for (let c = 0; c < count; c++) this.slots[this.#slot(this.entries, c * this.entryBytes).i] = c;
  }
  get memoryBytes() {
    return this.entries.length + this.slots.byteLength;
  }
}

export class KeySet {
  /**
   * @param options.valueBytes    bytes stored after each 32-byte key (0 = a set)
   * @param options.flushEntries  memory-table size at which a checkpoint writes a segment
   * @param options.fanIn         segments of one size tier that are merged into one
   */
  constructor(directory, name, { valueBytes = 0, flushEntries = 65536, fanIn = 8, sync = true } = {}) {
    this.directory = directory;
    this.name = name;
    this.entryBytes = KEY + valueBytes;
    this.flushEntries = flushEntries;
    this.fanIn = fanIn;
    this.syncWrites = sync;
    this.stats = { pageReads: 0, lookups: 0 };
    this.seq = new FlatFile(path.join(directory, `${name}.seq`));
    this.segments = [];
    this.mem = new MemTable(this.entryBytes);
    this.#loadSegments();
  }
  #segmentFile(start, count) {
    return path.join(this.directory, `${this.name}-${start}-${count}.seg`);
  }
  #loadSegments() {
    const pattern = new RegExp(`^${this.name}-(\\d+)-(\\d+)\\.seg(\\.tmp)?$`),
      found = [];
    for (const file of fs.readdirSync(this.directory)) {
      const m = pattern.exec(file);
      if (!m) continue;
      if (m[3]) fs.rmSync(path.join(this.directory, file), { force: true }); // interrupted build
      else found.push({ file: path.join(this.directory, file), start: Number(m[1]), count: Number(m[2]) });
    }
    // Longest cover first, so an interrupted merge keeps the merged segment.
    found.sort((a, b) => a.start - b.start || b.count - a.count);
    let cursor = 0;
    for (const f of found) {
      if (f.start < cursor || f.start > cursor) {
        // Contained in the previous segment (merge input), or beyond a gap:
        // derived data, safe to drop; the entries are still in .seq.
        fs.rmSync(f.file, { force: true });
        continue;
      }
      let seg;
      try {
        seg = Segment.open(f.file, this.entryBytes);
        if (seg.start !== f.start || seg.count !== f.count) throw new CorruptStoreError("name");
      } catch {
        seg?.close();
        fs.rmSync(f.file, { force: true });
        continue;
      }
      this.segments.push(seg);
      cursor = seg.end;
    }
  }
  get covered() {
    return this.segments.length ? this.segments.at(-1).end : 0;
  }
  /** Number of entries (the length of .seq). */
  get count() {
    return this.covered + this.mem.count;
  }
  /**
   * Recovery: brings the set to exactly `count` entries. Drops a suffix of
   * .seq (entries after the checkpoint are re-applied from the journal) and
   * loads the unsegmented tail into memory.
   */
  recover(count) {
    this.seq.truncate(count * this.entryBytes);
    while (this.segments.length && this.segments.at(-1).end > count) {
      const seg = this.segments.pop();
      seg.close();
      fs.rmSync(seg.file, { force: true });
    }
    this.mem = new MemTable(this.entryBytes);
    // A long unsegmented tail (a snapshot was just imported, or segments were
    // deleted) is turned into segments straight from .seq, which is durable
    // up to `count`, instead of being held in memory.
    while (count - this.covered >= 2 * this.flushEntries) {
      const start = this.covered,
        n = Math.min(1 << 20, count - start),
        writer = new SegmentWriter(this.#segmentFile(start, n), this.entryBytes, start, n);
      try {
        writer.write(sortEntries(this.read(start, n), this.entryBytes, n));
        writer.finish(this.syncWrites);
      } catch (error) {
        writer.abort();
        throw error;
      }
      this.segments.push(Segment.open(writer.file, this.entryBytes));
      this.#compact();
    }
    const CHUNK = 65536;
    for (let at = this.covered; at < count; at += CHUNK) {
      const n = Math.min(CHUNK, count - at);
      this.mem.add(this.seq.read(at * this.entryBytes, n * this.entryBytes));
    }
  }
  /** Appends whole entries (key ‖ value each). Not durable until sync(). */
  append(buffer) {
    if (buffer.length === 0) return;
    if (buffer.length % this.entryBytes !== 0) throw new StoreError("Partial entry");
    this.mem.add(buffer);
    this.seq.append(buffer);
  }
  /** The stored entry (key ‖ value) or null. */
  get(key) {
    key = toKey(key);
    this.stats.lookups++;
    const hit = this.mem.find(key);
    if (hit) return hit;
    for (let i = this.segments.length - 1; i >= 0; i--) {
      const found = this.segments[i].find(key, this.stats);
      if (found) return found;
    }
    return null;
  }
  has(key) {
    return this.get(key) !== null;
  }
  /** Entries [from, from+n) in chain order. */
  read(from, n) {
    return this.seq.read(from * this.entryBytes, n * this.entryBytes);
  }
  sync() {
    this.seq.sync();
  }
  /**
   * Moves the memory table into a sorted segment once it is large enough
   * (always when `force`), then merges tiers. Call only when .seq is durable
   * up to `count` (after a checkpoint).
   */
  flush({ force = false, chunkEntries = 1 << 20 } = {}) {
    while (this.mem.count > 0 && (force || this.mem.count >= this.flushEntries)) {
      const start = this.covered,
        n = Math.min(this.mem.count, chunkEntries),
        // The memory table is in chain order, so its first n entries are seq[start, start+n).
        sorted = sortEntries(this.mem.entries, this.entryBytes, n),
        writer = new SegmentWriter(this.#segmentFile(start, n), this.entryBytes, start, n);
      try {
        writer.write(sorted);
        writer.finish(this.syncWrites);
      } catch (error) {
        writer.abort();
        throw error;
      }
      this.segments.push(Segment.open(writer.file, this.entryBytes));
      const rest = this.mem.count - n,
        tail = Buffer.from(this.mem.entries.subarray(n * this.entryBytes, (n + rest) * this.entryBytes));
      this.mem = new MemTable(this.entryBytes);
      this.mem.add(tail);
      this.#compact();
    }
  }
  #tier(count) {
    let tier = 0;
    for (let size = this.flushEntries; count >= size * this.fanIn; size *= this.fanIn) tier++;
    return tier;
  }
  #compact() {
    for (;;) {
      const n = this.segments.length;
      if (n < this.fanIn) return;
      const group = this.segments.slice(n - this.fanIn),
        tier = this.#tier(group.at(-1).count);
      if (!group.every((s) => this.#tier(s.count) <= tier)) return;
      this.#merge(group);
    }
  }
  #merge(group) {
    const start = group[0].start,
      count = group.reduce((sum, s) => sum + s.count, 0),
      eb = this.entryBytes,
      writer = new SegmentWriter(this.#segmentFile(start, count), eb, start, count);
    try {
      const cursors = group.map((seg) => {
        const it = seg.chunks();
        const first = it.next();
        return { it, buffer: first.done ? null : first.value, at: 0 };
      });
      const out = Buffer.allocUnsafe(16384 * eb);
      let filled = 0;
      for (;;) {
        let best = null;
        for (const c of cursors) {
          if (!c.buffer) continue;
          if (!best || c.buffer.compare(best.buffer, best.at, best.at + KEY, c.at, c.at + KEY) < 0) best = c;
        }
        if (!best) break;
        best.buffer.copy(out, filled, best.at, best.at + eb);
        filled += eb;
        best.at += eb;
        if (best.at >= best.buffer.length) {
          const next = best.it.next();
          best.buffer = next.done ? null : next.value;
          best.at = 0;
        }
        if (filled === out.length) {
          writer.write(out);
          filled = 0;
        }
      }
      if (filled) writer.write(out.subarray(0, filled));
      writer.finish(this.syncWrites);
    } catch (error) {
      writer.abort();
      throw error;
    }
    // The merged segment is durable; only now are its inputs removed.
    const merged = Segment.open(writer.file, eb);
    this.segments.splice(this.segments.length - group.length, group.length, merged);
    for (const seg of group) {
      seg.close();
      fs.rmSync(seg.file, { force: true });
    }
  }
  /**
   * Full audit of the derived index against .seq: every segment body hash,
   * order, and that segment i holds exactly the entries seq[start, end).
   * O(n) reads; no proofs involved.
   */
  audit() {
    for (const seg of this.segments) {
      const hash = createHash("sha256");
      // Order-independent check that the segment is a permutation of its seq range.
      const a = Buffer.alloc(32),
        b = Buffer.alloc(32);
      let last = null;
      for (const chunk of seg.chunks()) {
        hash.update(chunk);
        for (let at = 0; at < chunk.length; at += this.entryBytes) {
          if (last && last.compare(chunk, at, at + KEY) >= 0)
            throw new CorruptStoreError(`Segment ${path.basename(seg.file)} is not strictly ordered`);
          last = Buffer.from(chunk.subarray(at, at + KEY));
          const d = createHash("sha256").update(chunk.subarray(at, at + this.entryBytes)).digest();
          for (let i = 0; i < 32; i++) a[i] ^= d[i];
        }
      }
      if (!hash.digest().equals(seg.bodyHash))
        throw new CorruptStoreError(`Segment ${path.basename(seg.file)} body does not match its seal`);
      for (let at = seg.start; at < seg.end; at += 16384) {
        const n = Math.min(16384, seg.end - at),
          chunk = this.read(at, n);
        for (let o = 0; o < chunk.length; o += this.entryBytes) {
          const d = createHash("sha256").update(chunk.subarray(o, o + this.entryBytes)).digest();
          for (let i = 0; i < 32; i++) b[i] ^= d[i];
        }
      }
      if (!a.equals(b))
        throw new CorruptStoreError(`Segment ${path.basename(seg.file)} does not match ${this.name}.seq`);
    }
  }
  get memoryBytes() {
    return this.mem.memoryBytes + this.segments.reduce((sum, s) => sum + s.memoryBytes, 0);
  }
  get diskBytes() {
    return this.seq.size + this.segments.reduce((sum, s) => sum + s.bytes, 0);
  }
  close() {
    this.seq.close();
    for (const seg of this.segments) seg.close();
  }
}
