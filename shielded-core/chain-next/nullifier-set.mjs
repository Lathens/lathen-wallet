// Set of 32-byte values (nullifiers, and the note
// commitment uniqueness set) with a compact in-memory index and an append-only
// durable log.
import path from "node:path";
import { AppendLog } from "./append-log.mjs";
import { HASH_BYTES, isZero } from "./hashing.mjs";

const asBuffer = (key) => {
  if (!(key instanceof Uint8Array) || key.length !== HASH_BYTES)
    throw Error("Invalid 32-byte key");
  return Buffer.isBuffer(key)
    ? key
    : Buffer.from(key.buffer, key.byteOffset, HASH_BYTES);
};

// Open-addressing table in one flat Buffer: 32 bytes per slot plus a 1-byte
// occupancy flag, load factor <= 0.5, so 66-132 bytes per stored value and no
// per-entry JS object. Keys are hash outputs, so their first four bytes are
// used directly as the probe start. (Only values that passed proof
// verification are ever inserted, so clustering cannot be forced cheaply.)
export class HashSet32 {
  constructor(initialSlots = 1024) {
    if (!Number.isInteger(initialSlots) || initialSlots < 2 || (initialSlots & (initialSlots - 1)) !== 0)
      throw Error("Slot count must be a power of two");
    this.slots = initialSlots;
    this.table = Buffer.alloc(initialSlots * HASH_BYTES);
    this.used = new Uint8Array(initialSlots);
    this.size = 0;
  }
  #find(key) {
    const mask = this.slots - 1;
    let slot = key.readUInt32LE(0) & mask;
    for (;;) {
      if (this.used[slot] === 0) return ~slot;
      const offset = slot * HASH_BYTES;
      if (this.table.compare(key, 0, HASH_BYTES, offset, offset + HASH_BYTES) === 0)
        return slot;
      slot = (slot + 1) & mask;
    }
  }
  has(key) {
    return this.#find(asBuffer(key)) >= 0;
  }
  // Returns false (and changes nothing) if the key is already present.
  add(key) {
    key = asBuffer(key);
    let slot = this.#find(key);
    if (slot >= 0) return false;
    if ((this.size + 1) * 2 > this.slots) {
      this.#grow();
      slot = this.#find(key);
    }
    slot = ~slot;
    this.table.set(key, slot * HASH_BYTES);
    this.used[slot] = 1;
    this.size++;
    return true;
  }
  #grow() {
    if (this.slots >= 2 ** 30) throw Error("In-memory set limit reached");
    const old = this;
    const next = new HashSet32(this.slots * 2);
    for (let slot = 0; slot < old.slots; slot++)
      if (old.used[slot])
        next.add(old.table.subarray(slot * HASH_BYTES, (slot + 1) * HASH_BYTES));
    this.slots = next.slots;
    this.table = next.table;
    this.used = next.used;
  }
  // Deterministic (sorted) concatenation, independent of insertion order.
  sortedBytes() {
    const keys = [];
    for (let slot = 0; slot < this.slots; slot++)
      if (this.used[slot])
        keys.push(this.table.subarray(slot * HASH_BYTES, (slot + 1) * HASH_BYTES));
    keys.sort(Buffer.compare);
    return Buffer.concat(keys);
  }
  get memoryBytes() {
    return this.table.length + this.used.length;
  }
  // Loads a strictly increasing concatenation produced by sortedBytes().
  static fromSortedBytes(bytes) {
    if (bytes.length % HASH_BYTES !== 0) throw Error("Invalid set encoding");
    const count = bytes.length / HASH_BYTES;
    let slots = 1024;
    while (slots < count * 2) slots *= 2;
    const set = new HashSet32(slots);
    for (let i = 0; i < count; i++) {
      const key = bytes.subarray(i * HASH_BYTES, (i + 1) * HASH_BYTES);
      if (
        i > 0 &&
        Buffer.compare(bytes.subarray((i - 1) * HASH_BYTES, i * HASH_BYTES), key) >= 0
      )
        throw Error("Set encoding is not strictly sorted");
      set.add(key);
    }
    return set;
  }
}

// Validates a batch against a set without modifying it.
export function checkBatch(set, keys, what) {
  const seen = new Set();
  for (const key of keys) {
    const buffer = asBuffer(key);
    if (isZero(buffer)) throw Error(`All-zero ${what} is not allowed`);
    const hex = buffer.toString("hex");
    if (seen.has(hex)) throw Error(`Repeated ${what} in batch`);
    seen.add(hex);
    if (set.has(buffer)) throw Error(`${what} already present`);
  }
}

// Durable nullifier set. One log record per batch (per block):
//   version u8 = 1 | batch id u64 (block height) | 32-byte values...
// A batch is atomic: after a crash either the whole batch is present or none of
// it (the torn record is dropped by AppendLog recovery).
export class PersistentNullifierSet {
  static open(directory, { sync = true, maxBatch = 65536, file = "nullifiers.log" } = {}) {
    const set = new PersistentNullifierSet();
    set.maxBatch = maxBatch;
    set.index = new HashSet32();
    set.lastBatch = 0;
    const { log, recovery } = AppendLog.open(path.join(directory, file), {
      sync,
      maxRecordBytes: 9 + maxBatch * HASH_BYTES,
      onRecord(payload) {
        if (
          payload.length < 9 ||
          payload[0] !== 1 ||
          (payload.length - 9) % HASH_BYTES !== 0
        )
          throw Error("Invalid nullifier batch record");
        const batch = Number(payload.readBigUInt64LE(1));
        if (batch <= set.lastBatch) throw Error("Nullifier batches out of order");
        for (let o = 9; o < payload.length; o += HASH_BYTES)
          if (!set.index.add(payload.subarray(o, o + HASH_BYTES)))
            throw Error("Nullifier log contains a double spend");
        set.lastBatch = batch;
      },
    });
    set.log = log;
    set.recovery = recovery;
    return set;
  }
  get size() {
    return this.index.size;
  }
  has(nullifier) {
    return this.index.has(nullifier);
  }
  // Throws without changing anything if any value is zero, repeated or spent.
  addBatch(batch, nullifiers) {
    if (!Number.isSafeInteger(batch) || batch <= this.lastBatch)
      throw Error("Batch id must increase");
    if (nullifiers.length > this.maxBatch) throw Error("Batch too large");
    checkBatch(this.index, nullifiers, "nullifier");
    const payload = Buffer.alloc(9 + nullifiers.length * HASH_BYTES);
    payload[0] = 1;
    payload.writeBigUInt64LE(BigInt(batch), 1);
    nullifiers.forEach((n, i) => payload.set(n, 9 + i * HASH_BYTES));
    this.log.append(payload); // durable before the in-memory index changes
    for (const n of nullifiers) this.index.add(n);
    this.lastBatch = batch;
  }
  close() {
    this.log.close();
  }
}
