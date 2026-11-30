// Lathen BFT v1: bounded transaction pool of one node.
//
// Pure data structure: no I/O, no timers; the clock
// is passed in. Admission (pre-checks, then proof verification) is done by
// the caller (js/consensus-node.mjs) BEFORE `add`; this file only holds what
// was admitted.
//
// Rules:
//   - de-duplicated by transaction id;
//   - bounded by count and by bytes; when full, expired entries are dropped
//     first, and if it is still full the NEW transaction is refused (no
//     eviction of unexpired transactions: a flood cannot push out older ones);
//   - every entry expires `ttlMs` after admission;
//   - `revalidate` drops everything the current ledger state now refuses
//     (included, nullifier spent, root out of the window, expiry passed);
//   - `take` returns the oldest entries first; the block's internal order is
//     NOT chosen here, it is fixed by the consensus ordering rule.
export const MEMPOOL_DEFAULTS = Object.freeze({
  maxTransactions: 256,
  maxBytes: 256 * 1024 * 1024,
  ttlMs: 10 * 60 * 1000,
});

export class Mempool {
  constructor({ maxTransactions, maxBytes, ttlMs } = {}) {
    this.maxTransactions = maxTransactions ?? MEMPOOL_DEFAULTS.maxTransactions;
    this.maxBytes = maxBytes ?? MEMPOOL_DEFAULTS.maxBytes;
    this.ttlMs = ttlMs ?? MEMPOOL_DEFAULTS.ttlMs;
    for (const name of ["maxTransactions", "maxBytes", "ttlMs"])
      if (!Number.isSafeInteger(this[name]) || this[name] < 1) throw Error(`Mempool limit ${name} must be a positive integer`);
    this.entries = new Map(); // id -> { id, transaction, bytes, admittedAt, gossipedAt }
    this.bytes = 0;
  }
  get size() {
    return this.entries.size;
  }
  has(id) {
    return this.entries.has(id);
  }
  /** Whether a transaction of `bytes` could be added now (after dropping expired entries). */
  room(bytes, now) {
    if (this.entries.size >= this.maxTransactions || this.bytes + bytes > this.maxBytes) this.expire(now);
    return bytes <= this.maxBytes && this.entries.size < this.maxTransactions && this.bytes + bytes <= this.maxBytes;
  }
  /** @returns "added" | "duplicate" | "full" */
  add(id, transaction, bytes, now) {
    if (this.entries.has(id)) return "duplicate";
    if (!this.room(bytes, now)) return "full";
    this.entries.set(id, { id, transaction, bytes, admittedAt: now, gossipedAt: now });
    this.bytes += bytes;
    return "added";
  }
  remove(id) {
    const entry = this.entries.get(id);
    if (!entry) return false;
    this.entries.delete(id);
    this.bytes -= entry.bytes;
    return true;
  }
  expire(now) {
    let dropped = 0;
    for (const entry of [...this.entries.values()])
      if (now - entry.admittedAt >= this.ttlMs) dropped += this.remove(entry.id) ? 1 : 0;
    return dropped;
  }
  /** Drops every entry for which `check(transaction)` throws. Returns the number dropped. */
  revalidate(check, now, onDrop = null) {
    let dropped = this.expire(now);
    for (const entry of [...this.entries.values()]) {
      try {
        check(entry.transaction);
      } catch (error) {
        this.remove(entry.id);
        dropped++;
        // The caller may keep the reason (the submitter is then answered with it).
        try {
          onDrop?.(entry.id, error);
        } catch {}
      }
    }
    return dropped;
  }
  /** The `limit` oldest transactions (admission order). */
  take(limit) {
    const out = [];
    for (const entry of this.entries.values()) {
      if (out.length >= limit) break;
      out.push(entry.transaction);
    }
    return out;
  }
  /** Up to `limit` entries ({ id, transaction }) not relayed for `intervalMs`; marks them as relayed now. */
  dueForGossip(now, intervalMs, limit) {
    const out = [];
    for (const entry of this.entries.values()) {
      if (out.length >= limit) break;
      if (now - entry.gossipedAt >= intervalMs) {
        entry.gossipedAt = now;
        out.push({ id: entry.id, transaction: entry.transaction });
      }
    }
    return out;
  }
}
