// Low-level file primitives of the persistent store (docs/chain/storage-and-sync.md).
// Node standard library only.
//
//   FlatFile     an append-only file with an explicitly tracked length
//   frame/scan   checksummed record framing with a fail-closed tail policy
//   IndexedLog   variable-length records addressed by sequence number
//   atomicWrite  whole-file replacement (tmp, fsync, rename)
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";

export class StoreError extends Error {
  constructor(message) {
    super(message);
    this.name = "StoreError";
  }
}
/** Committed data is damaged or missing. Nothing is modified; the operator must decide. */
export class CorruptStoreError extends Error {
  constructor(message) {
    super(message);
    this.name = "CorruptStoreError";
  }
}

export const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};

export function writeFully(fd, buffer, position) {
  let done = 0;
  while (done < buffer.length)
    done += fs.writeSync(fd, buffer, done, buffer.length - done, position + done);
}
export function readFully(fd, length, position) {
  const out = Buffer.allocUnsafe(length);
  let have = 0;
  while (have < length) {
    const got = fs.readSync(fd, out, have, length - have, position + have);
    if (got === 0) throw new CorruptStoreError("Short read: a store file is shorter than recorded");
    have += got;
  }
  return out;
}

/** Whole-file replacement: a reader sees the old bytes or the new bytes, never a mixture. */
export function atomicWrite(file, bytes, { sync = true } = {}) {
  const tmp = `${file}.tmp`,
    fd = fs.openSync(tmp, "w");
  try {
    writeFully(fd, Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes), 0);
    if (sync) fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
  if (sync) syncDirectory(path.dirname(file));
}
/** Best effort: Windows cannot fsync a directory. */
export function syncDirectory(directory) {
  let fd;
  try {
    fd = fs.openSync(directory, "r");
    fs.fsyncSync(fd);
  } catch {
  } finally {
    if (fd !== undefined)
      try {
        fs.closeSync(fd);
      } catch {}
  }
}

export class FlatFile {
  constructor(file) {
    this.file = file;
    this.fd = fs.openSync(file, fs.existsSync(file) ? "r+" : "w+");
    this.size = fs.fstatSync(this.fd).size;
  }
  append(buffer) {
    const offset = this.size;
    writeFully(this.fd, buffer, offset);
    this.size += buffer.length;
    return offset;
  }
  read(offset, length) {
    if (offset < 0 || offset + length > this.size)
      throw new CorruptStoreError(`Read past the end of ${path.basename(this.file)}`);
    return readFully(this.fd, length, offset);
  }
  /** Drops a suffix. Growing is never allowed: a file shorter than recorded is corruption. */
  truncate(size) {
    if (size > this.size)
      throw new CorruptStoreError(
        `${path.basename(this.file)} is shorter (${this.size}) than the checkpoint records (${size})`,
      );
    if (size < this.size) {
      fs.ftruncateSync(this.fd, size);
      this.size = size;
    }
  }
  sync() {
    fs.fsyncSync(this.fd);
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

// ---------------------------------------------------------------------------
// Record framing: magic(4) | u32 length | payload | SHA-256(magic ‖ length ‖ payload)
// ---------------------------------------------------------------------------
export const FRAME_OVERHEAD = 40;
export function frame(magic, payload) {
  const head = Buffer.alloc(8);
  head.write(magic, 0, 4, "latin1");
  head.writeUInt32LE(payload.length, 4);
  return Buffer.concat([head, payload, sha256(head, payload)]);
}
/** Reads and checks the record at `offset`; null when it is not a complete valid record. */
export function readFrame(flat, offset, magic, maxPayload) {
  if (offset + FRAME_OVERHEAD > flat.size) return null;
  const head = flat.read(offset, 8);
  if (head.toString("latin1", 0, 4) !== magic) return null;
  const length = head.readUInt32LE(4);
  if (length > maxPayload || offset + FRAME_OVERHEAD + length > flat.size) return null;
  const rest = flat.read(offset + 8, length + 32),
    payload = rest.subarray(0, length);
  if (!sha256(head, payload).equals(rest.subarray(length))) return null;
  return { payload, end: offset + FRAME_OVERHEAD + length };
}
/**
 * Is there any complete valid record after `offset`? Used to tell an
 * interrupted append (nothing valid follows) from damage in the middle of
 * committed data (something valid follows).
 */
export function validFrameAfter(flat, offset, magic, maxPayload) {
  const CHUNK = 1 << 20,
    needle = Buffer.from(magic, "latin1");
  for (let at = offset + 1; at + FRAME_OVERHEAD <= flat.size; ) {
    const chunk = flat.read(at, Math.min(CHUNK, flat.size - at));
    let i = chunk.indexOf(needle);
    while (i !== -1) {
      if (readFrame(flat, at + i, magic, maxPayload)) return true;
      i = chunk.indexOf(needle, i + 1);
    }
    if (at + chunk.length >= flat.size) break;
    at += chunk.length - 3; // a magic may straddle two chunks
  }
  return false;
}

// ---------------------------------------------------------------------------
// IndexedLog: small JSON records by sequence number (tape, launches).
// data: u32 length | bytes ...      index: u64 END offset per record
// Derived data: always truncated to the checkpoint's count and rebuilt from the journal.
// ---------------------------------------------------------------------------
export class IndexedLog {
  /** @param base  sequence numbers at or below `base` are not held (snapshot start) */
  constructor(directory, name, base = 0) {
    this.data = new FlatFile(path.join(directory, `${name}.dat`));
    this.index = new FlatFile(path.join(directory, `${name}.idx`));
    this.base = base;
  }
  /** Number of records ever appended on this chain (held or not). */
  get count() {
    return this.base + Math.floor(this.index.size / 8);
  }
  #end(local) {
    return local === 0 ? 0 : Number(this.index.read((local - 1) * 8, 8).readBigUInt64LE());
  }
  append(buffer) {
    const head = Buffer.alloc(4);
    head.writeUInt32LE(buffer.length);
    this.data.append(Buffer.concat([head, buffer]));
    const end = Buffer.alloc(8);
    end.writeBigUInt64LE(BigInt(this.data.size));
    this.index.append(end);
  }
  /** Record number `seq` (1-based), or null. */
  get(seq) {
    const local = seq - this.base;
    if (!Number.isSafeInteger(local) || local < 1 || local > this.index.size / 8) return null;
    const start = this.#end(local - 1),
      end = this.#end(local);
    return this.data.read(start + 4, end - start - 4);
  }
  truncate(count) {
    const local = count - this.base;
    if (local < 0) throw new CorruptStoreError("Indexed log is behind its base");
    this.index.truncate(Math.floor(this.index.size / 8) * 8); // a torn index entry
    this.index.truncate(local * 8);
    this.data.truncate(this.#end(local));
  }
  sync() {
    this.data.sync();
    this.index.sync();
  }
  close() {
    this.data.close();
    this.index.close();
  }
  get bytes() {
    return this.data.size + this.index.size;
  }
}
