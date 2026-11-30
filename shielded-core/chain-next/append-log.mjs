// Crash-safe append-only record log.
//
// Record framing (all integers little-endian):
//   magic "LNR1" (4) | payload length u32 (4) | payload | SHA-256(magic||length||payload) (32)
//
// Durability rule: append() returns only after the bytes are written and, with
// sync enabled (default), fsync'd. Callers must not acknowledge, sign or gossip
// anything that depends on a record before append() has returned.
//
// Recovery rule on open: records are validated from the start. At the first
// invalid byte the remainder is classified:
//   - no complete valid record can be found anywhere after it, and it is no
//     longer than maxTornBytes  -> torn tail of an interrupted append. The bytes
//     are preserved in a sidecar file and the log is truncated to the last
//     valid record.
//   - otherwise -> corruption of committed data. The file is left untouched and
//     CorruptLogError is thrown. Committed records are never discarded silently.
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";

const MAGIC = Buffer.from("LNR1");
const HEADER = 8;
const DIGEST = 32;
export const RECORD_OVERHEAD = HEADER + DIGEST;

export class CorruptLogError extends Error {
  constructor(message, offset) {
    super(message);
    this.name = "CorruptLogError";
    this.offset = offset;
  }
}

function digestOf(header, payload) {
  return createHash("sha256").update(header).update(payload).digest();
}

export function frame(payload) {
  const out = Buffer.alloc(RECORD_OVERHEAD + payload.length);
  MAGIC.copy(out);
  out.writeUInt32LE(payload.length, 4);
  out.set(payload, HEADER);
  digestOf(out.subarray(0, HEADER), payload).copy(out, HEADER + payload.length);
  return out;
}

function writeAll(fd, buffer, position) {
  let written = 0;
  while (written < buffer.length)
    written += fs.writeSync(
      fd,
      buffer,
      written,
      buffer.length - written,
      position + written,
    );
}

// Sequential reader with a sliding window so a large log is never loaded whole.
class Reader {
  constructor(fd, size, offset) {
    this.fd = fd;
    this.size = size;
    this.offset = offset; // file offset of window[0]
    this.window = Buffer.alloc(0);
  }
  // Makes up to n bytes available at the current offset; returns what exists.
  peek(n) {
    if (this.window.length < n) {
      const want = Math.min(
        Math.max(n, 1 << 20),
        this.size - this.offset,
      );
      if (want > this.window.length) {
        const grown = Buffer.alloc(want);
        this.window.copy(grown);
        let have = this.window.length;
        while (have < want) {
          const got = fs.readSync(
            this.fd,
            grown,
            have,
            want - have,
            this.offset + have,
          );
          if (got === 0) break;
          have += got;
        }
        this.window = grown.subarray(0, have);
      }
    }
    return this.window.subarray(0, Math.min(n, this.window.length));
  }
  skip(n) {
    this.window = this.window.subarray(n);
    this.offset += n;
  }
}

// Returns the payload of the valid record at the start of `bytes`, or null.
function parseAt(bytes, maxRecordBytes) {
  if (bytes.length < HEADER || !bytes.subarray(0, 4).equals(MAGIC)) return null;
  const length = bytes.readUInt32LE(4);
  if (length > maxRecordBytes || bytes.length < RECORD_OVERHEAD + length)
    return null;
  const payload = bytes.subarray(HEADER, HEADER + length);
  return digestOf(bytes.subarray(0, HEADER), payload).equals(
    bytes.subarray(HEADER + length, RECORD_OVERHEAD + length),
  )
    ? payload
    : null;
}

export class AppendLog {
  // options:
  //   maxRecordBytes  hard bound on one payload (bounded parsing)
  //   maxTornBytes    largest tail that may be treated as a torn write
  //   sync            fsync after every append (default true)
  //   startOffset     begin validation at this record boundary (from a snapshot)
  //   onRecord(payload, offset)  called for every valid record during open
  //   repair          truncate a torn tail (default true); false => throw instead
  static open(file, options = {}) {
    const {
      maxRecordBytes = 16 * 1024 * 1024,
      maxTornBytes = maxRecordBytes + RECORD_OVERHEAD,
      sync = true,
      startOffset = 0,
      onRecord = () => {},
      repair = true,
    } = options;
    if (!fs.existsSync(file)) fs.closeSync(fs.openSync(file, "wx", 0o600));
    const fd = fs.openSync(file, "r+");
    try {
      const size = fs.fstatSync(fd).size;
      if (!Number.isSafeInteger(startOffset) || startOffset < 0 || startOffset > size)
        throw new CorruptLogError("Start offset is beyond the log", startOffset);
      const reader = new Reader(fd, size, startOffset);
      let records = 0;
      for (;;) {
        if (reader.offset === size) break;
        const head = reader.peek(HEADER);
        let payload = null;
        if (head.length === HEADER && head.subarray(0, 4).equals(MAGIC)) {
          const length = head.readUInt32LE(4);
          if (length <= maxRecordBytes)
            payload = parseAt(
              reader.peek(RECORD_OVERHEAD + length),
              maxRecordBytes,
            );
        }
        if (payload === null) break;
        onRecord(Buffer.from(payload), reader.offset);
        reader.skip(RECORD_OVERHEAD + payload.length);
        records++;
      }
      const end = reader.offset;
      const recovery = {
        records,
        validBytes: end,
        truncatedBytes: 0,
        tornFile: null,
      };
      if (end < size) {
        const tailLength = size - end;
        // A resume offset that does not lead to a single valid record proves
        // nothing about record boundaries; never truncate on that basis.
        if (startOffset > 0 && records === 0)
          throw new CorruptLogError(
            "No valid record at the resume offset; replay from the start",
            end,
          );
        if (tailLength > maxTornBytes)
          throw new CorruptLogError(
            "Invalid record is too far from the end of the log to be a torn write",
            end,
          );
        const tail = Buffer.alloc(tailLength);
        let have = 0;
        while (have < tailLength) {
          const got = fs.readSync(fd, tail, have, tailLength - have, end + have);
          if (got === 0) break;
          have += got;
        }
        // Any complete valid record after the damage means committed data
        // follows it: that is corruption, not an interrupted append.
        for (
          let at = tail.indexOf(MAGIC, 1);
          at !== -1;
          at = tail.indexOf(MAGIC, at + 1)
        )
          if (parseAt(tail.subarray(at), maxRecordBytes) !== null)
            throw new CorruptLogError(
              "Invalid record is followed by a valid record",
              end,
            );
        if (!repair)
          throw new CorruptLogError("Log has an incomplete final record", end);
        const tornFile = `${file}.torn-${end}`;
        const tornFd = fs.openSync(tornFile, "w", 0o600);
        try {
          writeAll(tornFd, tail, 0);
          fs.fsyncSync(tornFd);
        } finally {
          fs.closeSync(tornFd);
        }
        fs.ftruncateSync(fd, end);
        fs.fsyncSync(fd);
        recovery.truncatedBytes = tailLength;
        recovery.tornFile = tornFile;
      }
      return {
        log: new AppendLog(file, fd, end, { maxRecordBytes, sync }),
        recovery,
      };
    } catch (error) {
      fs.closeSync(fd);
      throw error;
    }
  }

  constructor(file, fd, end, { maxRecordBytes, sync }) {
    this.file = file;
    this.fd = fd;
    this.end = end;
    this.maxRecordBytes = maxRecordBytes;
    this.syncEveryAppend = sync;
    this.failed = false;
  }

  // Appends one or more records with a single write and (if enabled) a single
  // fsync. Returns the offset of the first record.
  append(...payloads) {
    if (this.fd === null) throw Error("Log is closed");
    if (this.failed)
      throw Error("Log is in a failed state; reopen it to run recovery");
    for (const payload of payloads)
      if (!(payload instanceof Uint8Array) || payload.length > this.maxRecordBytes)
        throw Error("Record exceeds the configured bound");
    const bytes =
      payloads.length === 1
        ? frame(payloads[0])
        : Buffer.concat(payloads.map(frame));
    const offset = this.end;
    try {
      writeAll(this.fd, bytes, offset);
      if (this.syncEveryAppend) fs.fsyncSync(this.fd);
    } catch (error) {
      this.failed = true; // the tail is now unknown; only recovery may decide
      throw error;
    }
    this.end += bytes.length;
    return offset;
  }
  sync() {
    if (this.fd !== null) fs.fsyncSync(this.fd);
  }
  close() {
    if (this.fd === null) return;
    fs.closeSync(this.fd);
    this.fd = null;
  }
}

// Whole-file replacement: write to a temporary name, fsync, then rename over
// the target. A crash leaves either the old file or the new file, never a mix.
// (Directory fsync is attempted where the platform allows it; Windows does not.)
export function atomicWrite(file, bytes) {
  const temporary = `${file}.tmp`;
  const fd = fs.openSync(temporary, "w", 0o600);
  try {
    writeAll(fd, bytes, 0);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(temporary, file);
  try {
    const dir = fs.openSync(path.dirname(file), "r");
    try {
      fs.fsyncSync(dir);
    } finally {
      fs.closeSync(dir);
    }
  } catch {
    /* best effort: not supported on Windows */
  }
}

// Reads a file written as a sequence of framed records; null if any is invalid.
export function readFramed(file, maxBytes = 1 << 30) {
  if (!fs.existsSync(file)) return null;
  if (fs.statSync(file).size > maxBytes) return null;
  let bytes = fs.readFileSync(file);
  const payloads = [];
  while (bytes.length) {
    const payload = parseAt(bytes, maxBytes);
    if (payload === null) return null;
    payloads.push(payload);
    bytes = bytes.subarray(RECORD_OVERHEAD + payload.length);
  }
  return payloads;
}
