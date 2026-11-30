// Lathen BFT v1: the validator's write-ahead log and signing state.
//
// See docs/chain/consensus-implementation.md.
//
// Safety rule this file exists for: a validator must NEVER sign two different
// messages for one (height, round, step). Every signed message is appended
// here, checksummed and fsync'd, BEFORE it is sent; after a crash the same
// messages are read back and re-sent, never different ones.
//
// Layout of the signing-state directory (one per validator key, NEVER copied
// between machines, NEVER restored from a backup while the key is in use):
//   signing-state.json     { format, chainId, genesisHash, validator, highestHeight }
//   height-<h>.wal         append-only log (chain-next/append-log.mjs) of the
//                          messages signed at height h
//
// Fail-closed rules:
//   - no signing-state.json: refuse, unless the caller passes `init: true`
//     (first start of a key that has never signed on this chain);
//   - signing-state.json unreadable, or for another chain / genesis / key: refuse;
//   - a log with damage that is not a torn final record: refuse (CorruptLogError);
//   - asked for a height BELOW highestHeight (the ledger was rolled back or
//     restored from an older copy): `load` reports `mustNotSign`, and the node
//     follows without voting until the chain is past that height;
//   - highestHeight says this key signed at the requested height but that
//     height's log is missing: `mustNotSign`.
// A torn FINAL record is safe to drop: its fsync never returned, so the
// message it held was never sent.
import fs from "node:fs";
import path from "node:path";
import { AppendLog } from "../chain-next/append-log.mjs";

export const SIGNING_STATE_FORMAT = "lathen-signing-state/1";
const STATE_FILE = "signing-state.json";
const walName = (height) => `height-${height}.wal`;
const WAL_NAME = /^height-(\d{1,15})\.wal$/;

function writeAtomic(file, text) {
  const temporary = `${file}.tmp`;
  const fd = fs.openSync(temporary, "w", 0o600);
  try {
    fs.writeSync(fd, text);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(temporary, file);
}

export class FileWal {
  /**
   * @param identity  { chainId, genesisHash, validator } (validator = validator id, hex)
   * @param options.init  create the signing state if (and only if) there is none
   */
  static open(directory, identity, { init = false, maxRecordBytes = 64 * 1024 * 1024, sync = true } = {}) {
    if (typeof directory !== "string" || !directory) throw Error("A signing-state directory is required");
    const file = path.join(directory, STATE_FILE);
    let state;
    if (!fs.existsSync(file)) {
      const leftovers = fs.existsSync(directory) ? fs.readdirSync(directory).filter((name) => WAL_NAME.test(name)) : [];
      if (init !== true || leftovers.length)
        throw Error(
          "Refusing to sign: this validator has no signing state (signing-state.json). Initialise it explicitly ONLY for a key that has never signed on this chain",
        );
      fs.mkdirSync(directory, { recursive: true });
      state = { format: SIGNING_STATE_FORMAT, ...identity, highestHeight: 0 };
      writeAtomic(file, JSON.stringify(state) + "\n");
    } else {
      try {
        state = JSON.parse(fs.readFileSync(file, "utf8"));
      } catch {
        throw Error("Refusing to sign: the signing state is corrupt; do not delete it, investigate");
      }
      if (
        state?.format !== SIGNING_STATE_FORMAT ||
        state.chainId !== identity.chainId ||
        state.genesisHash !== identity.genesisHash ||
        state.validator !== identity.validator ||
        !Number.isSafeInteger(state.highestHeight) ||
        state.highestHeight < 0
      )
        throw Error("Refusing to sign: the signing state is corrupt or belongs to another chain or validator key");
    }
    return new FileWal(directory, state, { maxRecordBytes, sync });
  }
  constructor(directory, state, options) {
    this.directory = directory;
    this.state = state;
    this.options = options;
    this.current = null; // { height, log }
  }
  get highestHeight() {
    return this.state.highestHeight;
  }
  /**
   * Opens the log of `height` and returns { records, mustNotSign }. Throws on
   * a corrupt log (the node must not start as a validator).
   */
  load(height) {
    this.#close();
    const file = path.join(this.directory, walName(height));
    if (height < this.state.highestHeight || (height === this.state.highestHeight && !fs.existsSync(file)))
      return { records: [], mustNotSign: true };
    const records = [];
    const { log } = AppendLog.open(file, {
      maxRecordBytes: this.options.maxRecordBytes,
      sync: this.options.sync,
      onRecord: (payload) => records.push(JSON.parse(payload.toString("utf8"))),
    });
    this.current = { height, log };
    return { records, mustNotSign: false };
  }
  /** Durable (fsync'd) before it returns. Throws if it cannot be made durable. */
  append(height, record) {
    if (!this.current || this.current.height !== height) throw Error("Write-ahead log is not open for that height");
    if (height > this.state.highestHeight) {
      this.state = { ...this.state, highestHeight: height };
      writeAtomic(path.join(this.directory, STATE_FILE), JSON.stringify(this.state) + "\n");
    }
    this.current.log.append(Buffer.from(JSON.stringify(record), "utf8"));
  }
  /** Removes the logs of heights below `height` (their blocks are final in the ledger). */
  prune(height) {
    for (const name of fs.readdirSync(this.directory)) {
      const match = WAL_NAME.exec(name);
      if (match && Number(match[1]) < height) fs.rmSync(path.join(this.directory, name), { force: true });
      else if (/^height-\d+\.wal\.torn-\d+$/.test(name) && Number(name.split("-")[1].split(".")[0]) < height)
        fs.rmSync(path.join(this.directory, name), { force: true });
    }
  }
  #close() {
    if (this.current) {
      try {
        this.current.log.close();
      } catch {}
      this.current = null;
    }
  }
  close() {
    this.#close();
  }
}

/**
 * In-memory log with the same interface, for simulations. `store` survives a
 * simulated crash (it plays the disk); `crashAt` (a 1-based append count)
 * makes that append throw, either before ("lost") or after ("durable") the
 * record is stored - the two outcomes of a real crash around an fsync.
 */
export class MemoryWal {
  constructor(store = { highestHeight: 0, heights: new Map(), appends: 0 }) {
    this.store = store;
    this.crashAt = null;
    this.crashMode = "lost";
  }
  get highestHeight() {
    return this.store.highestHeight;
  }
  load(height) {
    if (height < this.store.highestHeight || (height === this.store.highestHeight && !this.store.heights.has(height)))
      return { records: [], mustNotSign: true };
    if (!this.store.heights.has(height)) this.store.heights.set(height, []);
    return { records: this.store.heights.get(height).map((text) => JSON.parse(text)), mustNotSign: false };
  }
  append(height, record) {
    const count = ++this.store.appends;
    if (this.crashAt === count && this.crashMode === "lost") throw new SimulatedCrash();
    if (height > this.store.highestHeight) this.store.highestHeight = height;
    if (!this.store.heights.has(height)) this.store.heights.set(height, []);
    this.store.heights.get(height).push(JSON.stringify(record));
    if (this.crashAt === count) throw new SimulatedCrash();
  }
  prune(height) {
    for (const h of [...this.store.heights.keys()]) if (h < height) this.store.heights.delete(h);
  }
  close() {}
}
export class SimulatedCrash extends Error {
  constructor() {
    super("simulated crash at a write-ahead-log append");
    this.name = "SimulatedCrash";
  }
}
