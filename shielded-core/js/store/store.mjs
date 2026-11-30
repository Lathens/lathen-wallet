// Persistent state store of a v4 node. Design and formats:
// docs/chain/storage-and-sync.md. Node standard library only.
//
// COMMIT POINT: the fsync of one block record in journal.dat. A block exists
// if and only if its record is complete there. Every other file is derived
// from the journal (state/*.seq, *.seg, tape, launches, journal.idx) or is
// written BEFORE the journal record and ignored unless referenced (proofs).
//
// CHECKPOINT.json (replaced atomically after every derived file has been
// fsync'd) records the small state at a block boundary: frontier, root
// window, digests, counts and file lengths. Recovery = load the checkpoint,
// cut every derived file back to the recorded length, re-apply the journal
// records after it. No proof is involved in recovery: the node verified
// those blocks before it wrote them.
//
// The store re-derives the note root, the nullifier digest, the registry
// root and the market root of every block it is given and refuses a block
// whose signed header says otherwise, so it cannot be driven into a state the
// header chain does not commit to.
import fs from "node:fs";
import path from "node:path";
import { canonical } from "../primitives.mjs";
import { taggedHash, decodeJournal } from "../v4-codec.mjs";
import { RootWindow, EMPTY_ROOT_HEX, DEPTH } from "../v4-tree.mjs";
import { suiteOfVersion } from "../statement-suite.mjs";
/**
 * The statement suite of a store: META.json records `statementVersion: 5` for a v5 chain and
 * nothing for v4 (so a v4 META.json is unchanged). Only the note-tree hash and the market
 * boundary depend on it; the root window holds no hashes.
 */
export const suiteOfMeta = (meta) => {
  const suite = suiteOfVersion(meta?.statementVersion ?? 4);
  if (!suite) throw new StoreError("Unknown statement version in META.json");
  return suite;
};
import {
  FlatFile,
  IndexedLog,
  StoreError,
  CorruptStoreError,
  atomicWrite,
  frame,
  readFrame,
  validFrameAfter,
  sha256,
  FRAME_OVERHEAD,
} from "./files.mjs";
import { KeySet } from "./keyset.mjs";
import { encodeCompactBlock } from "./compact.mjs";

export { StoreError, CorruptStoreError };
export class PrunedError extends StoreError {
  constructor(message) {
    super(message);
    this.name = "PrunedError";
  }
}

export const STORE_FORMAT = "lathen-store/v1";
export const SNAPSHOT_FORMAT = "lathen-snapshot/v1";
export const FILES = Object.freeze({
  meta: "META.json",
  checkpoint: "CHECKPOINT.json",
  lock: "LOCK",
  importing: "IMPORTING",
  journal: "journal.dat",
  journalIndex: "journal.idx",
  baseHeaders: "base-headers.json",
  state: "state",
  proofs: "proofs",
});
export const DEFAULT_TAGS = Object.freeze({
  nullifierFold: "Lathen/v4/nullifier-fold",
  assetFold: "Lathen/v4/registry-asset",
  feeFold: "Lathen/v4/registry-fee",
  registry: "Lathen/v4/registry",
});
export const ENTRY = Object.freeze({ leaf: 32, nullifier: 32, txid: 38, asset: 68, fee: 72, launched: 32 });
const JOURNAL_MAGIC = "LNJ1";
const PROOF_MAGIC = "LNP1";
const HEX32 = /^[0-9a-f]{64}$/;
const ZERO32 = Buffer.alloc(32);

const le64 = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
};
const le32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
};
const bin = (value, bytes, what) => {
  const out =
    typeof value === "string"
      ? Buffer.from(value, value.length === 2 * bytes && /^[0-9a-f]*$/.test(value) ? "hex" : "base64")
      : Buffer.isBuffer(value)
        ? value
        : value instanceof Uint8Array
          ? Buffer.from(value.buffer, value.byteOffset, value.length)
          : null;
  if (!out || out.length !== bytes) throw new StoreError(`Invalid ${what}`);
  return out;
};
const safe = (n) => Number.isSafeInteger(n) && n >= 0;

export const registryRootOf = (registry, tags = DEFAULT_TAGS) =>
  taggedHash(
    tags.registry,
    registry.assetDigest,
    le64(registry.assetCount),
    registry.feeDigest,
    le64(registry.feeCount),
  ).toString("hex");

/** Proofs are stored as raw bytes when they are canonical base64, as text otherwise. */
function encodeProofs(height, proofs) {
  const parts = [le32(height), le32(proofs.length)];
  for (const proof of proofs) {
    if (typeof proof !== "string") throw new StoreError("Invalid proof");
    let enc = 0,
      body = Buffer.from(proof, "utf8");
    if (proof.length > 0 && proof.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(proof)) {
      const raw = Buffer.from(proof, "base64");
      if (raw.toString("base64") === proof) {
        enc = 1;
        body = raw;
      }
    }
    parts.push(Buffer.from([enc]), le32(body.length), body);
  }
  return Buffer.concat(parts);
}
function decodeProofs(payload) {
  const count = payload.readUInt32LE(4),
    out = [];
  let at = 8;
  for (let i = 0; i < count; i++) {
    const enc = payload[at],
      length = payload.readUInt32LE(at + 1),
      body = payload.subarray(at + 5, at + 5 + length);
    out.push(enc === 1 ? body.toString("base64") : body.toString("utf8"));
    at += 5 + length;
  }
  if (at !== payload.length) throw new CorruptStoreError("Malformed proof record");
  return out;
}

function acquireLock(directory) {
  const file = path.join(directory, FILES.lock);
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = fs.openSync(file, "wx");
      fs.writeSync(fd, String(process.pid));
      fs.closeSync(fd);
      return file;
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
      let pid = NaN;
      try {
        pid = Number(fs.readFileSync(file, "utf8"));
      } catch {}
      let alive = false;
      if (Number.isSafeInteger(pid) && pid > 0)
        try {
          process.kill(pid, 0);
          alive = true;
        } catch (e) {
          alive = e.code === "EPERM";
        }
      if (alive) throw new StoreError(`Store is in use by process ${pid} (${file})`);
      fs.rmSync(file, { force: true }); // stale lock of a dead process
    }
  }
  throw new StoreError("Could not lock the store");
}

/** Digest of the consensus state at a block boundary; equal on every node at the same height. */
export function stateDigestOf(meta, s) {
  return sha256(
    Buffer.from(
      canonical({
        format: STORE_FORMAT,
        chainId: meta.chainId,
        genesisHash: meta.genesisHash,
        height: s.height,
        tip: s.tip,
        frontier: s.frontier,
        rootWindow: s.rootWindow.entries,
        nullifierDigest: s.nullifierDigest,
        nullifierCount: s.nullifierCount,
        noteCount: s.noteCount,
        registry: s.registry,
        market: s.market ? s.market.sha256 : null,
      }),
      "utf8",
    ),
  ).toString("hex");
}
export function writeCheckpointFile(directory, meta, state, sync = true) {
  state.stateDigest = stateDigestOf(meta, state);
  const body = canonical(state);
  atomicWrite(
    path.join(directory, FILES.checkpoint),
    JSON.stringify({ format: STORE_FORMAT, sha256: sha256(Buffer.from(body, "utf8")).toString("hex"), state: JSON.parse(body) }),
    { sync },
  );
}
function readCheckpointFile(directory) {
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(path.join(directory, FILES.checkpoint), "utf8"));
  } catch {
    throw new CorruptStoreError("CHECKPOINT.json is missing or unreadable");
  }
  if (
    doc?.format !== STORE_FORMAT ||
    !doc.state ||
    sha256(Buffer.from(canonical(doc.state), "utf8")).toString("hex") !== doc.sha256
  )
    throw new CorruptStoreError("CHECKPOINT.json fails its own checksum");
  return doc.state;
}
export const metaOf = (o) => ({
  format: STORE_FORMAT,
  chainId: o.chainId,
  genesisHash: o.genesisHash,
  domain: o.domain,
  genesisTip: o.genesisTip,
  envelopeBytes: o.envelopeBytes,
  journalBytes: o.journalBytes ?? 668,
  rootWindowCapacity: o.rootWindowCapacity,
  treeDepth: o.treeDepth ?? DEPTH,
  tags: { ...DEFAULT_TAGS, ...(o.tags ?? {}) },
  ...(o.statementVersion === 5 ? { statementVersion: 5 } : {}),
  // The genesis notes (the XLH allocation): leaves present at height 0. Recorded only when
  // there are any, so the META.json of a chain without a native coin is unchanged.
  ...(Array.isArray(o.genesisLeaves) && o.genesisLeaves.length ? { genesisNotes: genesisNotesOf(o.genesisLeaves, o.treeDepth ?? DEPTH, o.statementVersion) } : {}),
});
function genesisNotesOf(leaves, depth, statementVersion) {
  const frontier = new (suiteOfMeta({ statementVersion }).tree.Frontier)(depth);
  for (const leaf of leaves) {
    if (!HEX32.test(leaf)) throw new StoreError("Store option genesisLeaves must be 64-hex leaves");
    frontier.append(Buffer.from(leaf, "hex"));
  }
  return { count: leaves.length, root: frontier.rootHex() };
}
/** The note root at height 0: the genesis notes' root, or the empty tree's. */
export const genesisNoteRootOf = (meta) => meta.genesisNotes?.root ?? new (suiteOfMeta(meta).tree.Frontier)(meta.treeDepth ?? DEPTH).rootHex();

/**
 * Opens (or creates) the store in `directory`.
 *
 * Identity (required to create, checked against META.json afterwards):
 *   chainId, genesisHash, domain, genesisTip (the `previous` of block 1),
 *   envelopeBytes, rootWindowCapacity (genesis.rootWindow + 1)
 * Behaviour:
 *   market            market module (createMarketState … marketRoot, applyLaunch, applyPoolIntent) or null
 *   initialMarket     market state at height 0 (required with `market` when creating)
 *   sync              fsync at every commit point (default true)
 *   checkpointBlocks  blocks between automatic checkpoints (default 256)
 *   flushEntries      memory-table entries before a sorted segment is written (default 65536)
 *   snapshotInterval  keep a servable snapshot every this many blocks (0 = never)
 *   keepSnapshots     how many snapshot points to keep (default 2)
 *   pruneProofsAfter  null = archive (keep every proof); N = drop proofs older than N blocks
 *   proofSegmentBytes size at which a new proof file is started (default 64 MiB)
 *   hooks.step(name)  called at every write step (crash tests)
 */
export function openStore(directory, options = {}) {
  if (typeof directory !== "string" || !directory) throw new StoreError("A store directory is required");
  if (path.resolve(directory).split(path.sep).includes(".runtime"))
    throw new StoreError("Refusing to open a store inside a .runtime directory");
  fs.mkdirSync(directory, { recursive: true });
  const lock = acquireLock(directory);
  try {
    return new Store(directory, options, lock);
  } catch (error) {
    fs.rmSync(lock, { force: true });
    throw error;
  }
}

export class Store {
  #lock;
  constructor(directory, options, lock) {
    this.directory = directory;
    this.#lock = lock;
    this.sync = options.sync !== false;
    this.checkpointBlocks = options.checkpointBlocks ?? 256;
    this.flushEntries = options.flushEntries ?? 65536;
    this.snapshotInterval = options.snapshotInterval ?? 0;
    this.keepSnapshots = options.keepSnapshots ?? 2;
    this.pruneProofsAfter = options.pruneProofsAfter ?? null;
    this.proofSegmentBytes = options.proofSegmentBytes ?? 64 * 1024 * 1024;
    this.maxRecordBytes = options.maxRecordBytes ?? 256 * 1024 * 1024;
    this.hooks = options.hooks ?? null;
    this.marketApi = options.market ?? null;
    this.failed = false;
    this.closed = false;
    this.open = [];
    this.manifests = new Map();
    try {
      this.#open(options);
    } catch (error) {
      this.#closeFiles();
      throw error;
    }
  }

  // -------------------------------------------------------------------------
  // Open and recovery
  // -------------------------------------------------------------------------
  #open(options) {
    const dir = this.directory,
      metaFile = path.join(dir, FILES.meta);
    if (fs.existsSync(path.join(dir, FILES.importing)))
      throw new CorruptStoreError(
        "A snapshot import into this directory did not finish; delete the directory and import again",
      );
    if (!fs.existsSync(metaFile)) {
      // Leftovers of a creation that was interrupted before META.json are removed;
      // anything else means this is not a store directory.
      const leftover = (f) =>
        [FILES.checkpoint, FILES.state, FILES.proofs, "market-0.json"].includes(f) || f.endsWith(".tmp");
      const others = fs.readdirSync(dir).filter((f) => f !== FILES.lock);
      if (
        others.some((f) => !leftover(f)) ||
        [FILES.state, FILES.proofs].some(
          (d) =>
            fs.existsSync(path.join(dir, d)) &&
            // An interrupted creation may have written the genesis leaves already.
            fs.readdirSync(path.join(dir, d)).some((f) => !(d === FILES.state && /^leaves\.seq(\.tmp)?$/.test(f))),
        )
      )
        throw new CorruptStoreError("Directory is not empty and holds no store (META.json missing)");
      for (const f of others) fs.rmSync(path.join(dir, f), { recursive: true, force: true });
      const meta = metaOf(options);
      for (const key of ["chainId", "domain", "genesisTip"])
        if (!HEX32.test(meta[key] ?? "")) throw new StoreError(`Store option ${key} is required`);
      if (typeof meta.genesisHash !== "string" || !/^[0-9a-f]{64,128}$/.test(meta.genesisHash))
        throw new StoreError("Store option genesisHash is required");
      if (!safe(meta.envelopeBytes) || !safe(meta.rootWindowCapacity) || meta.rootWindowCapacity < 1)
        throw new StoreError("Store options envelopeBytes and rootWindowCapacity are required");
      fs.mkdirSync(path.join(dir, FILES.state), { recursive: true });
      fs.mkdirSync(path.join(dir, FILES.proofs), { recursive: true });
      const frontier = new (suiteOfMeta(meta).tree.Frontier)(meta.treeDepth),
        window = new RootWindow(meta.rootWindowCapacity),
        genesisLeaves = meta.genesisNotes ? options.genesisLeaves : [];
      // Genesis notes: written to leaves.seq before the height-0 checkpoint that counts them.
      for (const leaf of genesisLeaves) frontier.append(Buffer.from(leaf, "hex"));
      if (genesisLeaves.length)
        atomicWrite(path.join(dir, FILES.state, "leaves.seq"), Buffer.concat(genesisLeaves.map((l) => Buffer.from(l, "hex"))), {
          sync: this.sync,
        });
      window.push(0, frontier.rootHex());
      let market = null;
      if (this.marketApi) {
        if (!options.initialMarket) throw new StoreError("initialMarket is required to create a store with markets");
        market = this.#writeMarketFile(0, options.initialMarket);
      }
      // The height-0 checkpoint goes first and META.json last: a directory
      // without META.json is not a store, so a crash in between leaves
      // nothing that could be mistaken for one.
      writeCheckpointFile(
        dir,
        meta,
        {
          height: 0,
          base: 0,
          tip: meta.genesisTip,
          tipTime: null,
          tipHeader: null,
          frontier: frontier.toJSON(),
          rootWindow: window.toJSON(),
          nullifierDigest: ZERO32.toString("hex"),
          nullifierCount: 0,
          noteCount: genesisLeaves.length,
          registry: { assetDigest: ZERO32.toString("hex"), assetCount: 0, feeDigest: ZERO32.toString("hex"), feeCount: 0 },
          counts: { transactions: 0, tape: 0, launches: 0, launched: 0 },
          bases: { tape: 0, launches: 0 },
          journalBytes: 0,
          market,
          hasMarket: !!this.marketApi,
          prunedBelow: 0,
          proofEnd: null,
          snapshots: [],
          consensus: null,
        },
        this.sync,
      );
      atomicWrite(metaFile, JSON.stringify(meta, null, 2), { sync: this.sync });
    }
    let meta;
    try {
      meta = JSON.parse(fs.readFileSync(metaFile, "utf8"));
    } catch {
      throw new CorruptStoreError("META.json is unreadable");
    }
    if (meta.format !== STORE_FORMAT) throw new CorruptStoreError("Unknown store format");
    // An operator pointing a node at the wrong data directory must not get a
    // node that silently follows another chain.
    for (const key of ["chainId", "genesisHash", "domain", "genesisTip", "envelopeBytes", "rootWindowCapacity"])
      if (options[key] !== undefined && options[key] !== meta[key])
        throw new StoreError(`This store belongs to a different chain or configuration (${key} differs)`);
    this.meta = meta;
    this.tags = meta.tags;
    fs.mkdirSync(path.join(dir, FILES.state), { recursive: true });
    fs.mkdirSync(path.join(dir, FILES.proofs), { recursive: true });

    const cp = readCheckpointFile(dir);
    if (cp.hasMarket !== !!this.marketApi)
      throw new StoreError(
        cp.hasMarket ? "This store holds market state: a market module is required" : "This store has no market state",
      );
    this.base = cp.base;
    this.prunedBelow = cp.prunedBelow;
    this.snapshots = cp.snapshots;
    this.checkpointHeight = cp.height;
    this.checkpointDigest = cp.stateDigest;
    this.baseHeaders = [];
    if (this.base > 0) {
      try {
        this.baseHeaders = JSON.parse(fs.readFileSync(path.join(dir, FILES.baseHeaders), "utf8"));
      } catch {
        throw new CorruptStoreError("base-headers.json is missing or unreadable");
      }
    }

    // ---- state at the checkpoint ------------------------------------------
    this.height = cp.height;
    this.tip = cp.tip;
    this.tipTime = cp.tipTime;
    this.tipHeader = cp.tipHeader;
    this.suite = suiteOfMeta(meta);
    this.frontier = this.suite.tree.Frontier.fromJSON(cp.frontier);
    this.window = RootWindow.fromJSON(cp.rootWindow);
    this.nullifierDigest = Buffer.from(cp.nullifierDigest, "hex");
    this.registry = {
      assetDigest: Buffer.from(cp.registry.assetDigest, "hex"),
      assetCount: cp.registry.assetCount,
      feeDigest: Buffer.from(cp.registry.feeDigest, "hex"),
      feeCount: cp.registry.feeCount,
    };
    this.txCount = cp.counts.transactions;
    this.consensus = cp.consensus;
    this.proofEnd = cp.proofEnd;
    this.marketRef = cp.market;
    this.market = null;
    if (this.marketApi) {
      const bytes = this.#readMarketFile(cp.market);
      this.market = this.marketApi.deserializeMarketState(JSON.parse(bytes.toString("utf8")));
      this.marketSaved = this.market;
    }

    // ---- derived files, cut back to the checkpoint -------------------------
    const stateDir = path.join(dir, FILES.state),
      ks = (name, valueBytes) =>
        this.#track(new KeySet(stateDir, name, { valueBytes, flushEntries: this.flushEntries, sync: this.sync }));
    this.leaves = ks("leaves", 0);
    this.nullifiers = ks("nullifiers", 0);
    this.txids = ks("txids", ENTRY.txid - 32);
    this.assets = ks("assets", ENTRY.asset - 32);
    this.fees = ks("fees", ENTRY.fee - 32);
    this.launched = ks("launched", 0);
    this.leaves.recover(cp.noteCount);
    this.nullifiers.recover(cp.nullifierCount);
    this.txids.recover(cp.counts.transactions - (cp.bases.transactions ?? 0));
    this.assets.recover(cp.registry.assetCount);
    this.fees.recover(cp.registry.feeCount);
    this.launched.recover(cp.counts.launched);
    this.tape = this.#track(new IndexedLog(dir, "tape", cp.bases.tape));
    this.launchLog = this.#track(new IndexedLog(dir, "launches", cp.bases.launches));
    this.tape.truncate(cp.counts.tape);
    this.launchLog.truncate(cp.counts.launches);
    this.txBase = cp.bases.transactions ?? 0;
    this.journal = this.#track(new FlatFile(path.join(dir, FILES.journal)));
    this.index = this.#track(new FlatFile(path.join(dir, FILES.journalIndex)));
    this.index.truncate(Math.floor(this.index.size / 8) * 8);
    this.index.truncate((cp.height - this.base) * 8);
    if (this.journal.size < cp.journalBytes)
      throw new CorruptStoreError("journal.dat is shorter than the checkpoint records: committed blocks are missing");
    this.#crossCheckTip();

    // ---- proofs -------------------------------------------------------------
    this.proofSegments = [];
    for (const file of fs.readdirSync(path.join(dir, FILES.proofs))) {
      const m = /^proofs-(\d+)\.dat$/.exec(file);
      if (m) this.proofSegments.push({ first: Number(m[1]), file: path.join(dir, FILES.proofs, file), flat: null });
    }
    this.proofSegments.sort((a, b) => a.first - b.first);
    // A prune that was recorded but not finished.
    while (this.proofSegments.length && this.proofSegments[0].first < this.prunedBelow)
      fs.rmSync(this.proofSegments.shift().file, { force: true });

    // ---- redo: journal records after the checkpoint ---------------------------
    this.recovery = { checkpointHeight: cp.height, replayedBlocks: 0, droppedTailBytes: 0, tornFile: null };
    let offset = cp.journalBytes;
    while (offset < this.journal.size) {
      const record = readFrame(this.journal, offset, JOURNAL_MAGIC, this.maxRecordBytes);
      let parsed = null;
      if (record) {
        parsed = this.#parseRecord(record.payload);
        // A record whose proofs never reached the disk was not committed
        // (only possible when fsync is disabled); it and everything after it go.
        if (parsed.meta.p && !this.#proofsPresent(parsed.meta.p)) parsed = null;
      }
      if (!parsed) {
        if (record === null && validFrameAfter(this.journal, offset, JOURNAL_MAGIC, this.maxRecordBytes))
          throw new CorruptStoreError(
            `journal.dat is damaged at byte ${offset} with valid blocks after it; the file was left untouched`,
          );
        // Interrupted append: keep the bytes aside, drop them, report it.
        const torn = this.journal.read(offset, this.journal.size - offset),
          sidecar = `${this.journal.file}.torn-${offset}`;
        fs.writeFileSync(sidecar, torn);
        this.journal.truncate(offset);
        if (this.sync) this.journal.sync();
        this.recovery.droppedTailBytes = torn.length;
        this.recovery.tornFile = sidecar;
        break;
      }
      this.#redo(parsed, record.end);
      offset = record.end;
      this.recovery.replayedBlocks++;
    }
    this.journalBytes = this.journal.size;

    // Proof files: nothing after the last committed block's proofs survives.
    const end = this.proofEnd;
    while (this.proofSegments.length && (!end || this.proofSegments.at(-1).first > end.s))
      fs.rmSync(this.proofSegments.pop().file, { force: true });
    if (end && end.s >= this.prunedBelow) {
      const last = this.proofSegments.at(-1);
      if (!last || last.first !== end.s || this.#proofFlat(last).size < end.e)
        throw new CorruptStoreError("A proof file is missing or shorter than its committed blocks");
      last.flat.truncate(end.e);
    }
    this.sinceCheckpoint = this.height - cp.height;
  }
  #track(file) {
    this.open.push(file);
    return file;
  }
  #closeFiles() {
    for (const f of this.open) f.close();
    for (const seg of this.proofSegments ?? []) seg.flat?.close();
    this.open = [];
  }
  /** The state loaded from the checkpoint must be the state its tip header commits to. */
  #crossCheckTip() {
    const h = this.tipHeader;
    if (this.height === 0) {
      if (
        this.tip !== this.meta.genesisTip ||
        this.frontier.size !== (this.meta.genesisNotes?.count ?? 0) ||
        this.frontier.rootHex() !== genesisNoteRootOf(this.meta) ||
        this.leaves.count !== this.frontier.size
      )
        throw new CorruptStoreError("Checkpoint at height 0 is not the genesis state");
      return;
    }
    if (
      !h ||
      h.height !== this.height ||
      h.commitment !== this.tip ||
      h.noteRoot !== this.frontier.rootHex() ||
      h.noteCount !== this.frontier.size ||
      h.noteCount !== this.leaves.count ||
      h.nullifierCount !== this.nullifiers.count ||
      h.nullifierDigest !== this.nullifierDigest.toString("hex") ||
      h.registryRoot !== registryRootOf(this.registry, this.tags) ||
      (this.marketApi && h.marketRoot !== this.marketApi.marketRoot(this.market)) ||
      this.window.latest()?.height !== this.height ||
      this.window.latest()?.root !== h.noteRoot
    )
      throw new CorruptStoreError("Checkpoint state does not match its own tip header");
    if (this.height > this.base) {
      // ... and that header must be the one in the journal.
      const stored = this.header(this.height);
      if (!stored || canonical(stored) !== canonical(h))
        throw new CorruptStoreError("Checkpoint tip header is not the journal's header at that height");
    }
  }

  // -------------------------------------------------------------------------
  // Market state file (whole state, written only at checkpoints)
  // -------------------------------------------------------------------------
  #writeMarketFile(height, state) {
    const bytes = Buffer.from(canonical(this.marketApi.serializeMarketState(state)), "utf8"),
      file = `market-${height}.json`;
    atomicWrite(path.join(this.directory, file), bytes, { sync: this.sync });
    return { file, sha256: sha256(bytes).toString("hex"), bytes: bytes.length };
  }
  #readMarketFile(ref) {
    let bytes;
    try {
      bytes = fs.readFileSync(path.join(this.directory, ref.file));
    } catch {
      throw new CorruptStoreError(`${ref.file} is missing`);
    }
    if (sha256(bytes).toString("hex") !== ref.sha256)
      throw new CorruptStoreError(`${ref.file} does not match the checkpoint`);
    return bytes;
  }
  /** Re-executes the market transitions of one block; needs only the market module's public API. */
  #executeMarket(state, header, txs) {
    for (const tx of txs) {
      if (!tx.op) continue;
      if (!this.marketApi) throw new StoreError("Block has market transactions but no market module is configured");
      const journal = this.suite.decodeJournal(tx.journals[0]),
        view = this.suite.market.journal(journal, this.marketApi, state),
        ctx = { height: header.height, time: header.time, chainId: this.meta.chainId, domain: this.meta.domain, txId: tx.id };
      state =
        tx.op === "launch"
          ? this.marketApi.applyLaunch(state, { journal: view, ctx, params: tx.launch }).state
          : this.marketApi.applyPoolIntent(state, {
              journal: view,
              // The anchor is the height of the statement's root in the window BEFORE this block.
              ctx: { ...ctx, anchorHeight: this.window.heightOf(journal.root) },
            }).state;
    }
    return state;
  }

  // -------------------------------------------------------------------------
  // Journal record
  // -------------------------------------------------------------------------
  #parseRecord(payload) {
    try {
      const hl = payload.readUInt32LE(0),
        header = JSON.parse(payload.toString("utf8", 4, 4 + hl)),
        ml = payload.readUInt32LE(4 + hl),
        meta = JSON.parse(payload.toString("utf8", 8 + hl, 8 + hl + ml)),
        blob = payload.subarray(8 + hl + ml);
      return { header, meta, blob };
    } catch {
      throw new CorruptStoreError("A journal record passed its checksum but cannot be parsed");
    }
  }
  /** Splits the binary part of a record into per-transaction buffers. */
  #transactions(meta, blob) {
    const J = this.meta.journalBytes,
      E = this.meta.envelopeBytes,
      out = [];
    let at = 0;
    for (const t of meta.txs) {
      const take = (n) => blob.subarray(at, (at += n));
      const leaves = take(t.nl * 32),
        nullifiers = take(t.nn * 32),
        journals = [];
      for (let k = 0; k < t.nj; k++) journals.push(take(J));
      const envelopes = take(t.ne * E);
      out.push({ id: t.id, kind: t.kind, firstPosition: t.fp, launch: t.launch, op: t.op, proofs: t.np, leaves, nullifiers, journals, envelopes });
    }
    if (at !== blob.length) throw new CorruptStoreError("Journal record body has the wrong length");
    return out;
  }
  #recordStart(height) {
    const local = height - this.base;
    return local <= 1 ? 0 : Number(this.index.read((local - 2) * 8, 8).readBigUInt64LE());
  }
  #recordEnd(height) {
    return Number(this.index.read((height - this.base - 1) * 8, 8).readBigUInt64LE());
  }
  #held(height) {
    return Number.isSafeInteger(height) && height > this.base && height <= this.height;
  }
  /** The whole record of a block, checksum verified. */
  #record(height) {
    const start = this.#recordStart(height),
      record = readFrame(this.journal, start, JOURNAL_MAGIC, this.maxRecordBytes);
    if (!record || record.end !== this.#recordEnd(height))
      throw new CorruptStoreError(`Block record ${height} fails its checksum`);
    return this.#parseRecord(record.payload);
  }

  // -------------------------------------------------------------------------
  // Proof files
  // -------------------------------------------------------------------------
  #proofFlat(segment) {
    if (!segment.flat) segment.flat = new FlatFile(segment.file);
    return segment.flat;
  }
  #proofsPresent(ref) {
    const seg = this.proofSegments.find((s) => s.first === ref.s);
    return !!seg && this.#proofFlat(seg).size >= ref.o + ref.n;
  }
  #readProofs(height, ref) {
    const seg = this.proofSegments.find((s) => s.first === ref.s);
    if (!seg) throw new PrunedError(`Proofs of block ${height} are not held by this node`);
    const flat = this.#proofFlat(seg),
      record = readFrame(flat, ref.o, PROOF_MAGIC, this.maxRecordBytes);
    if (!record || record.end !== ref.o + ref.n || record.payload.readUInt32LE(0) !== height)
      throw new CorruptStoreError(`Proof record of block ${height} fails its checksum`);
    const proofs = decodeProofs(record.payload);
    if (seg !== this.proofSegments.at(-1)) {
      flat.close();
      seg.flat = null;
    }
    return proofs;
  }

  // -------------------------------------------------------------------------
  // Applying a block
  // -------------------------------------------------------------------------
  #usable() {
    if (this.closed) throw new StoreError("Store is closed");
    if (this.failed) throw new StoreError("A write failed earlier; reopen the store to recover");
  }
  #step(name) {
    if (this.hooks?.step) this.hooks.step(name);
  }
  /**
   * Validation and derivation with no side effect. Everything that can refuse
   * a block happens here, before the first byte is written.
   */
  #prepare(batch) {
    const header = batch?.header,
      J = this.meta.journalBytes,
      E = this.meta.envelopeBytes;
    if (!header || typeof header !== "object" || Array.isArray(header)) throw new StoreError("Block header required");
    if (header.height !== this.height + 1 || header.previous !== this.tip)
      throw new StoreError("Block does not extend the stored tip");
    for (const key of ["commitment", "noteRoot", "nullifierDigest", "marketRoot", "registryRoot"])
      if (!HEX32.test(header[key] ?? "")) throw new StoreError(`Block header field ${key} is invalid`);
    if (!safe(header.time) || !safe(header.noteCount) || !safe(header.nullifierCount))
      throw new StoreError("Block header counts are invalid");
    if (!Array.isArray(batch.transactions)) throw new StoreError("Block transactions required");

    const frontier = this.frontier.clone(),
      seen = new Set(),
      fresh = (set, key, what) => {
        const hex = key.toString("hex");
        if (seen.has(what + hex) || set.has(key)) throw new StoreError(`${what} is already in the store`);
        seen.add(what + hex);
      };
    let digest = this.nullifierDigest,
      nullifierCount = this.nullifiers.count;
    const txs = [],
      proofs = [],
      txMeta = [],
      blob = [],
      txidEntries = [];
    batch.transactions.forEach((t, index) => {
      if (!t || !HEX32.test(t.id ?? "")) throw new StoreError("Transaction id required");
      const leaves = (t.leaves ?? []).map((x) => bin(x, 32, "leaf")),
        nullifiers = (t.nullifiers ?? []).map((x) => bin(x, 32, "nullifier")),
        journals = (t.journals ?? []).map((x) => bin(x, J, "journal")),
        envelopes = (t.envelopes ?? []).map((x) => bin(x, E, "envelope")),
        txProofs = t.proofs ?? [];
      if (leaves.length > 255 || nullifiers.length > 255 || envelopes.length > 255)
        throw new StoreError("Too many items in one transaction");
      const firstPosition = frontier.size;
      if (t.firstPosition !== undefined && t.firstPosition !== firstPosition)
        throw new StoreError("Transaction leaf position does not match the tree");
      for (const leaf of leaves) {
        if (leaf.equals(ZERO32)) throw new StoreError("Zero leaf");
        fresh(this.leaves, leaf, "Commitment");
        frontier.append(Buffer.from(leaf));
      }
      for (const n of nullifiers) {
        fresh(this.nullifiers, n, "Nullifier");
        digest = taggedHash(this.tags.nullifierFold, digest, n);
        nullifierCount++;
      }
      fresh(this.txids, Buffer.from(t.id, "hex"), "Transaction");
      const op = t.marketOp ?? null;
      if (op !== null && op !== "launch" && op !== "pool") throw new StoreError("Invalid market operation marker");
      if (t.launch !== undefined && (typeof t.launch !== "object" || t.launch === null))
        throw new StoreError("Invalid launch parameters");
      for (const p of txProofs) proofs.push(p);
      txMeta.push({
        id: t.id,
        kind: t.kind ?? 0,
        nl: leaves.length,
        nn: nullifiers.length,
        nj: journals.length,
        ne: envelopes.length,
        np: txProofs.length,
        fp: firstPosition,
        ...(t.launch !== undefined ? { launch: t.launch } : {}),
        ...(op ? { op } : {}),
      });
      blob.push(...leaves, ...nullifiers, ...journals, ...envelopes);
      const entry = Buffer.alloc(ENTRY.txid);
      Buffer.from(t.id, "hex").copy(entry);
      entry.writeUInt32LE(header.height, 32);
      entry.writeUInt16LE(index, 36);
      txidEntries.push(entry);
      txs.push({ id: t.id, op, launch: t.launch, journals, leaves, nullifiers });
    });
    if (frontier.rootHex() !== header.noteRoot || frontier.size !== header.noteCount)
      throw new StoreError("Note root in the header does not match the leaves of the block");
    if (digest.toString("hex") !== header.nullifierDigest || nullifierCount !== header.nullifierCount)
      throw new StoreError("Nullifier digest in the header does not match the nullifiers of the block");

    const registry = { ...this.registry },
      assets = [],
      fees = [],
      launched = [];
    for (const a of batch.assets ?? []) {
      const asset = bin(a.asset, 32, "asset"),
        cap = bin(a.capCommitment, 32, "asset cap");
      fresh(this.assets, asset, "Asset");
      registry.assetDigest = taggedHash(this.tags.assetFold, registry.assetDigest, asset, cap);
      registry.assetCount++;
      assets.push([a.asset, a.capCommitment]);
    }
    for (const f of batch.fees ?? []) {
      const asset = bin(f.asset, 32, "fee asset"),
        id = bin(f.id, 32, "fee transaction");
      if (typeof f.amount !== "string" || !/^(0|[1-9][0-9]*)$/.test(f.amount) || BigInt(f.amount) >= 1n << 64n)
        throw new StoreError("Invalid fee amount");
      registry.feeDigest = taggedHash(this.tags.feeFold, registry.feeDigest, asset, le64(f.amount), id);
      registry.feeCount++;
      fees.push([f.asset, f.amount, f.id]);
    }
    for (const x of batch.launched ?? []) {
      fresh(this.launched, bin(x, 32, "launched asset"), "Launched asset");
      launched.push(x);
    }
    if (registryRootOf(registry, this.tags) !== header.registryRoot)
      throw new StoreError("Registry root in the header does not match the block");

    let market = this.market;
    if (this.marketApi) {
      market = batch.market ?? this.#executeMarket(market, header, txs);
      if (this.marketApi.marketRoot(market) !== header.marketRoot)
        throw new StoreError("Market root in the header does not match the market state");
    } else if (txs.some((t) => t.op)) throw new StoreError("Block has market transactions but no market module is configured");

    const tape = (batch.tape ?? []).map((entry, i) => ({ seq: this.tape.count + i + 1, ...entry })),
      launches = (batch.launches ?? []).map((entry, i) => ({ seq: this.launchLog.count + i + 1, ...entry }));
    const meta = {
      v: 1,
      txs: txMeta,
      tape,
      launches,
      assets,
      fees,
      launched,
      p: null,
      ...(batch.consensus !== undefined ? { consensus: batch.consensus } : {}),
    };
    return { header, meta, blob: Buffer.concat(blob), proofs, frontier, digest, registry, market, txidEntries };
  }

  /**
   * Makes one verified block durable and applies it. Synchronous. When it
   * returns, the block is committed; when it throws before the commit point
   * nothing has changed; when it throws after the first write the store must
   * be reopened (recovery decides, from the journal alone, whether the block
   * exists).
   *
   * batch = {
   *   header,         the signed header exactly as it must be served again (any
   *                   extra fields such as signatures or certificates are kept)
   *   transactions: [{ id, kind, proofs: [string], journals, envelopes, launch?,
   *                    leaves, nullifiers, marketOp?: "launch" | "pool" }],
   *   tape, launches, public records created by this block (seq is assigned here)
   *   assets: [{ asset, capCommitment }], fees: [{ asset, amount, id }], launched: [asset],
   *   market?,        market state after the block (else the store executes the block's market transactions)
   *   consensus?      opaque JSON kept with the block and the checkpoint (validator set, …)
   * }
   */
  applyBlock(batch) {
    this.#usable();
    const prepared = this.#prepare(batch),
      { header, meta } = prepared;
    try {
      // 1. Proofs first: unreferenced until the journal record is durable.
      if (prepared.proofs.length) {
        let active = this.proofSegments.at(-1);
        if (!active || this.rollProofs || this.#proofFlat(active).size >= this.proofSegmentBytes) {
          this.rollProofs = false;
          active = {
            first: header.height,
            file: path.join(this.directory, FILES.proofs, `proofs-${header.height}.dat`),
            flat: null,
          };
          this.proofSegments.push(active);
        }
        const flat = this.#proofFlat(active),
          bytes = frame(PROOF_MAGIC, encodeProofs(header.height, prepared.proofs));
        meta.p = { s: active.first, o: flat.size, n: bytes.length };
        flat.append(bytes);
        this.#step("proofs-written");
        if (this.sync) flat.sync();
        this.#step("proofs-synced");
      }
      // 2. The block record. Its fsync is the commit point.
      const hj = Buffer.from(JSON.stringify(header), "utf8"),
        mj = Buffer.from(JSON.stringify(meta), "utf8"),
        record = frame(JOURNAL_MAGIC, Buffer.concat([le32(hj.length), hj, le32(mj.length), mj, prepared.blob]));
      if (record.length - FRAME_OVERHEAD > this.maxRecordBytes) throw new StoreError("Block record too large");
      this.journal.append(record);
      this.#step("journal-written");
      if (this.sync) this.journal.sync();
      this.#step("journal-synced");
      // 3. Apply to the derived files and to memory.
      this.#apply(prepared, this.journal.size);
    } catch (error) {
      this.failed = true;
      throw error;
    }
    this.journalBytes = this.journal.size;
    this.sinceCheckpoint++;
    if (
      this.sinceCheckpoint >= this.checkpointBlocks ||
      (this.snapshotInterval > 0 && this.height % this.snapshotInterval === 0)
    )
      this.checkpoint();
    return { height: this.height };
  }
  /** Recovery path: the same application, from a journal record. */
  #redo({ header, meta, blob }, end) {
    if (header.height !== this.height + 1 || header.previous !== this.tip)
      throw new CorruptStoreError("Journal records after the checkpoint do not form a chain");
    const txs = this.#transactions(meta, blob),
      frontier = this.frontier.clone();
    let digest = this.nullifierDigest;
    const registry = { ...this.registry },
      txidEntries = [];
    txs.forEach((t, index) => {
      for (let at = 0; at < t.leaves.length; at += 32) frontier.append(Buffer.from(t.leaves.subarray(at, at + 32)));
      for (let at = 0; at < t.nullifiers.length; at += 32)
        digest = taggedHash(this.tags.nullifierFold, digest, t.nullifiers.subarray(at, at + 32));
      const entry = Buffer.alloc(ENTRY.txid);
      Buffer.from(t.id, "hex").copy(entry);
      entry.writeUInt32LE(header.height, 32);
      entry.writeUInt16LE(index, 36);
      txidEntries.push(entry);
    });
    for (const [asset, cap] of meta.assets) {
      registry.assetDigest = taggedHash(this.tags.assetFold, registry.assetDigest, Buffer.from(asset, "hex"), Buffer.from(cap, "hex"));
      registry.assetCount++;
    }
    for (const [asset, amount, id] of meta.fees) {
      registry.feeDigest = taggedHash(this.tags.feeFold, registry.feeDigest, Buffer.from(asset, "hex"), le64(amount), Buffer.from(id, "hex"));
      registry.feeCount++;
    }
    const market = this.marketApi ? this.#executeMarket(this.market, header, txs) : null;
    if (
      frontier.rootHex() !== header.noteRoot ||
      frontier.size !== header.noteCount ||
      digest.toString("hex") !== header.nullifierDigest ||
      registryRootOf(registry, this.tags) !== header.registryRoot ||
      (this.marketApi && this.marketApi.marketRoot(market) !== header.marketRoot)
    )
      throw new CorruptStoreError(`Journal record ${header.height} does not reproduce the roots of its own header`);
    this.#apply({ header, meta, blob, frontier, digest, registry, market, txidEntries }, end);
  }
  #apply({ header, meta, blob, frontier, digest, registry, market, txidEntries }, journalEnd) {
    const height = header.height;
    // Derived files (buffered; made durable by the next checkpoint).
    const leaves = [],
      nullifiers = [];
    let at = 0;
    for (const t of meta.txs) {
      leaves.push(blob.subarray(at, at + t.nl * 32));
      at += t.nl * 32;
      nullifiers.push(blob.subarray(at, at + t.nn * 32));
      at += t.nn * 32 + t.nj * this.meta.journalBytes + t.ne * this.meta.envelopeBytes;
    }
    this.leaves.append(Buffer.concat(leaves));
    this.#step("applied-leaves");
    this.nullifiers.append(Buffer.concat(nullifiers));
    this.#step("applied-nullifiers");
    this.txids.append(Buffer.concat(txidEntries));
    for (const [asset, cap] of meta.assets)
      this.assets.append(Buffer.concat([Buffer.from(asset, "hex"), Buffer.from(cap, "hex"), le32(height)]));
    for (const [asset, amount, id] of meta.fees)
      this.fees.append(Buffer.concat([Buffer.from(id, "hex"), Buffer.from(asset, "hex"), le64(amount)]));
    for (const asset of meta.launched) this.launched.append(Buffer.from(asset, "hex"));
    this.#step("applied-sets");
    for (const entry of meta.tape) this.tape.append(Buffer.from(JSON.stringify(entry), "utf8"));
    for (const entry of meta.launches) this.launchLog.append(Buffer.from(JSON.stringify(entry), "utf8"));
    this.#step("applied-logs");
    this.index.append(le64(journalEnd));
    this.#step("applied-index");
    // Memory.
    this.frontier = frontier;
    this.window.push(height, header.noteRoot);
    this.nullifierDigest = digest;
    this.registry = registry;
    this.market = market;
    this.txCount += meta.txs.length;
    this.height = height;
    this.tip = header.commitment;
    this.tipTime = header.time;
    this.tipHeader = header;
    if (meta.consensus !== undefined) this.consensus = meta.consensus;
    if (meta.p) this.proofEnd = { s: meta.p.s, e: meta.p.o + meta.p.n };
  }

  // -------------------------------------------------------------------------
  // Checkpoint
  // -------------------------------------------------------------------------
  #checkpointState() {
    return {
      height: this.height,
      base: this.base,
      tip: this.tip,
      tipTime: this.tipTime,
      tipHeader: this.tipHeader,
      frontier: this.frontier.toJSON(),
      rootWindow: this.window.toJSON(),
      nullifierDigest: this.nullifierDigest.toString("hex"),
      nullifierCount: this.nullifiers.count,
      noteCount: this.leaves.count,
      registry: {
        assetDigest: this.registry.assetDigest.toString("hex"),
        assetCount: this.registry.assetCount,
        feeDigest: this.registry.feeDigest.toString("hex"),
        feeCount: this.registry.feeCount,
      },
      counts: {
        transactions: this.txCount,
        tape: this.tape.count,
        launches: this.launchLog.count,
        launched: this.launched.count,
      },
      bases: { tape: this.tape.base, launches: this.launchLog.base, transactions: this.txBase },
      journalBytes: this.journal.size,
      market: this.marketRef,
      hasMarket: !!this.marketApi,
      prunedBelow: this.prunedBelow,
      proofEnd: this.proofEnd,
      snapshots: this.snapshots,
      consensus: this.consensus,
    };
  }
  /**
   * Makes everything applied so far durable and records the state at the
   * current height. `snapshot: true` also keeps this height as a point from
   * which the node can serve a snapshot to others.
   */
  checkpoint({ snapshot = false } = {}) {
    this.#usable();
    try {
      // 1. Every derived file reaches the disk before the checkpoint names its length.
      if (this.sync) {
        for (const f of this.open) f.sync();
        const active = this.proofSegments.at(-1);
        if (active?.flat) active.flat.sync();
      }
      this.#step("checkpoint-files-synced");
      // 2. Market state (whole, only if it changed).
      if (this.marketApi && this.market !== this.marketSaved) {
        this.marketRef = this.#writeMarketFile(this.height, this.market);
        this.marketSaved = this.market;
      }
      this.#step("checkpoint-market-written");
      // 3. Snapshot point and proof pruning are decided before, and carried out after, the checkpoint.
      if (
        (snapshot || (this.snapshotInterval > 0 && this.height % this.snapshotInterval === 0)) &&
        this.height > 0 &&
        !this.snapshots.some((s) => s.height === this.height)
      ) {
        this.snapshots = [
          ...this.snapshots,
          {
            height: this.height,
            header: this.tipHeader,
            market: this.marketRef,
            consensus: this.consensus,
            counts: {
              assets: this.registry.assetCount,
              fees: this.registry.feeCount,
              launched: this.launched.count,
              tape: this.tape.count,
              launches: this.launchLog.count,
              transactions: this.txCount,
            },
          },
        ].slice(-this.keepSnapshots);
      }
      const doomed = [];
      if (this.pruneProofsAfter !== null) {
        const keepFrom = this.height - this.pruneProofsAfter + 1;
        for (let i = 0; i + 1 < this.proofSegments.length; i++) {
          // Segment i holds the proofs of heights [first_i, first_{i+1} - 1].
          if (this.proofSegments[i + 1].first > keepFrom) break;
          doomed.push(this.proofSegments[i]);
          this.prunedBelow = this.proofSegments[i + 1].first;
        }
      }
      // 4. The checkpoint itself (atomic replacement).
      const state = this.#checkpointState();
      writeCheckpointFile(this.directory, this.meta, state, this.sync);
      this.checkpointHeight = this.height;
      this.checkpointDigest = state.stateDigest;
      this.sinceCheckpoint = 0;
      this.#step("checkpoint-written");
      // 5. Housekeeping on data that is now under the checkpoint.
      for (const seg of doomed) {
        seg.flat?.close();
        fs.rmSync(seg.file, { force: true });
      }
      this.proofSegments = this.proofSegments.filter((s) => !doomed.includes(s));
      this.#step("checkpoint-pruned");
      for (const set of [this.leaves, this.nullifiers, this.txids, this.assets, this.fees, this.launched]) {
        set.flush();
        this.#step("checkpoint-segment");
      }
      const keep = new Set([this.marketRef?.file, ...this.snapshots.map((s) => s.market?.file)]);
      for (const file of fs.readdirSync(this.directory))
        if (/^market-\d+\.json(\.tmp)?$/.test(file) && !keep.has(file))
          fs.rmSync(path.join(this.directory, file), { force: true });
      for (const height of this.manifests.keys())
        if (!this.snapshots.some((s) => s.height === height)) this.manifests.delete(height);
    } catch (error) {
      this.failed = true;
      throw error;
    }
    return { height: this.height, stateDigest: this.checkpointDigest };
  }
  /** Changes the proof retention policy and applies it now. null = keep everything. */
  prune({ keepBlocks }) {
    if (keepBlocks !== null && !safe(keepBlocks)) throw new StoreError("keepBlocks must be a non-negative integer or null");
    this.pruneProofsAfter = keepBlocks;
    // Proofs are dropped by whole files; the current file is finished here so
    // that it becomes droppable once every block in it is old enough.
    this.rollProofs = true;
    this.checkpoint();
    return { prunedBelow: this.prunedBelow };
  }
  close() {
    if (this.closed) return;
    try {
      if (!this.failed && this.sinceCheckpoint > 0) this.checkpoint();
    } finally {
      this.closed = true;
      this.#closeFiles();
      fs.rmSync(this.#lock, { force: true });
    }
  }
  /** TEST-ONLY: drops every handle as a killed process would, without flushing or checkpointing. */
  abandon() {
    this.closed = true;
    this.#closeFiles();
    fs.rmSync(this.#lock, { force: true });
  }

  // -------------------------------------------------------------------------
  // Reads
  // -------------------------------------------------------------------------
  hasNullifier(key) {
    return this.nullifiers.has(key);
  }
  hasCommitment(key) {
    return this.leaves.has(key);
  }
  /** { asset, capCommitment, height } of an issued plain asset, or null. */
  asset(key) {
    const e = this.assets.get(key);
    return e && { asset: e.toString("hex", 0, 32), capCommitment: e.toString("hex", 32, 64), height: e.readUInt32LE(64) };
  }
  hasLaunchedAsset(key) {
    return this.launched.has(key);
  }
  /** The signed header at `height` exactly as it was given, or null when not held. */
  header(height) {
    if (!this.#held(height)) return this.baseHeaders.find((h) => h.height === height) ?? null;
    const start = this.#recordStart(height),
      head = this.journal.read(start + 8, 4).readUInt32LE();
    return JSON.parse(this.journal.read(start + 12, head).toString("utf8"));
  }
  headers(from = 1, limit = 512) {
    const out = [];
    for (let h = Math.max(from, this.base + 1); h <= this.height && out.length < limit; h++) out.push(this.header(h));
    return out;
  }
  /** True when this node can serve the full block (proofs included) at `height`. */
  hasProofs(height) {
    return this.#held(height) && height >= this.prunedBelow;
  }
  /**
   * The full block as it was applied: header fields plus
   * `transactions: [{ proofs, journals, envelopes, launch? }]`. null when the
   * height is not held; PrunedError when its proofs were dropped.
   */
  getBlock(height) {
    if (!this.#held(height)) return null;
    if (height < this.prunedBelow) throw new PrunedError(`Proofs of block ${height} were pruned by this node`);
    const { header, meta, blob } = this.#record(height),
      proofs = meta.p ? this.#readProofs(height, meta.p) : [];
    let next = 0;
    const transactions = this.#transactions(meta, blob).map((t) => {
      const E = this.meta.envelopeBytes,
        envelopes = [];
      for (let at = 0; at < t.envelopes.length; at += E) envelopes.push(t.envelopes.toString("base64", at, at + E));
      return {
        proofs: proofs.slice(next, (next += t.proofs)),
        journals: t.journals.map((j) => j.toString("hex")),
        envelopes,
        ...(t.launch !== undefined ? { launch: t.launch } : {}),
      };
    });
    if (next !== proofs.length) throw new CorruptStoreError(`Proof record of block ${height} has the wrong count`);
    return { ...header, transactions };
  }
  /** Full blocks from `from`: at most `limit`, and (after the first) at most `maxBytes` of stored data. */
  blocks(from = 1, limit = 16, maxBytes = 64 * 1024 * 1024) {
    const out = [];
    let bytes = 0;
    for (let h = Math.max(from, this.base + 1); h <= this.height && out.length < limit; h++) {
      const size = this.blockBytes(h);
      if (out.length > 0 && bytes + size > maxBytes) break;
      out.push(this.getBlock(h));
      bytes += size;
    }
    return out;
  }
  /** Stored size of a block: journal record plus proofs (0 for proofs that were pruned). */
  blockBytes(height) {
    if (!this.#held(height)) return 0;
    return this.#recordEnd(height) - this.#recordStart(height) + (height >= this.prunedBelow ? this.#proofBytes(height) : 0);
  }
  #proofBytes(height) {
    const start = this.#recordStart(height),
      hl = this.journal.read(start + 8, 4).readUInt32LE(),
      ml = this.journal.read(start + 12 + hl, 4).readUInt32LE(),
      meta = JSON.parse(this.journal.read(start + 16 + hl, ml).toString("utf8"));
    return meta.p ? meta.p.n : 0;
  }
  /**
   * Block without proofs: header, and per transaction the parsed buffers
   * (leaves, nullifiers, journals, envelopes). Served by every node, pruned or not.
   */
  body(height) {
    if (!this.#held(height)) return null;
    const { header, meta, blob } = this.#record(height);
    return { header, transactions: this.#transactions(meta, blob), tape: meta.tape, launches: meta.launches };
  }
  /** The wallet's compact block (js/store/compact.mjs), or null. */
  compactBlock(height) {
    const body = this.body(height);
    return body && encodeCompactBlock(body.header, body.transactions, this.meta.envelopeBytes);
  }
  /** Compact blocks from `from`: at most `limit` and (after the first) `maxBytes`. */
  compactBlocks(from = 1, limit = 64, maxBytes = 8 * 1024 * 1024) {
    const out = [];
    let bytes = 0;
    for (let h = Math.max(from, this.base + 1); h <= this.height && out.length < limit; h++) {
      const block = this.compactBlock(h);
      if (out.length > 0 && bytes + block.length > maxBytes) break;
      out.push(block);
      bytes += block.length;
    }
    return out;
  }
  /**
   * Public effects per block in JSON, without proofs, for `GET /effects`:
   * { height, time, commitment, noteRoot, noteCount,
   *   transactions: [{ id, kind, proofs, firstPosition, leaves, envelopes, nullifiers, journals }] }
   * `decorate(tx, journals)` may add fields derived from the journals.
   */
  effects(from = 1, limit = 64, { maxBytes = 16 * 1024 * 1024, decorate = null } = {}) {
    const out = [],
      E = this.meta.envelopeBytes;
    let bytes = 0;
    for (let h = Math.max(from, this.base + 1); h <= this.height && out.length < limit; h++) {
      const size = this.#recordEnd(h) - this.#recordStart(h);
      if (out.length > 0 && bytes + size > maxBytes) break;
      bytes += size;
      const { header, transactions } = this.body(h),
        split = (buffer, n, encoding) => {
          const list = [];
          for (let at = 0; at < buffer.length; at += n) list.push(buffer.toString(encoding, at, at + n));
          return list;
        };
      out.push({
        height: h,
        time: header.time,
        commitment: header.commitment,
        noteRoot: header.noteRoot,
        noteCount: header.noteCount,
        transactions: transactions.map((t) => {
          const tx = {
            id: t.id,
            kind: t.kind,
            proofs: t.proofs,
            firstPosition: t.firstPosition,
            leaves: split(t.leaves, 32, "hex"),
            envelopes: split(t.envelopes, E, "base64"),
            nullifiers: split(t.nullifiers, 32, "hex"),
          };
          return decorate ? decorate(tx, t.journals) : tx;
        }),
      });
    }
    return out;
  }
  /** { height, index, firstPosition, leaves } of a transaction, or null. */
  transaction(id) {
    const e = this.txids.get(id);
    if (!e) return null;
    const height = e.readUInt32LE(32),
      index = e.readUInt16LE(36),
      start = this.#recordStart(height),
      hl = this.journal.read(start + 8, 4).readUInt32LE(),
      ml = this.journal.read(start + 12 + hl, 4).readUInt32LE(),
      t = JSON.parse(this.journal.read(start + 16 + hl, ml).toString("utf8")).txs[index];
    return { height, index, firstPosition: t.fp, leaves: t.nl };
  }
  /** Tape entries with seq > after, at most `limit`. Entries before a snapshot start are not held. */
  tapePage(after = 0, limit = 512) {
    return this.#page(this.tape, after, limit);
  }
  launchesPage(after = 0, limit = 512) {
    return this.#page(this.launchLog, after, limit);
  }
  #page(log, after, limit) {
    const out = [];
    for (let seq = Math.max(after, log.base) + 1; seq <= log.count && out.length < limit; seq++)
      out.push(JSON.parse(log.get(seq).toString("utf8")));
    return out;
  }
  /** Leaves [from, from + count) of the note tree, 32 bytes each, in order. */
  leafRange(from, count) {
    const n = Math.max(0, Math.min(count, this.leaves.count - from));
    return this.leaves.read(from, n);
  }
  state() {
    return {
      chainId: this.meta.chainId,
      genesisHash: this.meta.genesisHash,
      height: this.height,
      base: this.base,
      tip: this.tip,
      tipTime: this.tipTime,
      noteRoot: this.frontier.rootHex(),
      noteCount: this.frontier.size,
      nullifierCount: this.nullifiers.count,
      nullifierDigest: this.nullifierDigest.toString("hex"),
      marketRoot: this.marketApi ? this.marketApi.marketRoot(this.market) : "00".repeat(32),
      registryRoot: registryRootOf(this.registry, this.tags),
      assetCount: this.registry.assetCount,
      tapeCount: this.tape.count,
      launchCount: this.launchLog.count,
      transactionCount: this.txCount,
      prunedBelow: this.prunedBelow,
      checkpointHeight: this.checkpointHeight,
      checkpointDigest: this.checkpointDigest,
      snapshots: this.snapshots.map((s) => s.height),
    };
  }
  /**
   * Everything a ledger keeps in memory, as of the stored tip, WITHOUT
   * replaying anything (trusted restart). The two big sets are not returned:
   * the ledger asks hasNullifier / hasCommitment instead.
   */
  ledgerState() {
    const assets = new Map(),
      launchFees = new Map(),
      launchedAssets = new Set();
    for (let i = 0; i < this.assets.count; i++) {
      const e = this.assets.read(i, 1),
        asset = e.toString("hex", 0, 32);
      assets.set(asset, { asset, capCommitment: e.toString("hex", 32, 64), height: e.readUInt32LE(64) });
    }
    for (let i = 0; i < this.fees.count; i++) {
      const e = this.fees.read(i, 1),
        asset = e.toString("hex", 32, 64);
      launchFees.set(asset, (launchFees.get(asset) ?? 0n) + e.readBigUInt64LE(64));
    }
    for (let i = 0; i < this.launched.count; i++) launchedAssets.add(this.launched.read(i, 1).toString("hex"));
    return {
      height: this.height,
      tip: this.tip,
      tipTime: this.tipTime,
      tipHeader: this.tipHeader,
      frontier: this.frontier.clone(),
      rootWindow: this.window.clone(),
      nullifierDigest: Buffer.from(this.nullifierDigest),
      nullifierCount: this.nullifiers.count,
      noteCount: this.leaves.count,
      registry: { ...this.registry },
      market: this.market,
      assets,
      launchedAssets,
      launchFees,
      tapeCount: this.tape.count,
      launchCount: this.launchLog.count,
      consensus: this.consensus,
    };
  }
  /** Bytes on disk by category and bytes of memory held by the indexes. */
  stats() {
    const sets = [this.leaves, this.nullifiers, this.txids, this.assets, this.fees, this.launched];
    let proofs = 0;
    for (const seg of this.proofSegments) proofs += fs.statSync(seg.file).size;
    return {
      disk: {
        journal: this.journal.size + this.index.size,
        proofs,
        sets: sets.reduce((sum, s) => sum + s.diskBytes, 0),
        logs: this.tape.bytes + this.launchLog.bytes,
      },
      indexMemory: sets.reduce((sum, s) => sum + s.memoryBytes, 0),
      segments: sets.reduce((sum, s) => sum + s.segments.length, 0),
      pageReads: sets.reduce((sum, s) => sum + s.stats.pageReads, 0),
    };
  }

  // -------------------------------------------------------------------------
  // Audit: integrity of the node's own disk WITHOUT proofs (O(history) hashing)
  // -------------------------------------------------------------------------
  /**
   * Recomputes, from the raw files, everything the tip header commits to:
   * the note root from every leaf, the nullifier digest from every nullifier,
   * the registry root from every asset and fee, the linkage and checksum of
   * every held block record, and every sorted segment against its .seq file.
   * `verifyHeader(header)` (optional) is called for every held header and
   * must throw or return false for a header whose commitment or signatures
   * are wrong.
   */
  audit({ verifyHeader = null } = {}) {
    this.#usable();
    const CHUNK = 16384,
      frontier = new this.suite.tree.Frontier(this.meta.treeDepth);
    for (let at = 0; at < this.leaves.count; at += CHUNK) {
      const chunk = this.leaves.read(at, Math.min(CHUNK, this.leaves.count - at));
      for (let o = 0; o < chunk.length; o += 32) frontier.append(Buffer.from(chunk.subarray(o, o + 32)));
    }
    if (frontier.rootHex() !== this.frontier.rootHex())
      throw new CorruptStoreError("leaves.seq does not hash to the note root");
    let digest = ZERO32;
    for (let at = 0; at < this.nullifiers.count; at += CHUNK) {
      const chunk = this.nullifiers.read(at, Math.min(CHUNK, this.nullifiers.count - at));
      for (let o = 0; o < chunk.length; o += 32)
        digest = taggedHash(this.tags.nullifierFold, digest, chunk.subarray(o, o + 32));
    }
    if (!digest.equals(this.nullifierDigest))
      throw new CorruptStoreError("nullifiers.seq does not fold to the nullifier digest");
    const registry = foldRegistry(
      this.tags,
      this.assets.count ? this.assets.read(0, this.assets.count) : Buffer.alloc(0),
      this.fees.count ? this.fees.read(0, this.fees.count) : Buffer.alloc(0),
    );
    if (registryRootOf(registry, this.tags) !== registryRootOf(this.registry, this.tags))
      throw new CorruptStoreError("assets.seq / fees.seq do not fold to the registry root");
    let previous = this.base > 0 ? this.header(this.base)?.commitment : this.meta.genesisTip,
      blocks = 0;
    for (let h = this.base + 1; h <= this.height; h++) {
      const { header } = this.#record(h);
      if (header.height !== h || header.previous !== previous)
        throw new CorruptStoreError(`Block ${h} does not link to block ${h - 1}`);
      if (verifyHeader && verifyHeader(header) === false)
        throw new CorruptStoreError(`Block header ${h} fails verification`);
      previous = header.commitment;
      blocks++;
    }
    if (previous !== this.tip) throw new CorruptStoreError("The header chain does not end at the stored tip");
    for (const set of [this.leaves, this.nullifiers, this.txids, this.assets, this.fees, this.launched]) set.audit();
    return { height: this.height, blocks, leaves: this.leaves.count, nullifiers: this.nullifiers.count };
  }

  // -------------------------------------------------------------------------
  // Snapshot export (the import is js/store/snapshot.mjs)
  // -------------------------------------------------------------------------
  snapshotHeights() {
    return this.snapshots.map((s) => s.height);
  }
  #snapshotParts(point) {
    const W = this.meta.rootWindowCapacity,
      headers = [];
    for (let h = Math.max(1, point.height - W + 1); h <= point.height; h++) {
      const header = this.header(h);
      if (!header) throw new StoreError("Root-window headers of the snapshot are not held");
      headers.push(header);
    }
    const fixed = (set, count) => ({
        bytes: count * set.entryBytes,
        read: (offset, length) => set.seq.read(offset, length),
      }),
      memory = (buffer) => ({ bytes: buffer.length, read: (offset, length) => buffer.subarray(offset, offset + length) }),
      json = (value) => memory(Buffer.from(canonical(value), "utf8"));
    return {
      leaves: fixed(this.leaves, point.header.noteCount),
      nullifiers: fixed(this.nullifiers, point.header.nullifierCount),
      assets: fixed(this.assets, point.counts.assets),
      fees: fixed(this.fees, point.counts.fees),
      launched: fixed(this.launched, point.counts.launched),
      market: point.market ? memory(this.#readMarketFile(point.market)) : json(null),
      headers: json(headers),
      consensus: json(point.consensus ?? null),
    };
  }
  /**
   * The manifest of the snapshot at `height` (default: the newest snapshot
   * point). Deterministic: two honest nodes produce the same bytes for the
   * same height and chunk size.
   */
  snapshotManifest(height = this.snapshots.at(-1)?.height, { chunkBytes = 1 << 20 } = {}) {
    const point = this.snapshots.find((s) => s.height === height);
    if (!point) return null;
    const cached = this.manifests.get(height);
    if (cached && cached.chunkBytes === chunkBytes) return cached;
    const parts = [];
    for (const [name, part] of Object.entries(this.#snapshotParts(point))) {
      const chunks = [];
      for (let at = 0; at < part.bytes; at += chunkBytes)
        chunks.push(sha256(part.read(at, Math.min(chunkBytes, part.bytes - at))).toString("hex"));
      parts.push({ name, bytes: part.bytes, chunks });
    }
    const h = point.header,
      body = {
        format: SNAPSHOT_FORMAT,
        chainId: this.meta.chainId,
        genesisHash: this.meta.genesisHash,
        height,
        block: h.commitment,
        commits: {
          noteRoot: h.noteRoot,
          noteCount: h.noteCount,
          nullifierDigest: h.nullifierDigest,
          nullifierCount: h.nullifierCount,
          marketRoot: h.marketRoot,
          registryRoot: h.registryRoot,
        },
        chunkBytes,
        parts,
        // NOT committed by any header: numbering of the public feeds only.
        counters: { tape: point.counts.tape, launches: point.counts.launches, transactions: point.counts.transactions },
      },
      manifest = { ...body, manifestHash: sha256(Buffer.from(canonical(body), "utf8")).toString("hex") };
    this.manifests.set(height, manifest);
    return manifest;
  }
  /** Chunk `index` of part `name` of the snapshot at `height`, or null. */
  snapshotChunk(height, name, index, { chunkBytes = 1 << 20 } = {}) {
    const point = this.snapshots.find((s) => s.height === height);
    if (!point || !safe(index)) return null;
    const part = this.#snapshotParts(point)[name];
    if (!part || index * chunkBytes >= part.bytes) return null;
    return Buffer.from(part.read(index * chunkBytes, Math.min(chunkBytes, part.bytes - index * chunkBytes)));
  }
}

/** Registry digests from raw assets.seq (68-byte) and fees.seq (72-byte) entries. */
export function foldRegistry(tags, assets, fees) {
  const registry = { assetDigest: ZERO32, assetCount: 0, feeDigest: ZERO32, feeCount: 0 };
  for (let at = 0; at < assets.length; at += ENTRY.asset) {
    registry.assetDigest = taggedHash(tags.assetFold, registry.assetDigest, assets.subarray(at, at + 32), assets.subarray(at + 32, at + 64));
    registry.assetCount++;
  }
  for (let at = 0; at < fees.length; at += ENTRY.fee) {
    registry.feeDigest = taggedHash(
      tags.feeFold,
      registry.feeDigest,
      fees.subarray(at + 32, at + 64),
      fees.subarray(at + 64, at + 72),
      fees.subarray(at, at + 32),
    );
    registry.feeCount++;
  }
  return registry;
}
