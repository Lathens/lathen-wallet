// Snapshot import: builds a store at height H from chunks served by peers.
// Formats and the trust statement: docs/chain/storage-and-sync.md.
//
// Nothing a peer sends is trusted. The ONLY trust anchor is `trustedHeader`:
// the header at height H, which the CALLER has verified through the consensus
// rules (validator certificates from genesis, or from a checkpoint the
// operator chose). Chunk hashes in the manifest only attribute a bad chunk to
// the peer that served it; what decides is that the reconstructed state
// reproduces every state value in that header:
//
//   leaves, in order        -> note root, note count
//   nullifiers, in order    -> nullifier fold, nullifier count
//   assets and fees, in order -> registry root
//   market state            -> market root (through the market module)
//   root-window headers     -> hash-linked backwards from the trusted header
//
// A snapshot that passes cannot differ from the true state in any of those
// (short of a SHA-256 collision). What the header does not commit to is
// listed in the document: feed numbering, and the height recorded per asset.
import fs from "node:fs";
import path from "node:path";
import { canonical } from "../primitives.mjs";
import { taggedHash } from "../v4-codec.mjs";
import { RootWindow } from "../v4-tree.mjs";
import { FlatFile, StoreError, atomicWrite, sha256 } from "./files.mjs";
import { FILES, ENTRY, SNAPSHOT_FORMAT, metaOf, registryRootOf, foldRegistry, writeCheckpointFile, genesisNoteRootOf, suiteOfMeta } from "./store.mjs";

export class SnapshotError extends StoreError {
  constructor(message) {
    super(message);
    this.name = "SnapshotError";
  }
}
const HEX32 = /^[0-9a-f]{64}$/;
const PARTS = ["leaves", "nullifiers", "assets", "fees", "launched", "market", "headers", "consensus"];
const ENTRY_BYTES = { leaves: ENTRY.leaf, nullifiers: ENTRY.nullifier, assets: ENTRY.asset, fees: ENTRY.fee, launched: ENTRY.launched };
const SMALL_PART_LIMIT = 256 * 1024 * 1024;

/** Structural check of a manifest received from a peer. Proves nothing about its content. */
export function checkManifest(manifest, { maxChunkBytes = 16 * 1024 * 1024 } = {}) {
  const bad = (why) => {
    throw new SnapshotError(`Invalid snapshot manifest: ${why}`);
  };
  if (!manifest || typeof manifest !== "object" || manifest.format !== SNAPSHOT_FORMAT) bad("format");
  const { manifestHash, ...body } = manifest;
  if (sha256(Buffer.from(canonical(body), "utf8")).toString("hex") !== manifestHash) bad("manifest hash");
  if (!Number.isSafeInteger(manifest.height) || manifest.height < 1) bad("height");
  if (!Number.isSafeInteger(manifest.chunkBytes) || manifest.chunkBytes < 1024 || manifest.chunkBytes > maxChunkBytes)
    bad("chunk size");
  if (!Array.isArray(manifest.parts) || manifest.parts.map((p) => p?.name).join() !== PARTS.join()) bad("parts");
  for (const part of manifest.parts) {
    if (!Number.isSafeInteger(part.bytes) || part.bytes < 0) bad("part size");
    if (
      !Array.isArray(part.chunks) ||
      part.chunks.length !== Math.ceil(part.bytes / manifest.chunkBytes) ||
      part.chunks.some((c) => !HEX32.test(c))
    )
      bad("chunk list");
    if (ENTRY_BYTES[part.name] ? part.bytes % ENTRY_BYTES[part.name] !== 0 : part.bytes > SMALL_PART_LIMIT) bad("part size");
  }
  for (const key of ["tape", "launches", "transactions"])
    if (!Number.isSafeInteger(manifest.counters?.[key]) || manifest.counters[key] < 0) bad("counters");
  return manifest;
}

/**
 * Imports a snapshot into the EMPTY directory `directory`.
 *
 * @param o.manifest        manifest received from a peer
 * @param o.fetchChunk      async (partName, index) -> Buffer (any peer; a wrong chunk throws SnapshotError
 *                          with `.part` and `.index` so the caller can blame that peer and retry)
 * @param o.trustedHeader   the header at manifest.height, ALREADY VERIFIED by the caller through consensus
 * @param o.headerCommitment (header) -> hex: recomputes a header's commitment from its fields
 * @param o.store           identity options as for openStore (chainId, genesisHash, domain, genesisTip,
 *                          envelopeBytes, rootWindowCapacity), plus `market` (module) when markets are enabled
 * @param o.verifyConsensus optional (consensusBlob, trustedHeader) -> must throw unless the opaque
 *                          consensus state (validator set, …) is the one the header commits to
 * @returns { height, stateDigest, bytes, chunks }
 */
export async function importSnapshot(directory, o) {
  const fail = (why) => {
    throw new SnapshotError(`Snapshot rejected: ${why}`);
  };
  const manifest = checkManifest(o.manifest),
    header = o.trustedHeader,
    meta = metaOf(o.store),
    market = o.store.market ?? null,
    H = manifest.height;
  if (typeof o.headerCommitment !== "function") throw new StoreError("headerCommitment is required");
  // 1. The manifest must describe the block the caller trusts.
  if (manifest.chainId !== meta.chainId || manifest.genesisHash !== meta.genesisHash) fail("it belongs to a different chain");
  if (!header || header.height !== H || header.commitment !== manifest.block || o.headerCommitment(header) !== header.commitment)
    fail("it is not for the trusted block header");
  const part = Object.fromEntries(manifest.parts.map((p) => [p.name, p]));
  if (part.leaves.bytes !== header.noteCount * 32) fail("leaf count differs from the header");
  if (part.nullifiers.bytes !== header.nullifierCount * 32) fail("nullifier count differs from the header");

  if (path.resolve(directory).split(path.sep).includes(".runtime")) throw new StoreError("Refusing to import inside a .runtime directory");
  fs.mkdirSync(directory, { recursive: true });
  if (fs.readdirSync(directory).length) throw new StoreError("Snapshot import needs an empty directory");
  const marker = path.join(directory, FILES.importing);
  fs.writeFileSync(marker, `${H}\n`);
  const stateDir = path.join(directory, FILES.state);
  fs.mkdirSync(stateDir);
  fs.mkdirSync(path.join(directory, FILES.proofs));

  // 2. Download. Every chunk is checked against the manifest before it is used.
  let bytes = 0,
    chunks = 0;
  async function* stream(name) {
    const p = part[name];
    for (let i = 0; i < p.chunks.length; i++) {
      const chunk = await o.fetchChunk(name, i),
        want = Math.min(manifest.chunkBytes, p.bytes - i * manifest.chunkBytes);
      if (!Buffer.isBuffer(chunk) || chunk.length !== want || sha256(chunk).toString("hex") !== p.chunks[i]) {
        const error = new SnapshotError(`Snapshot chunk ${name}/${i} does not match the manifest`);
        error.part = name;
        error.index = i;
        throw error;
      }
      bytes += chunk.length;
      chunks++;
      yield chunk;
    }
  }
  /** Streams a fixed-entry part to its .seq file, calling `each(entryBuffer, offset)` per entry. */
  async function toFile(name, each) {
    const file = new FlatFile(path.join(stateDir, `${name}.seq`)),
      size = ENTRY_BYTES[name];
    let carry = Buffer.alloc(0);
    try {
      for await (const chunk of stream(name)) {
        file.append(chunk);
        const data = carry.length ? Buffer.concat([carry, chunk]) : chunk,
          whole = data.length - (data.length % size);
        for (let at = 0; at < whole; at += size) each(data, at);
        carry = Buffer.from(data.subarray(whole));
      }
      file.sync();
    } finally {
      file.close();
    }
    if (carry.length) fail(`${name} has a partial entry`);
  }
  async function small(name) {
    const list = [];
    for await (const chunk of stream(name)) list.push(chunk);
    return Buffer.concat(list);
  }

  // 3. Rebuild every committed value while the data streams in.
  const frontier = new (suiteOfMeta(meta).tree.Frontier)(meta.treeDepth);
  await toFile("leaves", (data, at) => frontier.append(Buffer.from(data.subarray(at, at + 32))));
  if (frontier.rootHex() !== header.noteRoot || frontier.size !== header.noteCount)
    fail("the leaves do not hash to the note root of the trusted header");
  let digest = Buffer.alloc(32);
  await toFile("nullifiers", (data, at) => {
    digest = taggedHash(meta.tags.nullifierFold, digest, data.subarray(at, at + 32));
  });
  if (digest.toString("hex") !== header.nullifierDigest)
    fail("the nullifiers do not fold to the nullifier digest of the trusted header");
  await toFile("assets", () => {});
  await toFile("fees", () => {});
  await toFile("launched", () => {});
  const registry = foldRegistry(
    meta.tags,
    fs.readFileSync(path.join(stateDir, "assets.seq")),
    fs.readFileSync(path.join(stateDir, "fees.seq")),
  );
  if (registryRootOf(registry, meta.tags) !== header.registryRoot)
    fail("the asset and fee lists do not fold to the registry root of the trusted header");

  const marketBytes = await small("market");
  let marketRef = null;
  const launchedCount = part.launched.bytes / 32;
  if (market) {
    let state;
    try {
      state = market.deserializeMarketState(JSON.parse(marketBytes.toString("utf8")));
    } catch {
      fail("the market state cannot be parsed");
    }
    if (market.marketRoot(state) !== header.marketRoot) fail("the market state does not hash to the market root of the trusted header");
    // Canonical re-serialisation, so the stored file never depends on the peer's formatting.
    const canon = Buffer.from(canonical(market.serializeMarketState(state)), "utf8"),
      file = `market-${H}.json`;
    atomicWrite(path.join(directory, file), canon);
    marketRef = { file, sha256: sha256(canon).toString("hex"), bytes: canon.length };
    // The launched-asset list is committed through the pools of the market
    // state when the module lists them (the real module does).
    const pools = market.serializeMarketState(state).pools;
    if (Array.isArray(pools) && pools.every((p) => HEX32.test(p?.tokenAsset ?? ""))) {
      const mine = fs.readFileSync(path.join(stateDir, "launched.seq")),
        listed = new Set();
      for (let at = 0; at < mine.length; at += 32) listed.add(mine.toString("hex", at, at + 32));
      if (listed.size !== pools.length || pools.some((p) => !listed.has(suiteOfMeta(meta).market.tokenAsset(p)))) // v5: PB_19 of the market id
        fail("the launched-asset list does not match the pools of the market state");
    }
  } else if (marketBytes.toString("utf8") !== "null" || header.marketRoot !== "00".repeat(32) || launchedCount !== 0)
    fail("it carries market state but markets are not enabled");

  // 4. Root window: the headers of the last W blocks, hash-linked up to the trusted header.
  const headerBytes = await small("headers");
  let headers;
  try {
    headers = JSON.parse(headerBytes.toString("utf8"));
  } catch {
    fail("the header list cannot be parsed");
  }
  const W = meta.rootWindowCapacity,
    firstHeight = Math.max(1, H - W + 1);
  if (!Array.isArray(headers) || headers.length !== H - firstHeight + 1) fail("wrong number of root-window headers");
  // The last header must be the trusted BLOCK. It is compared by its commitment, which covers
  // every field except the attestation (signature / commit certificate): two honest nodes may
  // hold different valid certificates for one block (any quorum of precommits), so the peer's
  // bytes need not equal the header this node verified. What is KEPT is the verified header.
  const last = headers.at(-1);
  if (!last || last.commitment !== header.commitment || o.headerCommitment(last) !== header.commitment)
    fail("the header list does not end at the trusted header");
  headers[headers.length - 1] = header;
  for (let i = headers.length - 1; i >= 0; i--) {
    const h = headers[i];
    if (
      !h ||
      h.height !== firstHeight + i ||
      !HEX32.test(h.noteRoot ?? "") ||
      o.headerCommitment(h) !== h.commitment ||
      (i + 1 < headers.length && headers[i + 1].previous !== h.commitment)
    )
      fail(`root-window header ${firstHeight + i} is not an ancestor of the trusted header`);
  }
  const window = new RootWindow(W);
  if (firstHeight === 1) {
    if (headers[0].previous !== meta.genesisTip) fail("the header list does not start at genesis");
    if (W > H) window.push(0, genesisNoteRootOf(meta)); // the genesis notes, or the empty tree
  }
  for (const h of headers) window.push(h.height, h.noteRoot);
  // Headers the caller verified itself (with their certificates) replace the peer's copies of
  // the same blocks, so that no attestation this node did not check is stored or served.
  for (const verified of o.trustedHeaders ?? []) {
    const at = verified.height - firstHeight;
    if (at >= 0 && at < headers.length && headers[at].commitment === verified.commitment) headers[at] = verified;
  }

  const consensusBytes = await small("consensus");
  let consensus;
  try {
    consensus = JSON.parse(consensusBytes.toString("utf8"));
  } catch {
    fail("the consensus state cannot be parsed");
  }
  if (o.verifyConsensus) await o.verifyConsensus(consensus, header);
  else if (consensus !== null) fail("it carries consensus state but no verifier for it was supplied");

  // 5. Commit: META.json and the checkpoint make the directory a store; the
  //    marker is removed last. openStore() builds the sorted segments.
  atomicWrite(path.join(directory, FILES.baseHeaders), JSON.stringify(headers));
  const state = {
    height: H,
    base: H,
    tip: header.commitment,
    tipTime: header.time,
    tipHeader: header,
    frontier: frontier.toJSON(),
    rootWindow: window.toJSON(),
    nullifierDigest: header.nullifierDigest,
    nullifierCount: header.nullifierCount,
    noteCount: header.noteCount,
    registry: {
      assetDigest: registry.assetDigest.toString("hex"),
      assetCount: registry.assetCount,
      feeDigest: registry.feeDigest.toString("hex"),
      feeCount: registry.feeCount,
    },
    counts: {
      transactions: manifest.counters.transactions,
      tape: manifest.counters.tape,
      launches: manifest.counters.launches,
      launched: launchedCount,
    },
    bases: {
      tape: manifest.counters.tape,
      launches: manifest.counters.launches,
      transactions: manifest.counters.transactions,
    },
    journalBytes: 0,
    market: marketRef,
    hasMarket: !!market,
    prunedBelow: H + 1,
    proofEnd: null,
    snapshots: [],
    consensus,
  };
  writeCheckpointFile(directory, meta, state);
  atomicWrite(path.join(directory, FILES.meta), JSON.stringify(meta, null, 2));
  fs.rmSync(marker);
  return { height: H, stateDigest: state.stateDigest, bytes, chunks, manifestHash: manifest.manifestHash };
}
