// Snapshot sync of a statement-v4 node (docs/chain/storage-and-sync.md 5.3,
// docs/chain/node-integration.md).
//
// What a node started with `--sync snapshot` does on its FIRST start:
//
//   1. HEADERS. Every header from height 1 to the snapshot height H is fetched
//      from peers and verified here, in order: the commitment recomputes, it
//      links to the previous header, time advances, the commit certificate is
//      valid for the validator set in force at that height (ML-DSA-87
//      precommits by more than two thirds of the voting power), evidence and
//      validator-set updates carried by the header are the certified ones
//      (the consensus root recomputes from them) and are applied, so the set
//      that certifies the next header is known. An operator-supplied
//      checkpoint (height, commitment) at or below H must be met exactly.
//      No peer is trusted for any of this.
//   2. SNAPSHOT. A manifest for height H is taken from a peer; the state is
//      imported by js/store/snapshot.mjs, which accepts it only if the
//      rebuilt note root, nullifier digest, registry root, market root and
//      root window equal the values in the header verified in step 1. The
//      consensus state the snapshot carries must equal the one derived in
//      step 1 from the header chain.
//   3. The caller opens the store and verifies EVERY LATER BLOCK in full.
//
// What is NOT checked: the proofs of the transactions before H. The node
// trusts that more than two thirds of the validator set would not have
// signed a block with an invalid transaction (SYNC_MODES.snapshot).
//
// Cost: one certificate verification per header since genesis. Starting the
// header walk at a checkpoint instead of at genesis is not implemented.
import fs from "node:fs";
import { createHash } from "node:crypto";
import { canonical } from "../primitives.mjs";
import { ValidatorSetTracker, evidenceId } from "../consensus-types.mjs";
import { genesisHashV4 } from "../v4-genesis.mjs";
import {
  blockCommitmentV4,
  consensusRootV4,
  consensusAfterV4,
  foldOffenceV4,
  genesisTipV4,
} from "../v4-ledger.mjs";
import { importSnapshot, checkManifest, SnapshotError } from "./snapshot.mjs";
import { StoreError } from "./files.mjs";
import { storeOptionsV4, headerCommitmentV4 } from "./ledger-v4.mjs";

export class SyncError extends StoreError {
  constructor(message) {
    super(message);
    this.name = "SyncError";
  }
}
const HEX32 = /^[0-9a-f]{64}$/;

/**
 * Verifier of a header chain from genesis. `push(header)` throws SyncError
 * unless `header` is the certified successor of the last one pushed.
 * `consensusValue()` is the value LedgerV4 keeps in the store for that state.
 */
export function headerChainVerifierV4(genesis, { checkpoints = [] } = {}) {
  const genesisHash = genesisHashV4(genesis),
    sets = new ValidatorSetTracker({
      chainId: genesis.chainId,
      genesisHash,
      validators: genesis.consensus.validators,
      setUpdateDelay: genesis.consensus.params.setUpdateDelay,
    }),
    pinned = new Map(checkpoints.map((c) => [c.height, c.commitment])),
    offences = [],
    keys = new Set();
  let height = 0,
    tip = genesisTipV4(genesis.chainId, genesisHash),
    time = genesis.time.genesisTime,
    offenceDigest = Buffer.alloc(32),
    changed = false,
    last = null;
  const fail = (why) => {
    throw new SyncError(`Header ${height + 1} refused: ${why}`);
  };
  return {
    get height() {
      return height;
    },
    get header() {
      return last;
    },
    sets,
    push(header) {
      if (!header || typeof header !== "object" || Array.isArray(header)) fail("not a header");
      if (header.version !== 4 || header.chain !== genesis.chainId || header.genesis !== genesisHash) fail("another chain");
      if (header.height !== height + 1) fail("out of order");
      for (const key of ["previous", "transactionsRoot", "noteRoot", "nullifierDigest", "marketRoot", "registryRoot", "validatorSetHash", "consensusRoot", "commitment"])
        if (typeof header[key] !== "string" || !HEX32.test(header[key])) fail(`field ${key}`);
      if (!Array.isArray(header.evidence) || (header.setUpdate !== null && (typeof header.setUpdate !== "object" || Array.isArray(header.setUpdate))))
        fail("consensus content");
      if (header.previous !== tip) fail("it does not extend the verified chain");
      if (!Number.isSafeInteger(header.time) || header.time <= time) fail("time does not advance");
      let commitment;
      try {
        commitment = blockCommitmentV4(header);
      } catch {
        fail("malformed");
      }
      if (commitment !== header.commitment) fail("the commitment does not recompute");
      if (pinned.has(header.height) && pinned.get(header.height) !== header.commitment)
        fail("it conflicts with the configured checkpoint");
      if (header.validatorSetHash !== sets.at(header.height).binding.setHash) fail("wrong validator set");
      try {
        sets.verifyCertificate(header.certificate, { height: header.height, blockId: header.commitment });
      } catch {
        fail("the commit certificate does not verify");
      }
      // Evidence and set update: verified as the ledger does, then bound to the
      // certified header through the consensus root.
      const fresh = [];
      let digest = offenceDigest,
        nextSet = null;
      try {
        if (header.evidence.length > genesis.consensus.params.maxEvidencePerBlock) throw Error();
        for (const item of header.evidence) {
          const proven = sets.verifyEvidence(item),
            id = evidenceId(item);
          if (keys.has(proven.key) || fresh.some((o) => o.key === proven.key)) throw Error();
          fresh.push({ key: proven.key, validator: proven.id, height: proven.height, round: proven.round, kind: proven.kind, evidence: id, recordedAt: header.height });
          digest = foldOffenceV4(digest, id);
        }
        if (header.setUpdate !== null) nextSet = sets.check(header.setUpdate, header.height);
        const expected = consensusRootV4(
          header.evidence,
          header.setUpdate,
          consensusAfterV4(sets, header.height, header.setUpdate, nextSet, digest, offences.length + fresh.length),
        );
        if (expected !== header.consensusRoot) throw Error();
      } catch {
        fail("evidence or validator-set update does not match the certified header");
      }
      for (const offence of fresh) {
        keys.add(offence.key);
        offences.push(offence);
      }
      offenceDigest = digest;
      if (nextSet) sets.apply(header.setUpdate, header.height);
      if (fresh.length || nextSet) changed = true;
      height = header.height;
      tip = header.commitment;
      time = header.time;
      last = header;
    },
    /** null while nothing changed since genesis (that is what the store then holds). */
    consensusValue() {
      return changed ? { v: 1, sets: sets.toJSON(), offences: offences.map((o) => ({ ...o })), offenceDigest: offenceDigest.toString("hex") } : null;
    },
  };
}

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * One snapshot chunk that matches the manifest, asked from `peers` in order. A peer that
 * does not answer, or answers with bytes that do not hash to the manifest's value for this
 * chunk, is skipped. When no peer serves matching bytes the last answer is returned (the
 * import then refuses it and names the chunk), or the last request error is thrown.
 */
export async function fetchSnapshotChunk({ manifest, part, index, peers, request, attempts = 3, pauseMs = 200 }) {
  const expected = manifest.parts.find((p) => p.name === part)?.chunks[index];
  let lastValue,
    lastError = null,
    answered = false;
  for (let round = 0; round < attempts; round++) {
    for (const id of peers) {
      let value;
      try {
        value = await request(id);
      } catch (error) {
        lastError = error;
        continue;
      }
      const bytes = value instanceof Uint8Array ? Buffer.from(value.buffer, value.byteOffset, value.length) : value;
      answered = true;
      lastValue = bytes;
      if (Buffer.isBuffer(bytes) && createHash("sha256").update(bytes).digest("hex") === expected) return bytes;
    }
    if (answered) break; // every reachable peer answered with other bytes: asking again changes nothing
    await wait(pauseMs);
  }
  if (answered) return lastValue;
  throw new SyncError(`No peer answered snapshot.chunk${lastError ? ` (${String(lastError.message ?? lastError).slice(0, 120)})` : ""}`);
}

/**
 * First start from a snapshot. Creates the store in the EMPTY (or absent)
 * directory `directory`. Throws SyncError / SnapshotError and leaves no
 * half-imported store behind.
 * @returns {{ height, commitment, headersVerified, bytes, chunks, ms, stateDigest, manifestHash, peers }}
 */
export async function snapshotSyncV4({
  p2p,
  genesis,
  market = null,
  directory,
  checkpoints = [],
  log = () => {},
  waitForPeersMs = 30_000,
  requestTimeoutMs = 30_000,
  headersPerRequest = 64,
  attempts = 3,
} = {}) {
  const started = Date.now(),
    peerIds = () => p2p.peers().map((peer) => peer.id);
  for (const deadline = started + waitForPeersMs; peerIds().length === 0; ) {
    if (Date.now() > deadline) throw new SyncError("Snapshot sync found no peer: check --seed");
    await wait(50);
  }
  // ---- the newest snapshot any peer offers (untrusted until step 2) ----
  let manifest = null,
    manifestPeer = null,
    seen = 0;
  const offerDeadline = started + waitForPeersMs;
  while (!manifest) {
    for (const id of peerIds()) {
      try {
        const candidate = await p2p.request(id, "snapshot.manifest", {}, { timeout: requestTimeoutMs });
        seen++;
        if (candidate === null || candidate === undefined) continue;
        checkManifest(candidate);
        if (!manifest || candidate.height > manifest.height) {
          manifest = candidate;
          manifestPeer = id;
        }
      } catch {}
    }
    if (manifest) break;
    if (Date.now() > offerDeadline)
      throw new SyncError(
        seen
          ? "No peer offers a state snapshot yet (snapshots are taken at fixed intervals). Use --sync full, or try again later"
          : "No peer answered the snapshot request. Use --sync full, or check --seed",
      );
    await wait(250);
  }
  const H = manifest.height;
  log(`snapshot sync: a peer offers the state at height ${H}; verifying every header and certificate from genesis first`);

  // ---- 1. headers and certificates from genesis to H ----
  const chain = headerChainVerifierV4(genesis, { checkpoints });
  const window = [],
    W = genesis.rootWindow + 1;
  while (chain.height < H) {
    // Any peer may answer; an answer that does not verify is dropped and the next peer is
    // asked. The sync fails only when NO peer serves a header that extends the verified chain.
    const before = chain.height;
    let refusal = null;
    for (let round = 0; round < attempts && chain.height === before; round++) {
      for (const id of peerIds()) {
        let value;
        try {
          value = await p2p.request(id, "headers.range", { from: before + 1, limit: Math.min(headersPerRequest, H - before) }, { timeout: requestTimeoutMs });
        } catch {
          continue;
        }
        const headers = Array.isArray(value) ? value : value?.headers;
        if (!Array.isArray(headers) || headers.length === 0) continue;
        try {
          for (const header of headers) {
            if (chain.height >= H) break;
            chain.push(header);
            window.push(header);
            if (window.length > W) window.shift();
          }
        } catch (error) {
          if (!(error instanceof SyncError)) throw error;
          refusal ??= error;
        }
        if (chain.height > before) break;
      }
      if (chain.height === before) await wait(200);
    }
    if (chain.height === before)
      throw refusal ?? new SyncError(`No peer returned the headers from height ${before + 1}`);
  }
  const trustedHeader = chain.header;
  for (const point of checkpoints)
    if (point.height > H) log(`checkpoint at height ${point.height} is above the snapshot; it is enforced when that block arrives`);

  // ---- 2. the state, checked against that header ----
  if (fs.existsSync(directory) && fs.readdirSync(directory).length) throw new SyncError("Snapshot sync needs an empty store directory");
  const expectedConsensus = chain.consensusValue();
  let result;
  try {
    result = await importSnapshot(directory, {
      manifest,
      trustedHeader,
      trustedHeaders: window,
      headerCommitment: headerCommitmentV4,
      store: storeOptionsV4(genesis, market),
      fetchChunk: (part, index) =>
        fetchSnapshotChunk({
          manifest,
          part,
          index,
          // The peer whose manifest this is comes first: the "headers" part holds each block's
          // commit certificate, and two honest nodes may hold DIFFERENT valid certificates for
          // one block (any quorum of precommits), so only that peer is sure to serve these bytes.
          peers: [manifestPeer, ...peerIds().filter((id) => id !== manifestPeer)],
          request: (id) => p2p.request(id, "snapshot.chunk", { height: H, part, index }, { timeout: requestTimeoutMs }),
          attempts,
        }),
      verifyConsensus(value) {
        if (canonical(value ?? null) !== canonical(expectedConsensus ?? null))
          throw new SnapshotError("Snapshot rejected: its validator sets or offences are not the ones the verified header chain yields");
      },
    });
  } catch (error) {
    // Never leave a directory that a later start could mistake for a store.
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    throw error;
  }
  return {
    height: H,
    commitment: trustedHeader.commitment,
    headersVerified: chain.height,
    bytes: result.bytes,
    chunks: result.chunks,
    stateDigest: result.stateDigest,
    manifestHash: result.manifestHash,
    ms: Date.now() - started,
  };
}
