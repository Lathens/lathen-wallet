// Lathen P2P sync protocol, transport side only.
//
// This module moves blocks, headers and snapshot chunks between peers with
// bounded batches and backpressure. It decides NOTHING about validity: every
// block, header, manifest and chunk is handed to a callback supplied by the
// ledger / storage layer, and a callback that throws marks the batch as bad
// (the sender is penalised and another peer is tried).
//
// Methods served (request/response over js/p2p-core.mjs):
//   status             ()                  -> { height, tip }
//   blocks.range       { from, limit }     -> { from, blocks: [...], more }
//   headers.range      { from, limit }     -> { from, headers: [...], more }
//   snapshot.manifest  { id? }             -> manifest (JSON, defined by the storage layer)
//   snapshot.chunk     { id, index }       -> bytes
//
// See docs/chain/p2p.md.
import { P2PError } from "./p2p-wire.mjs";

const KiB = 1024,
  MiB = 1024 * KiB;
export const SYNC_DEFAULTS = Object.freeze({
  maxBlocksPerRequest: 16,
  maxHeadersPerRequest: 256,
  maxBatchBytes: 6 * MiB, // must stay below the node's maxResponseBytes
  maxChunkBytes: 1 * MiB,
  maxConcurrentServes: 4, // range/chunk requests being served at once, all peers together
  requestTimeoutMs: 30_000,
  busyRetryMs: 500,
  maxAttemptsPerBatch: 6,
  badBatchPenalty: 20,
});

const bad = (message) => new P2PError("EBADREQUEST", message);
function index(value, label) {
  if (!Number.isSafeInteger(value) || value < 0) throw bad(`Invalid ${label}`);
  return value;
}

/**
 * Serve sync requests from this node and track peer tips.
 *
 * @param node             a P2P node (real or in-memory)
 * @param source.getStatus () => { height, tip }
 * @param source.getBlocks (from, limit) => array of JSON blocks starting at height `from`
 * @param source.getHeaders (from, limit) => array of JSON headers            (optional)
 * @param source.snapshot  { getManifest(params), getChunk(id, index) -> Uint8Array }  (optional)
 * @param source.onTip     (peerId, { height, tip }) => void                  (optional)
 */
export function attachSync(node, { getStatus, getBlocks, getHeaders = null, snapshot = null, onTip = null, limits = {} } = {}) {
  const lim = { ...SYNC_DEFAULTS, ...limits };
  let serving = 0;
  // Global backpressure: beyond the limit a peer is told "busy" at once
  // instead of having its work queued behind others.
  const bounded = (fn) => async (params, peerId) => {
    if (serving >= lim.maxConcurrentServes) throw new P2PError("EBUSY", "Busy");
    serving++;
    try {
      return await fn(params ?? {}, peerId);
    } finally {
      serving--;
    }
  };
  const range = (name, get, maxItems) =>
    bounded(async ({ from, limit }) => {
      index(from, "from");
      const want = Math.min(maxItems, limit === undefined ? maxItems : index(limit, "limit"));
      if (want === 0) throw bad("Invalid limit");
      const items = await get(from, want);
      if (!Array.isArray(items)) throw new Error(`${name} source must return an array`);
      const out = [];
      let size = 0;
      for (const item of items.slice(0, want)) {
        const bytes = Buffer.byteLength(JSON.stringify(item));
        // Always at least one item, then stop at the byte budget.
        if (out.length > 0 && size + bytes > lim.maxBatchBytes) break;
        if (bytes > lim.maxBatchBytes) throw bad("Item exceeds the batch byte limit");
        out.push(item);
        size += bytes;
      }
      return { from, [name]: out, more: out.length < items.length || items.length === want };
    });

  node.handle("status", async () => {
    const { height, tip = "" } = await getStatus();
    return { height, tip };
  });
  node.handle("blocks.range", range("blocks", getBlocks, lim.maxBlocksPerRequest));
  if (getHeaders) node.handle("headers.range", range("headers", getHeaders, lim.maxHeadersPerRequest));
  if (snapshot) {
    node.handle(
      "snapshot.manifest",
      bounded((params) => snapshot.getManifest(params)),
    );
    node.handle(
      "snapshot.chunk",
      bounded(async ({ id, index: i }) => {
        if (typeof id !== "string" || id.length === 0 || id.length > 200) throw bad("Invalid snapshot id");
        index(i, "index");
        const chunk = await snapshot.getChunk(id, i);
        if (chunk === null || chunk === undefined) throw bad("No such chunk");
        if (!(chunk instanceof Uint8Array)) throw new Error("getChunk must return a Uint8Array");
        if (chunk.length > lim.maxChunkBytes) throw new Error("Snapshot chunk exceeds maxChunkBytes");
        return chunk;
      }),
    );
  }
  const off = onTip ? node.on("peer:status", ({ id, height, tip }) => onTip(id, { height, tip })) : () => {};
  return {
    // Tell every peer about a new tip. Peers see it in peers()[i].height.
    announce: ({ height, tip = "" }) => node.setStatus({ height, tip }),
    detach: off,
    limits: lim,
  };
}

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
function pickPeer(node, minHeight, avoid, rng) {
  const all = node.peers().filter((p) => !avoid.has(p.id)),
    ahead = all.filter((p) => p.height !== null && p.height >= minHeight),
    pool = ahead.length ? ahead : all.filter((p) => p.height === null);
  return pool.length ? pool[Math.floor(rng() * pool.length)] : null;
}

/**
 * Pull blocks `from`..`to` (or to the best height peers have announced) in
 * bounded batches. The next batch is requested only after `onBlocks` resolved
 * for the previous one, so the ledger sets the pace. `onBlocks(blocks, peerId)`
 * must validate and apply; if it throws, the batch is discarded, the peer is
 * penalised and another peer is asked. Apply a batch atomically, or throw an
 * error with a numeric `applied` (blocks of the batch already applied).
 *
 * Returns { height, batches, attempts, complete }.
 */
export async function syncBlocks(node, { from, to = null, onBlocks, limits = {}, method = "blocks.range", field = "blocks", rng = Math.random, sleep = wait }) {
  const lim = { ...SYNC_DEFAULTS, ...limits };
  let next = index(from, "from"),
    batches = 0,
    attempts = 0;
  for (;;) {
    const target = to ?? Math.max(-1, ...node.peers().map((p) => p.height ?? -1));
    if (next > target) return { height: next - 1, batches, attempts, complete: true };
    const avoid = new Set();
    let done = false;
    for (let attempt = 0; attempt < lim.maxAttemptsPerBatch && !done; attempt++) {
      const peer = pickPeer(node, next, avoid, rng);
      if (!peer) break;
      attempts++;
      let answer;
      try {
        answer = await node.request(peer.id, method, { from: next, limit: Math.min(lim.maxBlocksPerRequest, target - next + 1) }, { timeout: lim.requestTimeoutMs });
      } catch (error) {
        if (error.code === "EBUSY") await sleep(lim.busyRetryMs);
        else avoid.add(peer.id);
        continue;
      }
      const items = answer?.[field];
      if (answer?.from !== next || !Array.isArray(items) || items.length === 0 || items.length > lim.maxBlocksPerRequest) {
        node.penalize(peer.id, "bad-sync-response", lim.badBatchPenalty);
        avoid.add(peer.id);
        continue;
      }
      try {
        await onBlocks(items, peer.id);
      } catch (error) {
        node.penalize(peer.id, "bad-block-batch", lim.badBatchPenalty);
        avoid.add(peer.id);
        // A ledger that applied a valid prefix before failing says how many.
        if (Number.isSafeInteger(error?.applied) && error.applied > 0 && error.applied < items.length) next += error.applied;
        continue;
      }
      next += items.length;
      batches++;
      done = true;
    }
    if (!done) return { height: next - 1, batches, attempts, complete: false };
  }
}

/**
 * Fetch a snapshot chunk by chunk from the given peers.
 *
 * `onManifest(manifest, peerId)` must check the manifest against something the
 * caller already trusts and return the number of chunks. `onChunk(index, bytes,
 * peerId)` must verify the chunk (for example against a hash in the manifest)
 * and store it; throwing rejects the chunk, penalises the peer and moves on to
 * the next peer. Chunks are requested one at a time, in order.
 */
export async function fetchSnapshot(node, peerIds, { id = undefined, onManifest, onChunk, limits = {}, sleep = wait }) {
  const lim = { ...SYNC_DEFAULTS, ...limits };
  let manifest = null,
    count = 0,
    source = null;
  for (const peerId of peerIds) {
    try {
      const candidate = await node.request(peerId, "snapshot.manifest", id === undefined ? {} : { id }, { timeout: lim.requestTimeoutMs });
      count = await onManifest(candidate, peerId);
      if (!Number.isSafeInteger(count) || count < 0) throw new Error("onManifest must return the chunk count");
      manifest = candidate;
      source = peerId;
      break;
    } catch (error) {
      if (!(error instanceof P2PError)) node.penalize(peerId, "bad-snapshot-manifest", lim.badBatchPenalty);
    }
  }
  if (!manifest) return { complete: false, chunks: 0, manifest: null };
  const snapshotId = id ?? manifest.id,
    order = [source, ...peerIds.filter((p) => p !== source)];
  for (let i = 0; i < count; i++) {
    let stored = false;
    for (let attempt = 0; attempt < lim.maxAttemptsPerBatch && !stored; attempt++) {
      const peerId = order[attempt % order.length];
      let bytes;
      try {
        bytes = await node.request(peerId, "snapshot.chunk", { id: snapshotId, index: i }, { timeout: lim.requestTimeoutMs });
      } catch (error) {
        if (error.code === "EBUSY") await sleep(lim.busyRetryMs);
        continue;
      }
      try {
        if (!(bytes instanceof Uint8Array) || bytes.length > lim.maxChunkBytes) throw new Error("bad chunk");
        await onChunk(i, bytes, peerId);
        stored = true;
      } catch {
        node.penalize(peerId, "bad-snapshot-chunk", lim.badBatchPenalty);
      }
    }
    if (!stored) return { complete: false, chunks: i, manifest };
  }
  return { complete: true, chunks: count, manifest };
}
