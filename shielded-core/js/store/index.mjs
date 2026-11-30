// Persistent storage and sync for a v4 node: docs/chain/storage-and-sync.md.
export {
  openStore,
  Store,
  StoreError,
  CorruptStoreError,
  PrunedError,
  STORE_FORMAT,
  SNAPSHOT_FORMAT,
  stateDigestOf,
  registryRootOf,
} from "./store.mjs";
export { importSnapshot, checkManifest, SnapshotError } from "./snapshot.mjs";
export { encodeCompactBlock, decodeCompactBlock } from "./compact.mjs";
export { KeySet } from "./keyset.mjs";
import { PrunedError } from "./store.mjs";

/** The two ways a node may obtain history. The names are shown to operators. */
export const SYNC_MODES = Object.freeze({
  full: "Replays every block from genesis and verifies every proof. Trusts nobody.",
  snapshot:
    "Verifies the chain of block headers and validator signatures, loads a state snapshot that matches a signed header, then verifies every block after it. Trusts the validator quorum for everything before the snapshot.",
});
/** The two ways a node may come back up. */
export const RESTART_MODES = Object.freeze({
  trusted: "Loads this node's own last checkpoint and re-applies the blocks after it. No proof is verified again.",
  reverify: "Verifies every proof since genesis again and compares the result with the stored state.",
});

/** How much history a node keeps. */
export const HISTORY_MODES = Object.freeze({
  archive:
    "Keeps every block with its proofs. Can serve a full sync to new nodes and can re-verify itself.",
  pruned:
    "Keeps headers, statements, encrypted notes and state for every block, but deletes proofs older than the chosen number of blocks. Still verifies every new block in full and serves wallets and snapshots. Cannot serve old blocks with proofs and cannot re-verify itself.",
});

/**
 * Request handlers for the peer protocol, as plain functions of the request
 * parameters. Register each under its name with the P2P layer
 * (`node.handle(name, fn)`); encode Buffers as the transport requires.
 */
export function storeHandlers(store, { chunkBytes = 1 << 20, maxBlocks = 16, maxBlockBytes = 64 * 1024 * 1024 } = {}) {
  return {
    /** { height? } -> manifest of the newest snapshot at or below `height`, or null. */
    "snapshot.manifest": ({ height } = {}) => {
      const heights = store.snapshotHeights().filter((h) => height === undefined || h <= height);
      return heights.length ? store.snapshotManifest(heights.at(-1), { chunkBytes }) : null;
    },
    /** { height, part, index } -> Buffer or null. */
    "snapshot.chunk": ({ height, part, index }) => store.snapshotChunk(height, part, index, { chunkBytes }),
    /**
     * { from, limit? } -> { blocks, prunedBelow, height }. Full blocks with
     * proofs. A pruned node answers with an empty list and says from which
     * height it can serve; the requester then asks an archive node.
     */
    "blocks.range": ({ from, limit = maxBlocks }) => {
      const state = { prunedBelow: store.prunedBelow, base: store.base, height: store.height };
      try {
        return { ...state, blocks: store.blocks(from, Math.min(limit, maxBlocks), maxBlockBytes) };
      } catch (error) {
        if (error instanceof PrunedError) return { ...state, blocks: [] };
        throw error;
      }
    },
    /** { from, limit? } -> signed headers (every node, pruned or not, for the heights it holds). */
    "headers.range": ({ from, limit = 512 }) => store.headers(from, Math.min(limit, 512)),
    /** { from, limit? } -> compact wallet blocks (Buffers), no proofs. */
    "compact.range": ({ from, limit = 64 }) => store.compactBlocks(from, Math.min(limit, 64)),
  };
}
