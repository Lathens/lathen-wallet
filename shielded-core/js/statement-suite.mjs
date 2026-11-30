// Statement suites: the small set of things that differ between a statement-v4 chain
// (RISC Zero receipts, SHA-256 in-proof hashing) and a statement-v5 chain (Plonky3 STARK,
// Poseidon2 in-proof hashing). The ledger, store, fixture and indexer code is shared; a chain
// selects its suite by its genesis document's `version` (4 or 5) and NOTHING else.
//
// Every function here speaks hex (32-byte values) and decimal strings, like the ledger.
//
//   version, label, JOURNAL_BYTES, WITNESS_BYTES, KIND, KIND_NAMES, ZERO32, MAX_AMOUNT
//   decodeJournal(hex|bytes)            canonical decoder of the suite (throws)
//   journalHex(statement)               canonical 668-byte journal as hex
//   transactionId(journals) -> hex      v4: Lathen/v4/transaction, v5: Lathen/v5/transaction
//   envelopeHash(chain, slot, env, size) -> hex
//   ledgerLeaf(asset, amount, binding) -> hex  the leaf the LEDGER creates (pool output)
//   isAsset(hex)                        v5: a canonical Digest; v4: any 32 bytes
//   tree                                { Frontier, RootWindow, WitnessSet, DEPTH, CAPACITY, EMPTY_ROOT_HEX }
//   validateGenesis / genesisHash / genesisDomain / genesisLeaves / nativeSupply / NATIVE_ASSET_ID
//   rule(genesis)                       public description of the pinned proof system
//   verifierOptions(genesis)            third argument of every verifier call
//   verifierInput(proof, journalHex)    second argument of every verifier call
//   checkVerdict(verdict, genesis, journalHex) -> null | "untrusted" | "journal"
//   market                              boundary between in-proof assets and market-module ids
import * as c4 from "./v4-codec.mjs";
import * as c5 from "./v5-codec.mjs";
import * as t4 from "./v4-tree.mjs";
import * as t5 from "./v5-tree.mjs";
import { validateGenesisV4, genesisHashV4, genesisDomainV4 } from "./v4-genesis.mjs";
import { validateGenesisV5, genesisHashV5, genesisDomainV5 } from "./v5-genesis.mjs";
import { NATIVE_ASSET_ID as NATIVE_V4, genesisLeavesV4, nativeSupplyV4 } from "./v4-native.mjs";
import { NATIVE_ASSET_ID as NATIVE_V5, genesisLeavesV5, nativeSupplyV5 } from "./v5-native.mjs";

const HEX32 = /^[0-9a-f]{64}$/;
const treeOf = (t) =>
  Object.freeze({
    Frontier: t.Frontier,
    RootWindow: t.RootWindow,
    WitnessSet: t.WitnessSet,
    IncrementalTree: t.IncrementalTree,
    rootFromPath: t.rootFromPath,
    DEPTH: t.DEPTH,
    CAPACITY: t.CAPACITY,
    EMPTY_ROOT_HEX: t.EMPTY_ROOT_HEX,
  });
const IDENTITY_MARKET = Object.freeze({
  required: [],
  /** The journal object the market module is given. */
  journal: (s) => s,
  /** The in-proof asset of a market-module asset id named in `record` (a launch or trade record). */
  assetOf: (marketAsset) => marketAsset,
  tokenAsset: (record) => record.tokenAsset,
});

export const SUITE_V4 = Object.freeze({
  version: 4,
  label: "v4",
  JOURNAL_BYTES: c4.JOURNAL_BYTES,
  WITNESS_BYTES: c4.WITNESS_BYTES,
  KIND: c4.KIND,
  KIND_NAMES: c4.KIND_NAMES,
  ZERO32: c4.ZERO32,
  MAX_AMOUNT: c4.MAX_AMOUNT,
  decodeJournal: (j) => c4.decodeJournal(j),
  journalHex: (s) => c4.encodeJournal(c4.normalizeStatement(s)).toString("hex"),
  transactionId: (journals) => c4.transactionId(journals).toString("hex"),
  envelopeHash: (chain, slot, envelope, size) => c4.envelopeHash(chain, slot, envelope, size).toString("hex"),
  ledgerLeaf: (asset, amount, binding) => c4.noteLeaf(asset, BigInt(amount), binding).toString("hex"),
  isAsset: (hex) => typeof hex === "string" && HEX32.test(hex),
  tree: treeOf(t4),
  validateGenesis: validateGenesisV4,
  genesisHash: genesisHashV4,
  genesisDomain: genesisDomainV4,
  genesisLeaves: genesisLeavesV4,
  nativeSupply: nativeSupplyV4,
  NATIVE_ASSET_ID: NATIVE_V4,
  rule: (g) => ({ version: 4, imageId: g.proofImageId }),
  verifierOptions: (g) => ({ version: 4, imageId: g.proofImageId }),
  verifierInput: (proof) => ({ proof }),
  checkVerdict(verdict, g, journal) {
    if (!verdict || typeof verdict !== "object" || verdict.verified !== true || typeof verdict.imageId !== "string" || verdict.imageId !== g.proofImageId)
      return "untrusted";
    if (typeof verdict.journal !== "string" || verdict.journal !== journal) return "journal";
    return null;
  },
  market: IDENTITY_MARKET,
});

/**
 * v5 market boundary. The market module keeps its own 32-byte ids (SHA-256-derived pool id,
 * params hash and launch token id `Lathen/market/launch-asset/v1`), unchanged. In proofs a
 * launch token is the Digest PB_19(token id); every other asset (the native coin, a plain
 * issued asset used as a quote) is the same 32 bytes on both sides. The ledger maps:
 *   journal -> market: value_asset = PB_19(pool token)  ->  the pool's token id; the market's
 *                      statement-version label is v4 (the ledger has already required 5);
 *                      a value_asset equal to the RAW token id is refused (it could never
 *                      have been funded and must not be confused with the token).
 *   market -> notes:   a token id -> PB_19(token id); anything else unchanged.
 */
const V5_MARKET = Object.freeze({
  required: ["getPool"],
  journal(s, api, state) {
    const view = { ...s, version: 4 };
    if (s.kind !== c5.KIND.POOL_BUY && s.kind !== c5.KIND.POOL_SELL) return view;
    let pool = null;
    try {
      pool = api.getPool(state, s.market_ref);
    } catch {
      pool = null;
    }
    if (!pool || typeof pool.tokenAsset !== "string" || !HEX32.test(pool.tokenAsset)) return view; // the market refuses: unknown pool
    const digest = c5.externalAsset(pool.tokenAsset);
    if (s.value_asset === pool.tokenAsset && digest !== pool.tokenAsset) throw Error("raw market token id used as an asset");
    if (s.value_asset === digest) view.value_asset = pool.tokenAsset;
    return view;
  },
  assetOf(marketAsset, record) {
    return marketAsset === record.tokenAsset ? c5.externalAsset(marketAsset) : marketAsset;
  },
  tokenAsset: (record) => c5.externalAsset(record.tokenAsset),
});

export const SUITE_V5 = Object.freeze({
  version: 5,
  label: "v5",
  JOURNAL_BYTES: c5.JOURNAL_BYTES,
  WITNESS_BYTES: c5.WITNESS_BYTES,
  KIND: c5.KIND,
  KIND_NAMES: c5.KIND_NAMES,
  ZERO32: c5.ZERO32,
  MAX_AMOUNT: c5.MAX_AMOUNT,
  // The ledger admits only journals that pass the public-only statement rules (V).
  decodeJournal: (j) => c5.validateStatement(j),
  journalHex: (s) => c5.bytesToHex(c5.encodeJournal(s)),
  transactionId: (journals) => c5.transactionId(journals),
  envelopeHash: (chain, slot, envelope, size) => c5.envelopeHash(chain, slot, envelope, size),
  ledgerLeaf: (asset, amount, binding) => c5.noteLeaf(binding, asset, BigInt(amount)),
  isAsset: (hex) => typeof hex === "string" && HEX32.test(hex) && c5.isCanonicalDigest(hex),
  tree: treeOf(t5),
  validateGenesis: validateGenesisV5,
  genesisHash: genesisHashV5,
  genesisDomain: genesisDomainV5,
  genesisLeaves: genesisLeavesV5,
  nativeSupply: nativeSupplyV5,
  NATIVE_ASSET_ID: NATIVE_V5,
  rule: (g) => ({ version: 5, circuitId: g.circuitId, parameterSetId: g.parameterSetId }),
  verifierOptions: (g) => ({ version: 5, circuitId: g.circuitId, parameterSetId: g.parameterSetId }),
  // v5: the journal is the PUBLIC INPUT; the verifier is given it, it does not produce it.
  verifierInput: (proof, journal) => ({ proof, journal }),
  checkVerdict(verdict, g, journal) {
    if (
      !verdict ||
      typeof verdict !== "object" ||
      verdict.verified !== true ||
      typeof verdict.circuitId !== "string" ||
      verdict.circuitId !== g.circuitId
    )
      return "untrusted";
    if (typeof verdict.journal !== "string" || verdict.journal !== journal) return "journal";
    return null;
  },
  market: V5_MARKET,
});

/**
 * The suite of a genesis document: v5 exactly when `version === 5`; otherwise v4, whose
 * strict validator then refuses anything that is not a v4 genesis (with the v4 messages).
 */
export const suiteOf = (genesis) => (genesis?.version === 5 ? SUITE_V5 : SUITE_V4);
export const suiteOfVersion = (version) => (version === 4 ? SUITE_V4 : version === 5 ? SUITE_V5 : null);
