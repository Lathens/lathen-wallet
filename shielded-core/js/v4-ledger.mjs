// Statement v4 ledger: a fresh chain with no legacy statement, hash or block
// format. Implements the ledger-side rules of
// shielded-core/staging/v4/vectors/FORMAT.md section 8.
//
// State (all bounded per block, O(depth) or compact per item):
//   - note tree FRONTIER only (depth 32), js/v4-tree.mjs
//   - accepted-root window by height (genesis.rootWindow + 1 roots)
//   - nullifier set and never-repeat commitment set (flat hash sets)
//   - issued plain assets, launch-fee accounting
//   - market state (pools, launches) owned by the injected market module
//
// Block: 0..maxTransactionsPerBlock transactions, 0..maxEvidencePerBlock
// equivocation proofs and at most one validator-set update; never empty. The
// header (hashed into the block commitment) binds parent, height, time,
// transaction root, note-tree root and count, the nullifier accumulator and
// count, the market root, the registry root, the hash of the validator set
// that certifies the block and a consensus root (evidence and set update of
// this block, the set in force next, a pending set, recorded offences).
//
// Finality: a block is accepted only with a COMMIT CERTIFICATE - ML-DSA-87
// precommit signatures over (chain, genesis, set, height, round, commitment)
// by more than two thirds of the voting power of the set in force at that
// height (js/consensus-types.mjs). The certificate is stored with the block
// and is not part of any hash. Transactions inside a block are in ascending
// order of TH(order, previous commitment || transaction id).
//
// Two ways to extend the chain:
//   - consensus (js/consensus-node.mjs): buildBlock() -> validateBlock() on
//     every validator -> commitDecided(block, certificate);
//   - SOLO sealing, only while the set in force has exactly ONE validator and
//     this ledger holds its key: proposeBlock() builds, certifies with that
//     one precommit (round 0) and commits. A solo chain is NOT Byzantine
//     fault tolerant.
//
// Transaction container:
//   { proofs: [p] | [p0, p1], journals: [hex668] (one per proof),
//     envelopes: [base64 ...], launch?: { ...public launch parameters } }
// One proof: SPEND, ISSUANCE, POOL_BUY, POOL_SELL or LAUNCH. Two proofs: the
// two halves of ONE exchange, role 0 first, accepted together or not at all.
// Envelopes: two per proof (slots 0, 1), plus one (slot 2) for a pool intent.
// `journals` are the bytes the client CLAIMS each proof commits to; they are
// used for admission pre-checks and must equal the verifier's journal exactly.
//
// Durability, two back ends (constructor option `storage`):
//   "log"   (default; reference implementation, tests, --reverify): one
//           checksummed, fsync'd record per block in an append-only log
//           (chain-next/append-log.mjs); the nullifier and commitment sets, the
//           tape and the transaction index are in memory; startup replays every
//           block through the same rules, including proof verification.
//   "store" (what js/v4-node.mjs runs): the persistent store of js/store/
//           (docs/chain/storage-and-sync.md). The commit point is the fsync of
//           the block record in the store's journal; the two big sets, bodies,
//           proofs, tape and transaction index are on disk; startup adopts the
//           store's checkpoint WITHOUT verifying any proof again (trusted
//           restart: this node verified those blocks before it wrote them) and
//           checks that the restored state is the one the certified tip header
//           commits to. Snapshot-started and proof-pruned stores are supported.
// A torn final record is set aside and dropped on open; any other damage stops
// startup (fail closed). `recovery.droppedTailBytes > 0` after a store open
// means a block this node may have signed for is gone: see
// docs/chain/node-integration.md (a validator must resync before it signs).
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { canonical } from "./primitives.mjs";
import { LedgerError, TAPE_NOTICE } from "./ledger.mjs";
import { AppendLog } from "../chain-next/append-log.mjs";
import { HashSet32 } from "../chain-next/nullifier-set.mjs";
import {
  KIND,
  KIND_NAMES,
  ZERO32,
  JOURNAL_BYTES,
  WITNESS_BYTES,
  MAX_AMOUNT,
  taggedHash,
  decodeJournal,
  encodeJournal,
  normalizeStatement,
  envelopeHash,
  noteLeaf,
  transactionId,
} from "./v4-codec.mjs";
import { Frontier, RootWindow, CAPACITY, DEPTH, EMPTY_ROOT_HEX } from "./v4-tree.mjs";
import { genesisHashV4, consensusSummaryV4, consensusSummaryOfSetV4 } from "./v4-genesis.mjs";
import { suiteOf } from "./statement-suite.mjs";
import {
  ConsensusError,
  ValidatorSetTracker,
  makeBinding,
  makeValidatorSet,
  CONSENSUS_CONTEXTS,
  signingPreimage,
  validatorSetHash,
  evidenceId,
  orderKey,
} from "./consensus-types.mjs";

export { LedgerError, TAPE_NOTICE };
export const BLOCK_VERSION_V4 = 4;
export const BLOCK_LOG_FILE = "blocks-v4.log";
export const STORE_DIRECTORY = "store";
export const MAX_LAUNCH_JSON_BYTES = 4096;
export const LEDGER_TAGS = Object.freeze({
  block: "Lathen/v4/block",
  genesisTip: "Lathen/v4/genesis-tip",
  txBody: "Lathen/v4/tx-body",
  txEffects: "Lathen/v4/tx-effects",
  txProofs: "Lathen/v4/tx-proofs",
  txRoot: "Lathen/v4/tx-root",
  nullifierFold: "Lathen/v4/nullifier-fold",
  assetFold: "Lathen/v4/registry-asset",
  feeFold: "Lathen/v4/registry-fee",
  registry: "Lathen/v4/registry",
  consensusBody: "Lathen/v4/consensus-body",
  consensusState: "Lathen/v4/consensus-state",
  consensusRoot: "Lathen/v4/consensus-root",
  offenceFold: "Lathen/v4/offence-fold",
});
export const MAX_VERIFIED_CACHE = 4096;
const ENVELOPE_MAGIC = Buffer.from("LNR1");
const HEX32 = /^[0-9a-f]{64}$/;
const BLOCK_KEYS = [
  "version",
  "chain",
  "genesis",
  "height",
  "previous",
  "time",
  "transactionsRoot",
  "transactionCount",
  "noteRoot",
  "noteCount",
  "nullifierDigest",
  "nullifierCount",
  "marketRoot",
  "registryRoot",
  "validatorSetHash",
  "consensusRoot",
  "transactions",
  "evidence",
  "setUpdate",
  "commitment",
  "certificate",
];
const UNCERTIFIED_KEYS = BLOCK_KEYS.filter((key) => key !== "certificate");

const reject = (message) => new LedgerError(message);
/**
 * A read-only, array-like view over records kept on disk (store back end), so
 * callers written for the in-memory arrays (`ledger.tape[i]`, `.length`,
 * `.slice`, `.filter`) keep working without the history being held in memory.
 */
function lazyList(count, at) {
  const api = {
    get length() {
      return count();
    },
    at(i) {
      const n = count();
      if (i < 0) i += n;
      return i >= 0 && i < n ? at(i) : undefined;
    },
    slice(a = 0, b) {
      const n = count();
      a = a < 0 ? Math.max(0, n + a) : Math.min(a, n);
      b = b === undefined ? n : b < 0 ? Math.max(0, n + b) : Math.min(b, n);
      const out = [];
      for (let i = a; i < b; i++) out.push(at(i));
      return out;
    },
    *[Symbol.iterator]() {
      for (let i = 0, n = count(); i < n; i++) yield at(i);
    },
    map(fn) {
      return [...this].map(fn);
    },
    filter(fn) {
      return [...this].filter(fn);
    },
    some(fn) {
      return [...this].some(fn);
    },
    find(fn) {
      return [...this].find(fn);
    },
    forEach(fn) {
      [...this].forEach(fn);
    },
  };
  return new Proxy(api, {
    get(target, key) {
      if (typeof key === "string" && /^(0|[1-9][0-9]*)$/.test(key)) return target.at(Number(key));
      return Reflect.get(target, key, target);
    },
  });
}
const verifierFailures = new WeakSet();
/** True when `error` was thrown by the (injected or process) verifier itself. */
export const isVerifierFailureV4 = (error) =>
  typeof error === "object" && error !== null && verifierFailures.has(error);
/**
 * Default verifier: none. A v4 chain accepts nothing until a verifier for the
 * pinned v4 image is supplied (fail closed).
 */
export async function noVerifierV4() {
  throw Error("No statement v4 proof verifier is configured");
}

const le32 = (n) => {
  const out = Buffer.alloc(4);
  out.writeUInt32LE(n);
  return out;
};
const le64 = (n) => {
  const out = Buffer.alloc(8);
  out.writeBigUInt64LE(BigInt(n));
  return out;
};
const hx = (value) => Buffer.from(value, "hex");
function shape(value, keys) {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).sort().join(",") !== [...keys].sort().join(",")
  )
    throw reject("Unexpected protocol fields");
}

// ---------------------------------------------------------------------------
// Hashes of the block format
// ---------------------------------------------------------------------------
/** `previous` of the block at height 1. */
export const genesisTipV4 = (chainId, genesisHash) =>
  taggedHash(LEDGER_TAGS.genesisTip, hx(chainId), hx(genesisHash)).toString("hex");
/**
 * Hash of everything a transaction container holds EXCEPT its proofs:
 * TH(tx-effects, canonical({ journals, envelopes, launch? })). A node that
 * pruned the proofs can still serve journals and envelopes that check
 * against the header.
 */
export function transactionEffectsHashV4(transaction) {
  const { proofs, ...effects } = transaction;
  return taggedHash(LEDGER_TAGS.txEffects, Buffer.from(canonical(effects), "utf8"));
}
/** TH(tx-proofs, u32(n) || SHA-256(proof_1) || ...), each proof hashed as its UTF-8 text. */
export const transactionProofsHashV4 = (proofs) =>
  taggedHash(
    LEDGER_TAGS.txProofs,
    le32(proofs.length),
    ...proofs.map((proof) => createHash("sha256").update(String(proof), "utf8").digest()),
  );
/**
 * Leaf of the transaction root: TH(tx-body, effectsHash || proofsHash). With
 * the two hashes a block body can be authenticated with or without proofs.
 */
export const transactionBodyHashV4 = (transaction) =>
  taggedHash(LEDGER_TAGS.txBody, transactionEffectsHashV4(transaction), transactionProofsHashV4(transaction.proofs));
/** TH(tx-root, u32(count) ‖ body_hash_0 ‖ ...). */
export const transactionsRootV4 = (transactions) =>
  taggedHash(
    LEDGER_TAGS.txRoot,
    le32(transactions.length),
    ...transactions.map(transactionBodyHashV4),
  ).toString("hex");
/** d' = TH(nullifier-fold, d ‖ nullifier): order-bound accumulator over every spent nullifier. */
export const foldNullifierV4 = (digest, nullifier) =>
  taggedHash(LEDGER_TAGS.nullifierFold, digest, nullifier);
export const registryRootV4 = (r) =>
  taggedHash(
    LEDGER_TAGS.registry,
    r.assetDigest,
    le64(r.assetCount),
    r.feeDigest,
    le64(r.feeCount),
  ).toString("hex");
/** Hash of the consensus content a block carries besides transactions. */
export const consensusBodyHashV4 = (evidence, setUpdate) =>
  taggedHash(LEDGER_TAGS.consensusBody, Buffer.from(canonical({ evidence, setUpdate }), "utf8"));
/**
 * consensusRoot = TH(consensus-root, bodyHash || stateHash), with
 * stateHash = TH(consensus-state, nextSetHash || pendingSetHash || u64(pendingFrom) ||
 * offenceDigest || u64(offenceCount)): the set in force at height + 1, the
 * accepted set that is not yet in force (zeros / 0 when none) and every
 * recorded equivocation.
 */
export const consensusRootV4 = (evidence, setUpdate, c) =>
  taggedHash(
    LEDGER_TAGS.consensusRoot,
    consensusBodyHashV4(evidence, setUpdate),
    taggedHash(
      LEDGER_TAGS.consensusState,
      hx(c.nextSetHash),
      hx(c.pendingSetHash ?? ZERO32),
      le64(c.pendingFrom ?? 0),
      c.offenceDigest,
      le64(c.offenceCount),
    ),
  ).toString("hex");
/**
 * The consensus state after a block at `height` that carries `setUpdate`
 * (already validated to `nextSet`, or null), given the validator-set tracker
 * BEFORE the block. Shared by the ledger and by header-only verifiers (the
 * wallet), so both derive consensusRoot the same way.
 */
export function consensusAfterV4(sets, height, setUpdate, nextSet, offenceDigest, offenceCount) {
  const entries = sets.history.map((entry) => ({ from: entry.from, hash: entry.binding.setHash }));
  if (nextSet)
    entries.push({ from: setUpdate.payload.effectiveHeight, hash: validatorSetHash(sets.chainId, nextSet) });
  const last = entries.at(-1),
    pending = last.from > height + 1 ? last : null,
    next = entries.findLast((entry) => entry.from <= height + 1);
  return {
    nextSetHash: next.hash,
    pendingSetHash: pending?.hash ?? null,
    pendingFrom: pending?.from ?? 0,
    offenceDigest,
    offenceCount,
  };
}
/** offenceDigest' = TH(offence-fold, offenceDigest || evidence id). */
export const foldOffenceV4 = (digest, evidenceIdHex) =>
  taggedHash(LEDGER_TAGS.offenceFold, digest, hx(evidenceIdHex));
/**
 * 32-byte block commitment (hex): a hash of the fixed-width header. This is
 * the `blockId` validators precommit; the commit certificate signs it.
 */
export function blockCommitmentV4(block) {
  return taggedHash(
    LEDGER_TAGS.block,
    le32(block.version),
    hx(block.chain),
    hx(block.genesis),
    le64(block.height),
    hx(block.previous),
    le64(block.time),
    hx(block.transactionsRoot),
    le32(block.transactionCount),
    hx(block.noteRoot),
    le64(block.noteCount),
    hx(block.nullifierDigest),
    le64(block.nullifierCount),
    hx(block.marketRoot),
    hx(block.registryRoot),
    hx(block.validatorSetHash),
    hx(block.consensusRoot),
  ).toString("hex");
}
/**
 * SOLO sealing: the commit certificate of a single-validator set, i.e. that
 * validator's round-0 precommit. `deterministic` (no added signing entropy)
 * exists for reproducible TEST-ONLY fixtures.
 */
/** The signing binding (chain, genesis, set hash) of a genesis' INITIAL validator set. */
export const genesisBindingV4 = (genesis) =>
  makeBinding(genesis.chainId, genesisHashV4(genesis), makeValidatorSet(genesis.consensus.validators));
export function soloCertificateV4(binding, height, commitment, secretKey, { deterministic = false } = {}) {
  const signature = ml_dsa87.sign(
    signingPreimage(binding, "precommit", { height, round: 0, blockId: commitment }),
    secretKey,
    {
      context: new TextEncoder().encode(CONSENSUS_CONTEXTS.precommit),
      ...(deterministic ? { extraEntropy: false } : {}),
    },
  );
  return {
    height,
    round: 0,
    blockId: commitment,
    setHash: binding.setHash,
    signers: [0],
    signatures: [Buffer.from(signature).toString("base64")],
  };
}

// ---------------------------------------------------------------------------
// State-independent transaction rules (FORMAT.md 8.3, 8.4, 8.7)
// ---------------------------------------------------------------------------
/**
 * Which kinds may stand alone and when two statements are the halves of one
 * exchange. `statements` are canonical decoded journals. Returns the public
 * tape trade of a PUBLIC exchange, or null.
 *
 * The ledger never sees private terms or the nonce: it relies on each proof
 * having bound its own outputs, the counterparty's outputs, the terms,
 * expiry, chain, domain and kind into `exchange_binding`.
 */
export function transactionRulesV4(statements) {
  if (!Array.isArray(statements) || statements.length < 1 || statements.length > 2)
    throw reject("One or two proofs required");
  const nullifiers = statements.flatMap((s) => s.nullifiers),
    outputs = statements.flatMap((s) => s.outputs);
  if (new Set(nullifiers).size !== nullifiers.length)
    throw reject("Nullifier already spent or repeated");
  if (new Set(outputs).size !== outputs.length || outputs.includes(ZERO32))
    throw reject("Invalid output commitment or full note tree");
  if (statements.length === 1) {
    const s = statements[0];
    if (s.kind === KIND.EXCHANGE_PRIVATE || s.kind === KIND.EXCHANGE_PUBLIC)
      throw reject("Exchange half requires its counterpart");
    return { trade: null };
  }
  const [a, b] = statements;
  for (const s of statements)
    if (s.kind !== KIND.EXCHANGE_PRIVATE && s.kind !== KIND.EXCHANGE_PUBLIC)
      throw reject("Paired proofs must be exchange halves");
  if (
    a.kind !== b.kind ||
    a.role !== 0 ||
    b.role !== 1 ||
    a.exchange_binding === ZERO32 ||
    a.exchange_binding !== b.exchange_binding ||
    a.expires !== b.expires ||
    a.swap_asset_a !== b.swap_asset_a ||
    a.swap_amount_a !== b.swap_amount_a ||
    a.swap_asset_b !== b.swap_asset_b ||
    a.swap_amount_b !== b.swap_amount_b
  )
    throw reject("Mismatched exchange halves");
  if (a.kind !== KIND.EXCHANGE_PUBLIC) return { trade: null };
  if (
    a.swap_asset_a === ZERO32 ||
    a.swap_asset_b === ZERO32 ||
    a.swap_asset_a === a.swap_asset_b ||
    a.swap_amount_a === "0" ||
    a.swap_amount_b === "0"
  )
    throw reject("Invalid swap quantities");
  // The only quantity-bearing public output of a two-party exchange.
  return {
    trade: {
      assetA: a.swap_asset_a,
      amountA: a.swap_amount_a,
      assetB: a.swap_asset_b,
      amountB: a.swap_amount_b,
    },
  };
}

const MARKET_FUNCTIONS = [
  "createMarketState",
  "serializeMarketState",
  "deserializeMarketState",
  "marketRoot",
  "applyLaunch",
  "applyPoolIntent",
];
/** Deep JSON copy of a record returned by the market module; throws if it is not JSON-safe. */
function publicRecord(value) {
  const text = JSON.stringify(value);
  if (typeof text !== "string" || text.length > 16384) throw Error("record");
  const copy = JSON.parse(text);
  if (!copy || typeof copy !== "object" || Array.isArray(copy)) throw Error("record");
  return copy;
}
const marketCode = (error) =>
  typeof error?.code === "string" && /^E_[A-Z_]{1,32}$/.test(error.code)
    ? `: ${error.code}`
    : "";

export class LedgerV4 {
  /**
   * @param genesis    v4 or v5 genesis document (js/v4-genesis.mjs, js/v5-genesis.mjs); its
   *                   `version` selects the statement suite (js/statement-suite.mjs)
   * @param directory  state directory of this role (holds blocks-v4.log)
   * @param options.secretKey  ML-DSA-87 consensus secret key for SOLO sealing
   *                           (proposeBlock, single-validator set only) or null
   * @param options.checkpoints  [{ height, commitment }] from the node
   *                           configuration: a block at such a height must have
   *                           exactly that commitment (long-range protection)
   * @param options.verifier   v4: async (command, { proof }, { version: 4, imageId })
   *                           -> { verified: true, imageId, journal: hex668 }
   *                           v5: async (command, { proof, journal }, { version: 5, circuitId,
   *                           parameterSetId }) -> { verified: true, circuitId, journal: hex668 }
   *                           (js/v5-verifier.mjs; the journal is the public input)
   * @param options.market     the market module (js/v4-market.mjs interface);
   *                           REQUIRED when genesis.market.enabled
   * @param options.clock      wall clock in ms, used only for block time
   * @param options.sync       fsync every block record (default true)
   * @param options.storage    "log" (default) or "store" (js/store/, see the file header)
   * @param options.store      store back end only: { pruneProofsAfter, snapshotInterval,
   *                           keepSnapshots, checkpointBlocks, proofSegmentBytes,
   *                           flushEntries, hooks } passed to openStore
   */
  constructor(
    genesis,
    directory,
    {
      secretKey = null,
      verifier = noVerifierV4,
      market = null,
      clock = () => Date.now(),
      sync = true,
      deterministicSignatures = false,
      checkpoints = [],
      storage = "log",
      store: storeOptions = {},
    } = {},
  ) {
    this.suite = suiteOf(genesis);
    this.suite.validateGenesis(genesis);
    if (storage !== "log" && storage !== "store") throw Error('Ledger storage must be "log" or "store"');
    this.storage = storage;
    this.storeOptions = { ...storeOptions };
    this.store = null;
    // True when the store dropped an unfinished block record at open: this node
    // may have signed for that block. The node layer decides what follows.
    this.mustResyncBeforeSigning = false;
    if (typeof directory !== "string" || !directory)
      throw Error("A state directory is required");
    this.genesis = genesis;
    this.genesisHash = this.suite.genesisHash(genesis);
    this.domain = this.suite.genesisDomain(genesis);
    this.chainId = genesis.chainId;
    this.sets = new ValidatorSetTracker({
      chainId: this.chainId,
      genesisHash: this.genesisHash,
      validators: genesis.consensus.validators,
      setUpdateDelay: genesis.consensus.params.setUpdateDelay,
    });
    this.consensusParams = genesis.consensus.params;
    this.checkpoints = new Map();
    if (!Array.isArray(checkpoints)) throw Error("Checkpoints must be a list");
    for (const point of checkpoints) {
      if (
        !point ||
        !Number.isSafeInteger(point.height) ||
        point.height < 1 ||
        typeof point.commitment !== "string" ||
        !HEX32.test(point.commitment) ||
        this.checkpoints.has(point.height)
      )
        throw Error("Invalid checkpoint");
      this.checkpoints.set(point.height, point.commitment);
    }
    this.offences = new Map(); // "validatorId:height:round:type" -> public record
    this.offenceDigest = Buffer.alloc(32);
    this.verified = new Map(); // transaction body hash -> true (bounded)
    this.conflict = null; // a second CERTIFIED block at a held height, if ever seen
    this.directory = directory;
    this.secretKey = secretKey;
    this.verifier = verifier;
    this.clock = clock;
    this.sync = sync !== false;
    this.deterministicSignatures = deterministicSignatures === true;
    this.limits = genesis.limits;
    if (genesis.market.enabled) {
      if (!market || [...MARKET_FUNCTIONS, ...this.suite.market.required].some((name) => typeof market[name] !== "function"))
        throw Error("This genesis enables markets: a market module is required");
      this.marketApi = market;
      this.market = market.createMarketState({
        ...genesis.market.parameters,
        maxIntentTtl: genesis.market.maxIntentTtl,
        ...(genesis.market.launchFee.amount !== "0"
          ? { launchFee: { ...genesis.market.launchFee } }
          : {}),
      });
    } else {
      this.marketApi = null;
      this.market = null;
    }
    this.frontier = new this.suite.tree.Frontier(this.suite.tree.DEPTH);
    this.rootWindow = new this.suite.tree.RootWindow(genesis.rootWindow + 1);
    this.nullifiers = new HashSet32();
    this.commitments = new HashSet32();
    // Height 0: the XLH genesis notes (js/v4-native.mjs) are the first leaves of the tree,
    // computed from the public (amount, binding) pairs of the genesis document. Without a
    // native coin the tree starts empty.
    this.genesisLeaves = this.suite.genesisLeaves(genesis);
    for (const leaf of this.genesisLeaves) {
      this.frontier.append(hx(leaf));
      this.commitments.add(hx(leaf));
    }
    this.genesisNoteRoot = this.frontier.rootHex();
    this.rootWindow.push(0, this.genesisNoteRoot);
    this.supplyRead = Object.freeze(this.suite.nativeSupply(genesis));
    this.nullifierDigest = Buffer.alloc(32);
    this.registry = {
      assetDigest: Buffer.alloc(32),
      assetCount: 0,
      feeDigest: Buffer.alloc(32),
      feeCount: 0,
    };
    this.assets = new Map(); // plain asset id -> { asset, capCommitment, height }
    this.launchedAssets = new Set(); // token assets created by launches
    this.launchFees = new Map(); // asset -> total launch fees removed from notes (BigInt)
    // Per height (index = height - 1): the signed header without the body,
    // plus where the body is in the log.
    this.headers = [];
    this.tape = []; // public trade records, in ledger order
    this.launches = []; // public launch records, in ledger order
    this.transactions = new Map(); // id -> { height, index, firstPosition, leaves }
    this.poolOutputs = new Map(); // id of a pool trade -> ledger-created commitment
    this.genesisTip = genesisTipV4(this.chainId, this.genesisHash);
    this.queue = Promise.resolve();
    this.tail = Promise.resolve();
    this.halted = false;
    this.log = null;
    this.recovery = null;
    this.file = path.join(directory, BLOCK_LOG_FILE);
  }

  /** Caller-level ordering queue (as in the v1-v3 ledger). */
  exclusive(fn) {
    const result = this.tail.then(fn);
    this.tail = result.catch(() => {});
    return result;
  }
  /** Internal mutex. Not re-entrant. proposeBlock() and apply() always run under it. */
  serial(fn) {
    const result = this.queue.then(fn);
    this.queue = result.catch(() => {});
    return result;
  }
  get height() {
    return this.store ? this.store.height : this.headers.length;
  }
  tip() {
    if (this.store) return this.store.tip;
    return this.headers.at(-1)?.commitment ?? this.genesisTip;
  }
  /** Time (ms) of the last block; the genesis time before the first block. */
  tipTime() {
    if (this.store) return this.store.tipTime ?? this.genesis.time.genesisTime;
    return this.headers.at(-1)?.time ?? this.genesis.time.genesisTime;
  }
  /** The height this node's history starts above (0 unless it started from a snapshot). */
  get base() {
    return this.store ? this.store.base : 0;
  }
  marketRoot(state = this.market) {
    if (!this.marketApi) return ZERO32;
    const root = this.marketApi.marketRoot(state);
    if (typeof root !== "string" || !HEX32.test(root))
      throw Error("Market module returned an invalid root");
    return root;
  }

  // -------------------------------------------------------------------------
  // Startup
  // -------------------------------------------------------------------------
  async load() {
    if (this.log || this.store) throw Error("Ledger is already loaded");
    fs.mkdirSync(this.directory, { recursive: true });
    if (this.storage === "store") return this.#loadStore();
    const records = [];
    const { log, recovery } = AppendLog.open(this.file, {
      maxRecordBytes: this.limits.maxBlockBytes + 262144,
      sync: this.sync,
      onRecord: (payload, offset) => records.push([offset, payload.length]),
    });
    this.log = log;
    this.recovery = recovery;
    try {
      for (const [offset, length] of records) {
        let block;
        try {
          block = JSON.parse(this.#readRecord(offset, length));
        } catch {
          throw Error("Corrupt block record; preserve the file for recovery");
        }
        // Replay of this node's own log: every rule is applied again (block
        // time drift against today's clock is the only exception).
        await this.#apply(block, { replay: true, stored: { offset, length } });
      }
    } catch (error) {
      this.close();
      throw error;
    }
    return this;
  }
  /**
   * Store back end: open (and recover) the store and adopt its state. No
   * proof is verified. What IS checked, every time: the store's own recovery
   * (docs/chain/storage-and-sync.md 3.3), that the restored consensus state
   * (validator sets, offences) recomputes to the consensusRoot of the tip
   * header, and that the tip header carries a valid commit certificate.
   */
  async #loadStore() {
    const { openStore } = await import("./store/index.mjs"),
      { storeOptionsV4, storeEffectsV4 } = await import("./store/ledger-v4.mjs"),
      directory = path.join(this.directory, STORE_DIRECTORY);
    this.storeDirectory = directory;
    this.effectsOfStore = storeEffectsV4;
    const store = openStore(directory, {
      ...storeOptionsV4(this.genesis, this.marketApi),
      sync: this.sync,
      maxRecordBytes: this.limits.maxBlockBytes + 262144,
      ...this.storeOptions,
    });
    try {
      const s = store.ledgerState();
      this.frontier = s.frontier;
      this.rootWindow = s.rootWindow;
      this.nullifierDigest = s.nullifierDigest;
      this.registry = s.registry;
      this.assets = s.assets;
      this.launchedAssets = s.launchedAssets;
      this.launchFees = s.launchFees;
      this.market = this.marketApi ? s.market : null;
      if (s.consensus !== null && s.consensus !== undefined) this.#adoptConsensus(s.consensus);
      if (s.height > 0) {
        const tip = s.tipHeader;
        let certified = false;
        try {
          certified =
            blockCommitmentV4(tip) === tip.commitment &&
            tip.validatorSetHash === this.sets.at(tip.height).binding.setHash &&
            consensusRootV4(
              tip.evidence,
              tip.setUpdate,
              consensusAfterV4(this.sets, tip.height, null, null, this.offenceDigest, this.offences.size),
            ) === tip.consensusRoot;
          if (certified) this.sets.verifyCertificate(tip.certificate, { height: tip.height, blockId: tip.commitment });
        } catch {
          certified = false;
        }
        if (!certified)
          throw Error("The stored chain tip is not certified by the validator set this store records; refusing to start");
      }
      for (const [height, commitment] of this.checkpoints) {
        const held = height <= store.height ? store.header(height) : null;
        if (held && held.commitment !== commitment)
          throw Error("The stored chain conflicts with a configured checkpoint; refusing to start");
      }
    } catch (error) {
      store.abandon();
      throw error;
    }
    this.store = store;
    this.recovery = store.recovery;
    this.mustResyncBeforeSigning = store.recovery.droppedTailBytes > 0;
    this.tape = lazyList(
      () => store.tape.count,
      (i) => (i < store.tape.base ? undefined : store.tapePage(i, 1)[0]),
    );
    this.launches = lazyList(
      () => store.launchLog.count,
      (i) => (i < store.launchLog.base ? undefined : store.launchesPage(i, 1)[0]),
    );
    this.transactions = {
      get: (id) => store.transaction(id) ?? undefined,
      has: (id) => store.transaction(id) !== null,
      get size() {
        return store.txCount;
      },
    };
    this.nullifiers = {
      has: (key) => store.hasNullifier(key),
      get size() {
        return store.nullifiers.count;
      },
    };
    this.commitments = {
      has: (key) => store.hasCommitment(key),
      get size() {
        return store.leaves.count;
      },
    };
    // A directory of the "log" back end: its blocks are verified ONCE more
    // (every proof) and written to the store; later starts are trusted restarts.
    if (fs.existsSync(this.file) && store.base === 0) {
      const pending = [];
      const { log } = AppendLog.open(this.file, {
        maxRecordBytes: this.limits.maxBlockBytes + 262144,
        sync: false,
        onRecord: (payload, offset) => pending.push([offset, payload.length]),
      });
      try {
        for (const [offset, length] of pending.slice(store.height)) {
          const out = Buffer.alloc(length);
          let have = 0;
          while (have < length) {
            const got = fs.readSync(log.fd, out, have, length - have, offset + 8 + have);
            if (got === 0) throw Error("Short read");
            have += got;
          }
          await this.#apply(JSON.parse(out.toString("utf8")), { replay: true });
        }
      } catch (error) {
        this.close();
        throw error;
      } finally {
        try {
          log.close();
        } catch {}
      }
    }
    return this;
  }
  /** The opaque consensus value the store keeps with a block: validator sets and offences. */
  #adoptConsensus(value) {
    try {
      if (value?.v !== 1 || !Array.isArray(value.offences) || !HEX32.test(value.offenceDigest ?? "")) throw Error();
      this.sets = ValidatorSetTracker.fromJSON(
        {
          chainId: this.chainId,
          genesisHash: this.genesisHash,
          validators: this.genesis.consensus.validators,
          setUpdateDelay: this.genesis.consensus.params.setUpdateDelay,
        },
        value.sets,
      );
      this.offences = new Map();
      for (const { key, ...offence } of value.offences) {
        if (typeof key !== "string" || this.offences.has(key)) throw Error();
        this.offences.set(key, offence);
      }
      this.offenceDigest = hx(value.offenceDigest);
    } catch {
      throw Error("The stored consensus state (validator sets, offences) is unreadable; refusing to start");
    }
  }
  /** The value #adoptConsensus reads, for the state AFTER the staged block. */
  #consensusValue(stage) {
    const sets = this.sets.toJSON();
    if (stage?.nextSet) sets.push({ from: stage.setUpdate.payload.effectiveHeight, validators: stage.nextSet.entries });
    return {
      v: 1,
      sets,
      offences: [
        ...[...this.offences].map(([key, offence]) => ({ key, ...offence })),
        ...(stage?.offences ?? []),
      ],
      offenceDigest: (stage?.offenceDigest ?? this.offenceDigest).toString("hex"),
    };
  }
  /** The consensus value of the current tip (what a snapshot of this height must carry). */
  consensusValue() {
    return this.#consensusValue(null);
  }
  close() {
    if (this.log) {
      try {
        this.log.close();
      } catch {}
      this.log = null;
    }
    if (this.store) {
      const store = this.store;
      this.store = null;
      this.halted = true;
      // Writes a final checkpoint unless a write failed earlier.
      store.close();
    }
    this.halted = true;
  }
  /** TEST-ONLY: drop every handle as a killed process would (no flush, no checkpoint). */
  crash() {
    if (this.log) {
      try {
        this.log.close();
      } catch {}
      this.log = null;
    }
    if (this.store) {
      this.store.abandon();
      this.store = null;
    }
    this.halted = true;
  }
  #readRecord(offset, length) {
    const out = Buffer.alloc(length);
    let have = 0;
    while (have < length) {
      const got = fs.readSync(this.log.fd, out, have, length - have, offset + 8 + have);
      if (got === 0) throw Error("Short read");
      have += got;
    }
    return out.toString("utf8");
  }

  // -------------------------------------------------------------------------
  // Transaction container (state-independent, no verification)
  // -------------------------------------------------------------------------
  /**
   * Shape, sizes, canonical journals and envelope encoding. Returns
   * { statements, journals (hex), bytes }. Throws LedgerError.
   */
  container(transaction) {
    const hasLaunch =
      !!transaction && typeof transaction === "object" && Object.hasOwn(transaction, "launch");
    shape(transaction, ["proofs", "journals", "envelopes", ...(hasLaunch ? ["launch"] : [])]);
    const { proofs, journals, envelopes } = transaction;
    if (!Array.isArray(proofs) || proofs.length < 1 || proofs.length > 2)
      throw reject("One or two proofs required");
    for (const proof of proofs)
      if (
        typeof proof !== "string" ||
        proof.length === 0 ||
        proof.length > this.limits.maxProofChars
      )
        throw reject("Invalid proof size");
    if (proofs.length === 2 && proofs[0] === proofs[1])
      throw reject("Mismatched exchange halves");
    if (!Array.isArray(journals) || journals.length !== proofs.length)
      throw reject("One journal required per proof");
    const statements = journals.map((journal) => {
      if (typeof journal !== "string" || journal.length !== 2 * JOURNAL_BYTES)
        throw reject("Invalid statement shape");
      try {
        return this.suite.decodeJournal(journal);
      } catch {
        throw reject("Invalid statement shape");
      }
    });
    if (statements.length === 2 && journals[0] === journals[1])
      throw reject("Mismatched exchange halves");
    // No amount above the protocol maximum is ever provable (relation check
    // 7); refusing it here keeps every later BigInt comparison in range.
    for (const s of statements)
      for (const key of ["fee_amount", "swap_amount_a", "swap_amount_b", "value_amount", "min_out"])
        if (BigInt(s[key]) > MAX_AMOUNT) throw reject("Invalid statement shape");
    const pool =
      statements.length === 1 &&
      (statements[0].kind === KIND.POOL_BUY || statements[0].kind === KIND.POOL_SELL);
    if (!Array.isArray(envelopes) || envelopes.length !== 2 * proofs.length + (pool ? 1 : 0))
      throw reject("Wrong number of output envelopes");
    const size = this.genesis.envelopeBytes,
      chain = hx(this.chainId);
    let bytes = 64;
    for (const envelope of envelopes) {
      if (typeof envelope !== "string" || envelope.length > 2 * size)
        throw reject("Invalid fixed-size output envelope");
      const data = Buffer.from(envelope, "base64");
      if (data.length !== size || data.toString("base64") !== envelope)
        throw reject("Invalid fixed-size output envelope");
      if (!data.subarray(0, 4).equals(ENVELOPE_MAGIC) || !data.subarray(4, 36).equals(chain))
        throw reject("Invalid output envelope header");
      bytes += envelope.length + 3;
    }
    const launchKind = statements.length === 1 && statements[0].kind === KIND.LAUNCH;
    if (hasLaunch !== launchKind)
      throw reject(
        launchKind
          ? "A launch proof requires its launch parameters"
          : "Launch parameters require a launch proof",
      );
    if (hasLaunch) {
      const launch = transaction.launch;
      let text;
      try {
        text = canonical(launch);
      } catch {
        text = null;
      }
      if (
        !launch ||
        typeof launch !== "object" ||
        Array.isArray(launch) ||
        typeof text !== "string" ||
        Buffer.byteLength(text) > MAX_LAUNCH_JSON_BYTES ||
        canonical(JSON.parse(JSON.stringify(launch))) !== text
      )
        throw reject("Invalid launch parameters");
      bytes += Buffer.byteLength(text) + 16;
    }
    for (const proof of proofs) bytes += proof.length + 3;
    bytes += journals.length * (2 * JOURNAL_BYTES + 3);
    return { statements, journals, bytes };
  }

  // -------------------------------------------------------------------------
  // Staging: the effects of a block, computed without touching the ledger
  // -------------------------------------------------------------------------
  #stage(height, time) {
    return {
      height,
      time,
      frontier: this.frontier.clone(),
      nullifiers: new Set(),
      commitments: new Set(),
      nullifierList: [],
      nullifierDigest: this.nullifierDigest,
      registry: { ...this.registry },
      assets: new Map(),
      launchedAssets: new Set(),
      launchFees: [],
      market: this.market,
      tape: [],
      launches: [],
      transactions: [],
      leaves: [],
      evidence: [],
      offences: [],
      offenceDigest: this.offenceDigest,
      setUpdate: null,
      nextSet: null,
      // Header, certificate and JSON framing of the block record.
      bytes: 8192 + 8192 * this.sets.at(height).set.validators.length,
    };
  }
  /**
   * Stages the consensus content of a block: equivocation evidence and at
   * most one validator-set update. Throws LedgerError; on success the
   * offences and the update are recorded in `stage`.
   */
  #stageConsensus(stage, evidence, setUpdate) {
    const H = stage.height,
      params = this.consensusParams;
    if (!Array.isArray(evidence) || evidence.length > params.maxEvidencePerBlock)
      throw reject("Too much equivocation evidence");
    const keys = new Set();
    for (const item of evidence) {
      let proven, id, size;
      try {
        size = Buffer.byteLength(JSON.stringify(item));
        if (size > 65536) throw Error();
        const height = item?.a?.height;
        if (!Number.isSafeInteger(height) || height > H || height < H - params.evidenceMaxAge) throw Error();
        proven = this.sets.verifyEvidence(item);
        id = evidenceId(item);
      } catch {
        throw reject("Invalid equivocation evidence");
      }
      if (this.offences.has(proven.key) || keys.has(proven.key))
        throw Object.assign(reject("Equivocation already recorded"), { known: true });
      keys.add(proven.key);
      stage.evidence.push(item);
      stage.offences.push({
        key: proven.key,
        validator: proven.id,
        height: proven.height,
        round: proven.round,
        kind: proven.kind,
        evidence: id,
        recordedAt: H,
      });
      stage.offenceDigest = foldOffenceV4(stage.offenceDigest, id);
      stage.bytes += size + 16;
    }
    if (setUpdate !== null) {
      let size;
      try {
        size = Buffer.byteLength(JSON.stringify(setUpdate));
        if (size > 1024 * 1024) throw new ConsensusError("validator-set update too large");
        stage.nextSet = this.sets.check(setUpdate, H);
      } catch (error) {
        throw reject(
          `Invalid validator-set update${error instanceof ConsensusError ? `: ${error.message}` : ""}`,
        );
      }
      stage.setUpdate = setUpdate;
      stage.bytes += size + 16;
    }
    if (stage.bytes > this.limits.maxBlockBytes) throw reject("Block is full");
  }
  /** The consensus state after the staged block, as hashed into consensusRoot. */
  #consensusAfter(stage) {
    return consensusAfterV4(
      this.sets,
      stage.height,
      stage.setUpdate,
      stage.nextSet,
      stage.offenceDigest,
      this.offences.size + stage.offences.length,
    );
  }
  /**
   * Applies every public rule of FORMAT.md section 8 to one transaction on
   * top of `stage` (the block so far). Throws LedgerError and leaves `stage`
   * untouched, or records the transaction's effects in `stage`. Synchronous.
   */
  #stageTransaction(stage, transaction, { statements, journals, bytes }) {
    const g = this.genesis,
      H = stage.height,
      index = stage.transactions.length;
    if (index >= this.limits.maxTransactionsPerBlock) throw reject("Block is full");
    if (stage.bytes + bytes > this.limits.maxBlockBytes) throw reject("Block is full");
    const anchors = statements.map((s, k) => {
      // 8.1: version, chain and genesis domain.
      if (s.version !== this.suite.version || s.chain !== this.chainId || s.domain !== this.domain)
        throw reject("Wrong chain or genesis domain");
      // 8.2: accepted root window (by height) and expiry window.
      const anchor = this.rootWindow.heightOf(s.root);
      if (anchor === null) throw reject("Unaccepted or stale root");
      const expires = BigInt(s.expires);
      if (expires < BigInt(H) || expires > BigInt(H - 1 + g.expiryMax))
        throw reject("Transaction expired or expiry out of range");
      // 8.5: fee policy is zero.
      if (s.fee_asset !== ZERO32 || s.fee_amount !== "0") throw reject("Fees are not enabled");
      // 8.6: envelope binding, slots 0 and 1 of this proof.
      for (let j = 0; j < 2; j++)
        if (
          s.envelopes[j] !== this.suite.envelopeHash(this.chainId, j, transaction.envelopes[2 * k + j], g.envelopeBytes)
        )
          throw reject("Output envelope binding mismatch");
      return anchor;
    });
    // 8.7 and the in-transaction parts of 8.3 / 8.4.
    const { trade } = transactionRulesV4(statements);
    // 8.3: every nullifier (dummy ones included) is unspent.
    const nullifiers = statements.flatMap((s) => s.nullifiers);
    for (const n of nullifiers)
      if (stage.nullifiers.has(n) || this.nullifiers.has(hx(n)))
        throw reject("Nullifier already spent or repeated");
    const S = this.suite,
      NATIVE_ASSET_ID = S.NATIVE_ASSET_ID,
      id = S.transactionId(journals),
      ctx = { height: H, time: stage.time, chainId: this.chainId, domain: this.domain, txId: id },
      leaves = statements.flatMap((s) => s.outputs),
      first = statements[0];
    let market = stage.market,
      issuance = null,
      launch = null,
      launchFee = null,
      pool = null;
    if (first.kind === KIND.ISSUANCE) {
      // 8.8: one issuance per asset id, ever; never a launched asset.
      const asset = first.issuance_asset;
      if (
        asset === ZERO32 ||
        asset === NATIVE_ASSET_ID ||
        first.issuance_cap === ZERO32 ||
        this.assets.has(asset) ||
        stage.assets.has(asset) ||
        this.launchedAssets.has(asset) ||
        stage.launchedAssets.has(asset)
      )
        throw reject("Asset already issued or invalid public cap");
      issuance = { asset, capCommitment: first.issuance_cap, height: H };
    } else if (first.kind === KIND.LAUNCH) {
      // 8.10: the proof names the params hash of the launch carried by this
      // transaction and pays exactly the required launch fee.
      if (!this.marketApi) throw reject("Markets are not enabled");
      // XLH is the paying currency of every launch and pool: re-checked here whatever the
      // market module's quote-asset policy says (fail closed).
      if (g.native && transaction.launch?.quoteAsset !== NATIVE_ASSET_ID)
        throw reject("Launch rejected: pools quote in the native coin only");
      if (
        first.market_ref === ZERO32 ||
        first.value_asset !== g.market.launchFee.asset ||
        first.value_amount !== g.market.launchFee.amount
      )
        throw reject("Launch fee or launch reference mismatch");
      let result, record;
      try {
        result = this.marketApi.applyLaunch(market, {
          journal: S.market.journal(first, this.marketApi, market),
          ctx,
          params: transaction.launch,
        });
      } catch (error) {
        throw reject(`Launch rejected by market rules${marketCode(error)}`);
      }
      try {
        record = publicRecord(result.public);
      } catch {
        throw reject("Invalid launch settlement");
      }
      // Fail closed: the market module must report the hash it derived from
      // the public parameters, and it must be the one the proof paid for.
      if (!result.state || record.paramsHash !== first.market_ref)
        throw reject("Invalid launch settlement");
      // The token's IN-PROOF asset (v5: PB_19 of the market's token id; v4: the id itself).
      let tokenAsset = null;
      if (typeof record.tokenAsset === "string" && HEX32.test(record.tokenAsset)) {
        tokenAsset = S.market.tokenAsset(record);
        if (this.assets.has(tokenAsset) || stage.assets.has(tokenAsset))
          throw reject("Launch rejected by market rules: E_DUPLICATE");
      }
      // A launch can never create the native asset.
      if (record.tokenAsset === NATIVE_ASSET_ID || tokenAsset === NATIVE_ASSET_ID)
        throw reject("Launch rejected: the native asset id is reserved");
      record.tokenAssetInProof = tokenAsset;
      market = result.state;
      launch = record;
      if (first.value_amount !== "0")
        launchFee = { asset: first.value_asset, amount: first.value_amount };
    } else if (first.kind === KIND.POOL_BUY || first.kind === KIND.POOL_SELL) {
      // 8.9: pool settlement at inclusion, against the pool state at this
      // point of the block.
      if (!this.marketApi) throw reject("Markets are not enabled");
      if (
        first.market_ref === ZERO32 ||
        first.value_asset === ZERO32 ||
        first.value_amount === "0" ||
        first.min_out === "0" ||
        first.recipient_binding === ZERO32 ||
        first.market_envelope === ZERO32
      )
        throw reject("Invalid pool intent");
      // anchor_height(root) < height <= expires, expires - anchor <= TTL.
      const anchor = anchors[0];
      if (anchor >= H || BigInt(first.expires) - BigInt(anchor) > BigInt(g.market.maxIntentTtl))
        throw reject("Pool intent window out of range");
      // 8.6: the pool-output envelope, slot 2.
      if (
        first.market_envelope !== S.envelopeHash(this.chainId, 2, transaction.envelopes[2], g.envelopeBytes)
      )
        throw reject("Output envelope binding mismatch");
      let result, journal;
      try {
        journal = S.market.journal(first, this.marketApi, market);
      } catch {
        throw reject("Invalid pool intent");
      }
      try {
        result = this.marketApi.applyPoolIntent(market, {
          journal,
          ctx: { ...ctx, anchorHeight: anchor },
        });
      } catch (error) {
        throw reject(`Pool intent rejected by market rules${marketCode(error)}`);
      }
      let amount, record, outAsset;
      try {
        const out = result.output;
        amount = BigInt(typeof out.amount === "bigint" ? out.amount : String(out.amount));
        if (
          !result.state ||
          typeof out.asset !== "string" ||
          !HEX32.test(out.asset) ||
          out.asset === ZERO32 ||
          out.asset === first.value_asset ||
          out.recipientBinding !== first.recipient_binding ||
          !/^(0|[1-9][0-9]*)$/.test(String(out.amount))
        )
          throw Error();
        record = publicRecord(result.tape);
        // In-proof assets of the settlement (v5: the token is PB_19 of its market id).
        outAsset = S.market.assetOf(out.asset, record);
        const tokenIn = S.market.assetOf(record.tokenAsset, record),
          quoteIn = S.market.assetOf(record.quoteAsset, record);
        // The relation treats POOL_BUY and POOL_SELL identically apart from
        // the kind byte, so the side/asset match is a LEDGER rule (8.9): the
        // value leg is the pool's quote asset for a buy and its token asset
        // for a sell, and the output is the other one. The market module
        // enforces it; it is re-checked here from the settlement record,
        // which must name both assets and the side (fail closed otherwise).
        const buy = first.kind === KIND.POOL_BUY;
        if (
          record.side !== (buy ? "buy" : "sell") ||
          !HEX32.test(String(record.tokenAsset)) ||
          !HEX32.test(String(record.quoteAsset)) ||
          record.tokenAsset === record.quoteAsset ||
          (g.native && record.quoteAsset !== NATIVE_ASSET_ID) ||
          record.tokenAsset === NATIVE_ASSET_ID ||
          tokenIn === NATIVE_ASSET_ID ||
          !S.isAsset(outAsset) ||
          outAsset === first.value_asset ||
          first.value_asset !== (buy ? quoteIn : tokenIn) ||
          outAsset !== (buy ? tokenIn : quoteIn)
        )
          throw Error();
      } catch {
        throw reject("Invalid pool settlement");
      }
      // amount_out >= min_out and amount_out <= MAX_AMOUNT, re-checked here
      // whatever the market module did.
      if (amount < 1n || amount < BigInt(first.min_out) || amount > MAX_AMOUNT)
        throw reject("Invalid pool settlement");
      // The ledger-created note: the third leaf of this transaction.
      const asset = outAsset,
        leaf = S.ledgerLeaf(asset, amount, first.recipient_binding);
      leaves.push(leaf);
      market = result.state;
      pool = { asset, amount: amount.toString(10), commitment: leaf, record };
    }
    // 8.4: never-repeat commitments, including the ledger-created one.
    if (new Set(leaves).size !== leaves.length) throw reject("Invalid output commitment or full note tree");
    for (const c of leaves)
      if (c === ZERO32 || stage.commitments.has(c) || this.commitments.has(hx(c)))
        throw reject("Invalid output commitment or full note tree");
    if (stage.frontier.size + leaves.length > S.tree.CAPACITY)
      throw reject("Invalid output commitment or full note tree");

    // ---- nothing below can fail: record the effects in the stage ----------
    const firstPosition = stage.frontier.size;
    for (const c of leaves) {
      stage.frontier.append(hx(c));
      stage.commitments.add(c);
      stage.leaves.push(c);
    }
    for (const n of nullifiers) {
      stage.nullifiers.add(n);
      stage.nullifierList.push(n);
      stage.nullifierDigest = foldNullifierV4(stage.nullifierDigest, hx(n));
    }
    if (issuance) {
      stage.assets.set(issuance.asset, issuance);
      stage.registry.assetDigest = taggedHash(
        LEDGER_TAGS.assetFold,
        stage.registry.assetDigest,
        hx(issuance.asset),
        hx(issuance.capCommitment),
      );
      stage.registry.assetCount++;
    }
    if (launch) {
      const { tokenAssetInProof, ...publicLaunch } = launch;
      stage.launches.push({ height: H, time: stage.time, id, launch: publicLaunch, ...(S.version === 4 ? {} : { asset: tokenAssetInProof }) });
      if (tokenAssetInProof !== null) stage.launchedAssets.add(tokenAssetInProof);
    }
    if (launchFee) {
      stage.launchFees.push({ ...launchFee, id });
      stage.registry.feeDigest = taggedHash(
        LEDGER_TAGS.feeFold,
        stage.registry.feeDigest,
        hx(launchFee.asset),
        le64(launchFee.amount),
        hx(id),
      );
      stage.registry.feeCount++;
    }
    stage.market = market;
    // Tape: public exchange -> one entry; pool trade -> the market module's
    // record; private exchange, spend, issuance, launch -> none.
    if (trade) stage.tape.push({ kind: "exchange", height: H, time: stage.time, id, trade });
    if (pool)
      stage.tape.push({
        kind: "pool-trade",
        height: H,
        time: stage.time,
        id,
        trade: pool.record,
        // The ledger-created note (FORMAT.md section 7): its amount and asset
        // are public by design; its position is the third leaf of the transaction.
        output: {
          asset: pool.asset,
          amount: pool.amount,
          commitment: pool.commitment,
          position: firstPosition + 2,
        },
      });
    stage.transactions.push({
      id,
      index,
      firstPosition,
      leaves: leaves.length,
      kind: first.kind,
      leafList: leaves,
      nullifierList: nullifiers,
      marketOp: launch ? "launch" : pool ? "pool" : null,
    });
    stage.bytes += bytes;
  }
  #headerOf(stage, transactions) {
    return {
      version: BLOCK_VERSION_V4,
      chain: this.chainId,
      genesis: this.genesisHash,
      height: stage.height,
      previous: this.tip(),
      time: stage.time,
      transactionsRoot: transactionsRootV4(transactions),
      transactionCount: transactions.length,
      noteRoot: stage.frontier.rootHex(),
      noteCount: stage.frontier.size,
      nullifierDigest: stage.nullifierDigest.toString("hex"),
      nullifierCount: this.nullifiers.size + stage.nullifierList.length,
      marketRoot: this.marketRoot(stage.market),
      registryRoot: registryRootV4(stage.registry),
      validatorSetHash: this.sets.at(stage.height).binding.setHash,
      consensusRoot: consensusRootV4(stage.evidence, stage.setUpdate, this.#consensusAfter(stage)),
    };
  }

  // -------------------------------------------------------------------------
  // Admission pre-check (no verification; proves nothing)
  // -------------------------------------------------------------------------
  /**
   * Everything that can be refused without running the verifier: container
   * shape and sizes, and every public rule evaluated on the CLAIMED journals
   * against the current state as if the transaction were alone in the next
   * block. Read-only. Passing it proves nothing: the journals are verified
   * against the proofs before anything is accepted.
   */
  prevalidate(transaction) {
    const checked = this.container(transaction),
      stage = this.#stage(this.height + 1, Math.max(this.clock(), this.tipTime() + 1));
    this.#stageTransaction(stage, transaction, checked);
    return { id: stage.transactions[0].id };
  }
  /**
   * Runs the verifier on every proof and requires the claimed journal bytes
   * exactly. A transaction body that verified once is remembered by its body
   * hash (bounded cache): verification does not depend on ledger state, so a
   * validator verifies a proof once, not again when it prevotes and commits.
   * Failures are never cached.
   */
  async #verify(transaction, journals) {
    const key = transactionBodyHashV4(transaction).toString("hex");
    if (this.verified.has(key)) return;
    await this.#verifyProofs(transaction, journals);
    if (this.verified.size >= MAX_VERIFIED_CACHE) this.verified.delete(this.verified.keys().next().value);
    this.verified.set(key, true);
  }
  /** Admission: container, public rules against the tip, and proof verification (cached). */
  async checkTransaction(transaction) {
    const checked = this.container(transaction),
      { id } = this.prevalidate(transaction);
    await this.#verify(transaction, checked.journals);
    return { id, bytes: checked.bytes };
  }
  async #verifyProofs(transaction, journals) {
    const S = this.suite;
    for (let k = 0; k < transaction.proofs.length; k++) {
      let verdict;
      try {
        verdict = await this.verifier(
          "verify",
          S.verifierInput(transaction.proofs[k], journals[k]),
          S.verifierOptions(this.genesis),
        );
      } catch (error) {
        if (typeof error === "object" && error !== null) verifierFailures.add(error);
        throw error;
      }
      // Strict verdict: only the boolean `true`, the exact pinned image and
      // the authoritative journal bytes.
      // (v4: the pinned image id; v5: the pinned circuit id.)
      const refused = S.checkVerdict(verdict, this.genesis, journals[k]);
      if (refused === "untrusted") throw reject("Untrusted spend verifier");
      if (refused !== null) throw reject("Proof does not match its claimed journal");
      // Optional cross-check: a verifier that also returns the decoded
      // statement must return one that encodes to exactly those bytes.
      if ("statement" in verdict) {
        let same = false;
        try {
          same = S.journalHex(verdict.statement) === verdict.journal;
        } catch {}
        if (!same) throw reject("Invalid statement shape");
      }
    }
  }

  // -------------------------------------------------------------------------
  // Proposing
  // -------------------------------------------------------------------------
  nextBlockTime() {
    const now = this.clock(),
      time = Math.max(now, this.tipTime() + 1);
    if (
      !Number.isSafeInteger(now) ||
      !Number.isSafeInteger(time) ||
      time > now + this.genesis.time.futureDriftMs
    )
      throw reject("Block time outside the allowed clock drift");
    return time;
  }
  /**
   * Builds ONE uncertified block on top of the tip and commits NOTHING.
   * Transactions are put in the consensus order (ascending
   * TH(order, previous ‖ id)); each is pre-checked, verified and staged in
   * that order. One that fails is left out and reported in `results` (same
   * positions as the input); it never invalidates the others.
   */
  async #build(transactions, evidence, setUpdate) {
    this.#usable();
    if (this.conflict) throw reject("Ledger halted: conflicting finalized blocks were seen");
    if (!Array.isArray(transactions)) throw reject("Invalid transaction list");
    const stage = this.#stage(this.height + 1, this.nextBlockTime()),
      results = new Array(transactions.length),
      previous = this.tip(),
      candidates = [];
    this.#stageConsensus(stage, evidence, setUpdate);
    transactions.forEach((transaction, i) => {
      try {
        const checked = this.container(transaction);
        candidates.push({
          i,
          transaction,
          checked,
          key: orderKey(previous, this.suite.transactionId(checked.journals)),
        });
      } catch (error) {
        results[i] = { ok: false, error };
      }
    });
    candidates.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : a.i - b.i));
    const included = [];
    for (const { i, transaction, checked } of candidates) {
      try {
        // Cheap refusal first: the public rules on the claimed journals.
        const probe = this.#stage(stage.height, stage.time);
        Object.assign(probe, {
          frontier: stage.frontier.clone(),
          nullifiers: new Set(stage.nullifiers),
          commitments: new Set(stage.commitments),
          assets: new Map(stage.assets),
          launchedAssets: new Set(stage.launchedAssets),
          market: stage.market,
          transactions: stage.transactions.slice(),
          bytes: stage.bytes,
        });
        this.#stageTransaction(probe, transaction, checked);
        await this.#verify(transaction, checked.journals);
        // Nothing else runs under the mutex, so the state is the one the
        // probe saw; the rules are evaluated again on the real stage.
        this.#stageTransaction(stage, transaction, checked);
        included.push(transaction);
        results[i] = { ok: true, id: stage.transactions.at(-1).id, index: included.length - 1 };
      } catch (error) {
        results[i] = { ok: false, error };
      }
    }
    if (included.length === 0 && stage.evidence.length === 0 && !stage.setUpdate)
      return { block: null, results, stage };
    const block = {
      ...this.#headerOf(stage, included),
      transactions: included,
      evidence: stage.evidence,
      setUpdate: stage.setUpdate,
      commitment: "",
    };
    block.commitment = blockCommitmentV4(block);
    return { block, results, stage };
  }
  /**
   * Consensus proposer: an UNCERTIFIED block from the given transactions,
   * evidence and set update. Nothing is persisted or applied.
   * @returns {{ block: object|null, results: Array }}
   */
  buildBlock(transactions, { evidence = [], setUpdate = null } = {}) {
    return this.serial(async () => {
      const { block, results } = await this.#build(transactions, evidence, setUpdate);
      return { block, results };
    });
  }
  /**
   * SOLO sealing (single-validator set only): builds, certifies with this
   * ledger's key, persists and applies ONE block. With no admissible
   * transaction there is no block.
   *
   * @returns {{ block: object|null, results: Array<{ ok: true, id, index } | { ok: false, error }> }}
   */
  proposeBlock(transactions, { evidence = [], setUpdate = null } = {}) {
    return this.serial(async () => {
      if (!this.secretKey) throw reject("Follower cannot propose blocks");
      this.#usable();
      const { set, binding } = this.sets.at(this.height + 1);
      if (set.validators.length !== 1)
        throw reject("Solo sealing is only possible with a single-validator set; run consensus");
      if (!Array.isArray(transactions) || (transactions.length < 1 && evidence.length < 1 && !setUpdate))
        throw reject("At least one transaction required");
      const { block, results, stage } = await this.#build(transactions, evidence, setUpdate);
      if (!block) return { block: null, results };
      block.certificate = soloCertificateV4(binding, block.height, block.commitment, this.secretKey, {
        deterministic: this.deterministicSignatures,
      });
      try {
        this.sets.verifyCertificate(block.certificate, { height: block.height, blockId: block.commitment });
      } catch {
        throw reject("Signing key does not match pinned genesis");
      }
      this.#commit(block, stage, null);
      return { block, results };
    });
  }
  /** One transaction, one block. Throws the transaction's own rejection. */
  async propose(transaction) {
    const { block, results } = await this.proposeBlock([transaction]);
    if (!block) throw results[0].error;
    return block;
  }

  // -------------------------------------------------------------------------
  // Validating and applying blocks (consensus, follower, gossip, replay)
  // -------------------------------------------------------------------------
  /**
   * Full validation of an UNCERTIFIED proposed block against the tip: every
   * rule a certified block must pass (header, order, proofs through the
   * verifier, settlement, roots, evidence, set update) and the future-drift
   * bound on its time. Changes nothing. A validator prevotes for a block
   * only after this resolves. Throws LedgerError otherwise.
   */
  validateBlock(block) {
    return this.serial(async () => {
      const stage = await this.#inspect(block, { uncertified: true });
      if (!stage) throw reject("Block order mismatch");
    });
  }
  /**
   * Applies a block with its commit certificate.
   * @param options.live  the block was pushed as freshly committed: its time
   *                      must also not be too far in the past
   */
  apply(block, { live = false } = {}) {
    return this.serial(() => this.#apply(block, { live }));
  }
  /**
   * Applies the block this validator's consensus DECIDED, with the
   * certificate it assembled. Wall-clock bounds are not applied: a decided
   * block is final whatever this node's clock says.
   */
  commitDecided(block, certificate) {
    return this.serial(() => this.#apply({ ...block, certificate }, { decided: true }));
  }
  async #apply(block, { replay = false, live = false, decided = false, stored = null }) {
    const stage = await this.#inspect(block, { replay, live, decided });
    if (stage) this.#commit(block, stage, stored);
  }
  /** Every rule of a block; returns its staged effects, or null for a block already held. */
  async #inspect(block, { replay = false, live = false, decided = false, uncertified = false }) {
    this.#usable(replay);
    shape(block, uncertified ? UNCERTIFIED_KEYS : BLOCK_KEYS);
    const hash = (v) => typeof v === "string" && HEX32.test(v),
      count = (v) => Number.isSafeInteger(v) && v >= 0;
    if (
      block.version !== BLOCK_VERSION_V4 ||
      block.chain !== this.chainId ||
      block.genesis !== this.genesisHash ||
      !Number.isSafeInteger(block.height) ||
      block.height < 1 ||
      !Number.isSafeInteger(block.time) ||
      block.time < 1 ||
      !hash(block.previous) ||
      !hash(block.transactionsRoot) ||
      !hash(block.noteRoot) ||
      !hash(block.nullifierDigest) ||
      !hash(block.marketRoot) ||
      !hash(block.registryRoot) ||
      !hash(block.validatorSetHash) ||
      !hash(block.consensusRoot) ||
      !hash(block.commitment) ||
      !count(block.transactionCount) ||
      !count(block.noteCount) ||
      !count(block.nullifierCount) ||
      !Array.isArray(block.transactions) ||
      !Array.isArray(block.evidence) ||
      (block.setUpdate !== null && (typeof block.setUpdate !== "object" || Array.isArray(block.setUpdate)))
    )
      throw reject("Invalid block header");
    // Commitment and certificate first: they cover only the fixed-width
    // header, so an unauthenticated body is never canonicalised or hashed
    // before a quorum of the validator set is known to have precommitted it.
    if (blockCommitmentV4(block) !== block.commitment)
      throw reject("Required ML-DSA block signature failed");
    // The set that certifies a height is only known up to the next height.
    if (block.height > this.height + 1) throw reject("Block order mismatch");
    if (!uncertified) {
      try {
        this.sets.verifyCertificate(block.certificate, { height: block.height, blockId: block.commitment });
      } catch {
        throw reject("Required ML-DSA block signature failed");
      }
    }
    if (block.height <= this.height) {
      const held = this.header(block.height);
      // A snapshot-started node does not hold headers below its root window.
      if (!held) throw reject("Block is below the history this node holds");
      if (held.commitment === block.commitment) return null;
      if (!uncertified) {
        // Two CERTIFIED blocks at one height: more than a third of the voting
        // power signed both. Never switch; keep both certificates; stop.
        this.#recordConflict(held, block);
        throw reject("Conflicting finalized block: validator-set safety violated, ledger halted");
      }
      throw reject("Conflicting historical block");
    }
    if (this.conflict) throw reject("Ledger halted: conflicting finalized blocks were seen");
    if (block.previous !== this.tip()) throw reject("Block order mismatch");
    if (this.checkpoints.has(block.height) && this.checkpoints.get(block.height) !== block.commitment)
      throw reject("Block conflicts with a configured checkpoint");
    if (block.validatorSetHash !== this.sets.at(block.height).binding.setHash)
      throw reject("Wrong validator set");
    // Monotonic time is a consensus rule, checked always (replay included);
    // the first block must be later than the genesis time.
    if (block.time <= this.tipTime()) throw reject("Block time does not advance");
    if (!replay && !decided) {
      const now = this.clock();
      if (
        !Number.isSafeInteger(now) ||
        block.time > now + this.genesis.time.futureDriftMs ||
        (live && block.time < now - this.genesis.time.pastDriftMs)
      )
        throw reject("Block time outside the allowed clock drift");
    }
    const transactions = block.transactions;
    if (
      transactions.length > this.limits.maxTransactionsPerBlock ||
      transactions.length !== block.transactionCount ||
      (transactions.length < 1 && block.evidence.length < 1 && block.setUpdate === null)
    )
      throw reject("Invalid transaction count");
    // Containers first (bounded, cheap), then the body hash, the order, the
    // consensus content, then proofs.
    const checked = transactions.map((transaction) => this.container(transaction));
    if (transactionsRootV4(transactions) !== block.transactionsRoot)
      throw reject("Transaction root mismatch");
    let last = "";
    for (const { journals } of checked) {
      const key = orderKey(block.previous, this.suite.transactionId(journals));
      if (!(last < key)) throw reject("Transaction order mismatch");
      last = key;
    }
    const stage = this.#stage(block.height, block.time);
    this.#stageConsensus(stage, block.evidence, block.setUpdate);
    for (let i = 0; i < transactions.length; i++) {
      await this.#verify(transactions[i], checked[i].journals);
      this.#stageTransaction(stage, transactions[i], checked[i]);
    }
    const expected = this.#headerOf(stage, transactions);
    for (const key of [
      "noteRoot",
      "noteCount",
      "nullifierDigest",
      "nullifierCount",
      "marketRoot",
      "registryRoot",
      "consensusRoot",
    ])
      if (expected[key] !== block[key]) throw reject("State root mismatch");
    return stage;
  }
  #recordConflict(held, block) {
    const { transactions, ...header } = block;
    this.conflict = { height: block.height, held, conflicting: header };
    try {
      fs.writeFileSync(
        path.join(this.directory, `conflicting-finality-${block.height}.json`),
        JSON.stringify(this.conflict, null, 2) + "\n",
        { flag: "wx" },
      );
    } catch {}
  }
  #usable(replay = false) {
    if (!this.log && !this.store) throw reject("Ledger is not loaded");
    if (this.halted && !replay)
      throw reject("Block log write failed earlier; restart before appending");
  }
  /**
   * Synchronous: the durable append and every in-memory mutation happen in
   * one turn under the mutex. The record is on disk (fsync'd) BEFORE the
   * state changes; if the append fails nothing has changed and the ledger
   * halts.
   */
  #commit(block, stage, stored) {
    if (block.height !== this.height + 1 || block.previous !== this.tip())
      throw reject("Ledger state changed during verification");
    if (this.store) return this.#commitToStore(block, stage);
    if (!stored) {
      const payload = Buffer.from(JSON.stringify(block), "utf8");
      if (payload.length > this.limits.maxBlockBytes + 262144) throw reject("Block is full");
      let offset;
      try {
        offset = this.log.append(payload);
      } catch (error) {
        // The tail of the log is unknown; only recovery on restart may decide.
        this.halted = true;
        throw error;
      }
      stored = { offset, length: payload.length };
    }
    this.frontier = stage.frontier;
    for (const c of stage.leaves) this.commitments.add(hx(c));
    for (const n of stage.nullifierList) this.nullifiers.add(hx(n));
    this.nullifierDigest = stage.nullifierDigest;
    this.registry = stage.registry;
    for (const [asset, record] of stage.assets) this.assets.set(asset, record);
    for (const asset of stage.launchedAssets) this.launchedAssets.add(asset);
    for (const fee of stage.launchFees)
      this.launchFees.set(fee.asset, (this.launchFees.get(fee.asset) ?? 0n) + BigInt(fee.amount));
    this.market = stage.market;
    for (const { key, ...offence } of stage.offences) this.offences.set(key, offence);
    this.offenceDigest = stage.offenceDigest;
    if (stage.setUpdate) this.sets.apply(stage.setUpdate, block.height);
    this.rootWindow.push(block.height, block.noteRoot);
    for (const entry of stage.tape) {
      this.tape.push({ seq: this.tape.length + 1, ...entry });
      if (entry.output) this.poolOutputs.set(entry.id, entry.output.commitment);
    }
    for (const entry of stage.launches)
      this.launches.push({ seq: this.launches.length + 1, ...entry });
    for (const t of stage.transactions)
      this.transactions.set(t.id, {
        height: block.height,
        index: t.index,
        firstPosition: t.firstPosition,
        leaves: t.leaves,
      });
    const { transactions, ...header } = block;
    this.headers.push({ ...header, offset: stored.offset, length: stored.length });
  }

  /**
   * Store back end. store.applyBlock() is synchronous: proofs, then the block
   * record whose fsync is THE COMMIT POINT, then the derived files. It derives
   * the note root, the nullifier digest, the registry root and the market root
   * again from the batch and refuses, before writing anything, a block whose
   * certified header says otherwise. Only after it returned is the in-memory
   * state replaced; only after THIS returned may the caller sign for a later
   * height, gossip the block or answer a client. Any failure halts the ledger:
   * only a restart (the store's recovery) may decide whether the block exists.
   */
  #commitToStore(block, stage) {
    const { transactions, ...header } = block,
      batch = {
        header,
        transactions: stage.transactions.map((t, i) => ({
          id: t.id,
          kind: t.kind,
          proofs: transactions[i].proofs,
          journals: transactions[i].journals,
          envelopes: transactions[i].envelopes,
          ...(transactions[i].launch !== undefined ? { launch: transactions[i].launch } : {}),
          leaves: t.leafList,
          nullifiers: t.nullifierList,
          firstPosition: t.firstPosition,
          ...(t.marketOp ? { marketOp: t.marketOp } : {}),
        })),
        tape: stage.tape,
        launches: stage.launches,
        assets: [...stage.assets.values()].map(({ asset, capCommitment }) => ({ asset, capCommitment })),
        fees: stage.launchFees.map(({ asset, amount, id }) => ({ asset, amount, id })),
        launched: [...stage.launchedAssets],
        ...(this.marketApi ? { market: stage.market } : {}),
        // Kept with the block (and every later checkpoint and snapshot) only when it changes.
        ...(stage.setUpdate || stage.offences.length ? { consensus: this.#consensusValue(stage) } : {}),
      };
    try {
      this.store.applyBlock(batch);
    } catch (error) {
      this.halted = true;
      throw error;
    }
    this.frontier = stage.frontier;
    this.nullifierDigest = stage.nullifierDigest;
    this.registry = stage.registry;
    for (const [asset, record] of stage.assets) this.assets.set(asset, record);
    for (const asset of stage.launchedAssets) this.launchedAssets.add(asset);
    for (const fee of stage.launchFees)
      this.launchFees.set(fee.asset, (this.launchFees.get(fee.asset) ?? 0n) + BigInt(fee.amount));
    this.market = stage.market;
    for (const { key, ...offence } of stage.offences) this.offences.set(key, offence);
    this.offenceDigest = stage.offenceDigest;
    if (stage.setUpdate) this.sets.apply(stage.setUpdate, block.height);
    this.rootWindow.push(block.height, block.noteRoot);
  }

  // -------------------------------------------------------------------------
  // Public reads. Everything here is derived from accepted blocks.
  // -------------------------------------------------------------------------
  /** Throws LedgerError unless `evidence` could be included in the next block (`error.known`: already recorded). */
  checkEvidence(evidence) {
    this.#stageConsensus(this.#stage(this.height + 1, this.tipTime() + 1), [evidence], null);
  }
  /** Throws LedgerError unless the validator-set update could be included in the next block. */
  checkSetUpdate(update) {
    if (update === null || typeof update !== "object") throw reject("Invalid validator-set update");
    this.#stageConsensus(this.#stage(this.height + 1, this.tipTime() + 1), [], update);
  }
  /** { set, binding } of the validator set that certifies the block at `height`. */
  validatorSetAt(height) {
    return this.sets.at(height);
  }
  /** Recorded equivocations, in ledger order. Consequences are governance policy. */
  offenders() {
    return [...this.offences.values()].map((o) => ({ ...o }));
  }
  consensusState() {
    const next = this.sets.at(this.height + 1),
      pending = this.sets.pendingAt(this.height + 1);
    return {
      // Of the set in force at the next height, not of the genesis set.
      ...consensusSummaryOfSetV4(this.genesis.consensus.protocol, next.set),
      validatorSetHash: next.binding.setHash,
      validators: next.set.validators.map((v) => ({ id: v.id, power: v.power })),
      totalPower: next.set.totalPower,
      pendingSetUpdate: pending ? { effectiveHeight: pending.from, validatorSetHash: pending.binding.setHash } : null,
      offences: this.offences.size,
      halted: this.conflict !== null,
    };
  }
  /** The certified header of the block at `height` (no transactions), or null. */
  header(height) {
    if (this.store) return Number.isSafeInteger(height) && height >= 1 ? this.store.header(height) : null;
    const h = this.headers[height - 1];
    if (!h) return null;
    const { offset, length, ...header } = h;
    return header;
  }
  /** The full block at `height`, read from the log, or null. */
  block(height) {
    // Store back end: throws PrunedError (js/store) when this node dropped the proofs.
    if (this.store) return this.store.getBlock(height);
    const h = this.headers[height - 1];
    if (!h || !this.log) return null;
    return JSON.parse(this.#readRecord(h.offset, h.length));
  }
  /**
   * Blocks from height `from`, at most `limit` of them and (after the first)
   * at most `maxBytes` of stored block data.
   */
  blocks(from = 1, limit = 16, maxBytes = 64 * 1024 * 1024) {
    if (this.store) return this.store.blocks(Math.max(1, from), limit, maxBytes);
    const out = [];
    let bytes = 0;
    for (let height = Math.max(1, from); height <= this.height && out.length < limit; height++) {
      const size = this.headers[height - 1].length;
      if (out.length > 0 && bytes + size > maxBytes) break;
      out.push(this.block(height));
      bytes += size;
    }
    return out;
  }
  /**
   * The public effects of the block at `height`, without proofs: what a
   * wallet needs to follow the note tree (every leaf, in append order, with
   * its position), detect spends (nullifiers) and find its notes (envelopes).
   */
  effects(height) {
    if (this.store) return this.effectsPage(height, 1)[0] ?? null;
    const block = this.block(height);
    if (!block) return null;
    return {
      height,
      time: block.time,
      commitment: block.commitment,
      noteRoot: block.noteRoot,
      noteCount: block.noteCount,
      transactions: block.transactions.map((transaction) => {
        const statements = transaction.journals.map((j) => this.suite.decodeJournal(j)),
          id = this.suite.transactionId(transaction.journals),
          record = this.transactions.get(id),
          leaves = statements.flatMap((s) => s.outputs),
          kind = statements[0].kind,
          pool = kind === KIND.POOL_BUY || kind === KIND.POOL_SELL;
        if (pool) leaves.push(this.poolOutputs.get(id));
        return {
          id,
          kind: KIND_NAMES[kind],
          proofs: transaction.proofs.length,
          firstPosition: record.firstPosition,
          // Append order: outputs[0], outputs[1] of each proof (role 0 first),
          // then the ledger-created pool output. envelopes[i] belongs to leaves[i].
          leaves,
          envelopes: transaction.envelopes,
          nullifiers: statements.flatMap((s) => s.nullifiers),
          anchors: statements.map((s) => s.root),
          expires: statements[0].expires,
        };
      }),
    };
  }
  /**
   * Effects of the blocks from `from` (at most `limit`, bounded in bytes). No
   * proof is needed, so a proof-pruned node serves every height it holds.
   */
  effectsPage(from = 1, limit = 64, maxBytes = 16 * 1024 * 1024) {
    if (this.store) return this.effectsOfStore(this.store, Math.max(1, from), limit, maxBytes);
    const out = [];
    for (let h = Math.max(1, from); h <= this.height && out.length < limit; h++) out.push(this.effects(h));
    return out;
  }
  /** What this node holds and how it restarted; null for the "log" back end. */
  storageState() {
    if (!this.store) return null;
    const s = this.store.state();
    return {
      backend: "store",
      base: s.base,
      prunedBelow: s.prunedBelow,
      pruneProofsAfter: this.store.pruneProofsAfter,
      archive: this.store.pruneProofsAfter === null && s.base === 0 && s.prunedBelow <= 1,
      checkpointHeight: s.checkpointHeight,
      checkpointDigest: s.checkpointDigest,
      snapshots: s.snapshots,
      recovery: { ...this.recovery },
    };
  }
  state() {
    return {
      genesis: this.genesis,
      genesisHash: this.genesisHash,
      domain: this.domain,
      height: this.height,
      tip: this.tip(),
      tipTime: this.tipTime(),
      noteRoot: this.frontier.rootHex(),
      noteCount: this.frontier.size,
      frontier: this.frontier.toJSON(),
      nullifierCount: this.nullifiers.size,
      nullifierDigest: this.nullifierDigest.toString("hex"),
      marketRoot: this.marketRoot(),
      registryRoot: registryRootV4(this.registry),
      assetCount: this.assets.size,
      launchCount: this.launches.length,
      tapeCount: this.tape.length,
      rule: this.suite.rule(this.genesis),
      consensus: this.consensusState(),
      ...(this.store ? { storage: this.storageState() } : {}),
    };
  }
  protocol() {
    const g = this.genesis,
      height = this.height;
    return {
      chainId: this.chainId,
      genesisHash: this.genesisHash,
      height,
      tipTime: this.tipTime(),
      rule: this.suite.rule(g),
      schedule: [],
      [this.suite.label]: {
        active: true,
        ...(this.suite.version === 4
          ? { proofImageId: g.proofImageId }
          : { circuitId: g.circuitId, parameterSetId: g.parameterSetId, nativeAssetId: this.suite.NATIVE_ASSET_ID }),
        domain: this.domain,
        journalBytes: JOURNAL_BYTES,
        witnessBytes: WITNESS_BYTES,
        treeDepth: this.suite.tree.DEPTH,
        emptyRoot: this.suite.tree.EMPTY_ROOT_HEX,
        genesisNoteRoot: this.genesisNoteRoot,
        genesisNoteCount: this.genesisLeaves.length,
        native: g.native
          ? { asset: g.native.asset, ticker: g.native.ticker, decimals: g.native.decimals, totalSupply: g.native.totalSupply }
          : null,
        envelopeBytes: g.envelopeBytes,
        envelopeSlots: 3,
        maxProofChars: g.limits.maxProofChars,
        maxTransactionsPerBlock: g.limits.maxTransactionsPerBlock,
        maxBlockBytes: g.limits.maxBlockBytes,
        maxAmount: MAX_AMOUNT.toString(10),
        rootWindow: g.rootWindow,
        oldestAcceptedRootHeight: Math.max(0, height - g.rootWindow),
        expiryMax: g.expiryMax,
        feesEnabled: false,
        market: {
          enabled: g.market.enabled,
          maxIntentTtl: g.market.maxIntentTtl,
          launchFee: { ...g.market.launchFee },
        },
        blockTime: {
          unit: "milliseconds",
          genesisTime: g.time.genesisTime,
          futureDriftMs: g.time.futureDriftMs,
          pastDriftMs: g.time.pastDriftMs,
        },
        consensus: {
          ...consensusSummaryV4(g),
          params: { ...g.consensus.params },
          ordering: "ascending TH(Lathen/v4/order, previous commitment, transaction id)", // unchanged in v5
        },
      },
    };
  }
  /**
   * The public supply read (GET /supply): total native supply, decimals, native asset id and
   * the genesis notes. A constant of the genesis document: nothing after genesis can mint the
   * native asset (issuance and launch refuse its id; pools only move existing coins).
   */
  supply() {
    return { ...this.supplyRead, height: this.height, genesisNoteRoot: this.genesisNoteRoot };
  }
  /** Issued plain assets, in ledger order. */
  issuedAssets() {
    return [...this.assets.values()].map((a) => ({ ...a }));
  }
  /** Launch records with seq > after, at most `limit`. */
  launchesPage(after = 0, limit = 256) {
    if (this.store) return this.store.launchesPage(after, limit);
    return this.launches.slice(after, after + limit);
  }
  /** Tape entries with seq > after, at most `limit`. */
  tapePage(after = 0, limit = 512) {
    if (this.store) return this.store.tapePage(after, limit);
    return this.tape.slice(after, after + limit);
  }
}
