import fs from "node:fs";
import path from "node:path";
import {
  canonical,
  bytes,
  hex,
  hash512,
  tree,
  CAPACITY,
} from "./primitives.mjs";
import {
  signHeader,
  verifyHeader,
} from "../../privacy-research/src/block-auth.mjs";
import { ENVELOPE_BYTES } from "../../privacy-research/src/note-envelope.mjs";
import { createHash } from "node:crypto";
import { proofProcess } from "./proof-process.mjs";
import { validateUpgrades } from "./upgrades.mjs";
import {
  KIND,
  ZERO32,
  JOURNAL_BYTES,
  MAX_AMOUNT,
  normalizeStatement,
  assertCanonicalStatement,
  encodeJournal,
  statementDomain,
  envelopeHashV3,
  transactionId,
  journalHintV3,
} from "./v3-codec.mjs";

// ---------------------------------------------------------------------------
// Statement v3 consensus constants (docs/protocol/phase2-wallet-exchange.md
// section 4.7; docs/chain/consensus.md section 5.4 for block time). They apply
// only to blocks at and after a signed v3 activation height.
// ---------------------------------------------------------------------------
/** A v3 root is accepted if it is the state root after one of the last ROOT_WINDOW heights (or the current one). */
export const ROOT_WINDOW = 64;
/** `height + 1 <= expires <= height + EXPIRY_MAX` (unchanged from v1/v2). */
export const EXPIRY_MAX = 1000;
/** Largest accepted v3 proof string (base64 characters), per proof. */
export const MAX_PROOF_CHARS_V3 = 20 * 1024 * 1024;
/** Block format carrying a proposer-set `time`; required from v3 activation. */
export const TIMED_BLOCK_VERSION = 2;
/** A block time may be at most this far ahead of the validator's own clock. */
export const BLOCK_TIME_FUTURE_DRIFT_MS = 2_000;
/** A block received LIVE (gossip) may be at most this far behind the validator's clock. */
export const BLOCK_TIME_PAST_DRIFT_MS = 120_000;
/** Fixed description served with the tape: trades are not evidence of arm's-length trading. */
export const TAPE_NOTICE =
  "Unauthenticated, self-reported atomic trades. One party can produce both sides of a public swap and print any price or volume; an entry is not evidence of an arm's-length trade.";
const ENVELOPE_MAGIC = Buffer.from("LNR1");

export const envelopeHash = (value) => [
  ...createHash("sha256").update(Buffer.from(value, "base64")).digest(),
];
export const genesisHash = (genesis) =>
  hash512(Buffer.from(canonical(genesis)));
export function header(block) {
  return {
    chainId: block.chain,
    height: BigInt(block.height),
    parentCommitment: block.previous,
    blockCommitment: block.commitment,
  };
}
function blockCommitment(block) {
  // Timed blocks (from v3 activation): the commitment, and therefore the
  // ML-DSA header signature over it, covers the proposer-set time.
  if (block.version === TIMED_BLOCK_VERSION)
    return hash512(
      Buffer.from(
        canonical({
          version: TIMED_BLOCK_VERSION,
          chain: block.chain,
          genesis: block.genesis,
          height: block.height,
          previous: block.previous,
          stateRoot: block.stateRoot,
          time: block.time,
          transactionHash: hash512(Buffer.from(canonical(block.transaction))),
        }),
      ),
    );
  return hash512(
    Buffer.from(
      canonical({
        version: 1,
        chain: block.chain,
        genesis: block.genesis,
        height: block.height,
        previous: block.previous,
        stateRoot: block.stateRoot,
        transactionHash: hash512(Buffer.from(canonical(block.transaction))),
      }),
    ),
  );
}
/**
 * A rejection decided by the ledger's own public rules. Its message is one of
 * the fixed strings in this file and is safe to return to a client. Anything
 * else that escapes the ledger (verifier failures, decoding TypeErrors) is NOT
 * a LedgerError and must not be echoed to a client.
 */
export class LedgerError extends Error {
  constructor(message) {
    super(message);
    this.name = "LedgerError";
  }
}
const reject = (message) => new LedgerError(message);
const verifierFailures = new WeakSet();
/** True when `error` was thrown by the (injected or process) verifier itself. */
export const isVerifierFailure = (error) =>
  typeof error === "object" && error !== null && verifierFailures.has(error);
const proofDigest = (proof) =>
  createHash("sha256").update(proof, "utf8").digest("hex");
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
// Advisory journal pre-decode. Used on the ADMISSION path only (propose and
// the node's pre-queue check), never when replaying signed blocks.
//
// A v2 proof is base64(bincode(Receipt { inner, journal, metadata }))
// (host/src/main.rs). With fixed-int bincode the receipt therefore ENDS with:
// the u64-LE journal length, the journal bytes, then 32 bytes of metadata. The
// v2 journal is the fixed "LSV2" wire encoding (relation/src/wire.rs), so its
// length is one of four values. This reads that tail WITHOUT verifying
// anything. The result is an unauthenticated hint: it may only be used to
// refuse a submission early, never to accept one; the verified journal is
// always checked again afterwards. Returns null unless the tail is exactly one
// well-formed statement.
const JOURNAL_LENGTHS = [274, 338, 354, 418];
function decodeStatementWire(data) {
  let offset = 4;
  const take = (n) => {
    if (offset + n > data.length) throw Error("truncated");
    const out = [...data.subarray(offset, offset + n)];
    offset += n;
    return out;
  };
  const u64 = () => {
    const value = data.readBigUInt64LE(offset);
    offset += 8;
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw Error("range");
    return Number(value);
  };
  const flag = () => {
    if (offset >= data.length) throw Error("truncated");
    const value = data[offset++];
    if (value !== 0 && value !== 1) throw Error("flag");
    return value === 1;
  };
  try {
    if (data.subarray(0, 4).toString("latin1") !== "LSV2") return null;
    const version = data.readUInt32LE(offset);
    offset += 4;
    const chain = take(32),
      root = take(32),
      nullifiers = [take(32), take(32)],
      outputs = [take(32), take(32)],
      envelopes = [take(32), take(32)],
      expires = u64();
    const issuance = flag() ? { asset: take(32), cap: take(32) } : null;
    const swap = flag()
      ? {
          asset_a: take(32),
          amount_a: u64(),
          asset_b: take(32),
          amount_b: u64(),
        }
      : null;
    if (offset !== data.length) return null;
    return {
      version,
      chain,
      root,
      nullifiers,
      outputs,
      envelopes,
      expires,
      issuance,
      swap,
    };
  } catch {
    return null;
  }
}
export function journalStatementHint(proof, rule) {
  // Statement v3 has its own fixed 522-byte journal ("LSV3").
  if (rule?.version === 3) return journalHintV3(proof);
  if (typeof proof !== "string" || proof.length % 4 !== 0) return null;
  const text = proof.slice(-624);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) return null;
  const tail = Buffer.from(text, "base64");
  let found = null;
  for (const length of JOURNAL_LENGTHS) {
    const start = tail.length - 32 - length;
    if (start < 8 || tail.readBigUInt64LE(start - 8) !== BigInt(length))
      continue;
    const statement = decodeStatementWire(tail.subarray(start, start + length));
    if (!statement) continue;
    if (found) return null; // ambiguous tail: no hint
    found = statement;
  }
  return found;
}

/**
 * The state-INDEPENDENT rules over the statement(s) of one v3 transaction
 * (specification section 4.7): which kinds may stand alone, and when two
 * statements are the two halves of one exchange. `statements` must be
 * normalised and canonical (js/v3-codec.mjs). Returns the public effects that
 * follow from the journals alone: an issuance record or a tape entry.
 *
 * The ledger never sees private terms or the nonce, so it cannot recompute a
 * binding; it relies on each proof having bound its own outputs, the
 * counterparty's outputs, the terms, expiry, chain, domain and kind into
 * `exchange_binding`. Equal bindings with roles 0 and 1 therefore mean equal
 * terms, mirrored legs and the four agreed output commitments.
 */
export function transactionRulesV3(statements) {
  if (!Array.isArray(statements) || statements.length < 1 || statements.length > 2)
    throw reject("One or two proofs required");
  const nullifiers = statements.flatMap((s) => s.nullifiers),
    outputs = statements.flatMap((s) => s.outputs);
  if (new Set(nullifiers).size !== nullifiers.length)
    throw reject("Nullifier already spent or repeated");
  if (
    new Set(outputs).size !== outputs.length ||
    outputs.some((c) => c === ZERO32)
  )
    throw reject("Invalid output commitment or full development tree");
  let issuance = null,
    trade = null;
  if (statements.length === 1) {
    const s = statements[0];
    if (s.kind !== KIND.SPEND && s.kind !== KIND.ISSUANCE)
      throw reject("Exchange half requires its counterpart");
    if (s.kind === KIND.ISSUANCE) {
      if (s.issuance_asset === ZERO32 || s.issuance_cap === ZERO32)
        throw reject("Asset already issued or invalid public cap");
      issuance = { asset: s.issuance_asset, capCommitment: s.issuance_cap };
    }
  } else {
    const [a, b] = statements;
    if (a.kind < KIND.EXCHANGE_PRIVATE || b.kind < KIND.EXCHANGE_PRIVATE)
      throw reject("Paired proofs must be exchange halves");
    if (
      a.kind !== b.kind ||
      a.role !== 0 ||
      b.role !== 1 ||
      a.exchange_binding === ZERO32 ||
      a.exchange_binding !== b.exchange_binding ||
      a.expires !== b.expires ||
      // Public swap: both halves disclose the same pair and quantities.
      a.swap_asset_a !== b.swap_asset_a ||
      a.swap_amount_a !== b.swap_amount_a ||
      a.swap_asset_b !== b.swap_asset_b ||
      a.swap_amount_b !== b.swap_amount_b
    )
      throw reject("Mismatched exchange halves");
    if (a.kind === KIND.EXCHANGE_PUBLIC) {
      if (
        a.swap_asset_a === ZERO32 ||
        a.swap_asset_b === ZERO32 ||
        a.swap_asset_a === a.swap_asset_b ||
        a.swap_amount_a === "0" ||
        a.swap_amount_b === "0"
      )
        throw reject("Invalid swap quantities");
      // The only quantity-bearing public output of a v3 transaction.
      trade = {
        assetA: a.swap_asset_a,
        amountA: a.swap_amount_a,
        assetB: a.swap_asset_b,
        amountB: a.swap_amount_b,
      };
    }
  }
  return { issuance, trade };
}

export class Ledger {
  constructor(
    genesis,
    directory,
    {
      secretKey = null,
      verifier = proofProcess,
      upgrades = [],
      statementHint = journalStatementHint,
      // The exact-proof replay shortcut assumes a deterministic verifier (the
      // same proof string always yields the same journal). That holds for the
      // real proof process; an injected verifier must opt in explicitly.
      deterministicVerifier = verifier === proofProcess,
      // Wall clock (milliseconds) used ONLY for block time: to stamp a block
      // this ledger proposes and to bound the drift of a timed block it is
      // asked to apply. Injectable for tests.
      clock = () => Date.now(),
    } = {},
  ) {
    if (
      genesis.version !== 1 ||
      genesis.treeDepth !== 8 ||
      genesis.maxLeaves !== 256 ||
      genesis.proofSuite !== "risc0-composite-3.1.0" ||
      genesis.blockSignatureSuite !== "ML-DSA-87" ||
      genesis.noteEncryptionSuite !== "ML-KEM-1024/HKDF-SHA512/AES-256-GCM" ||
      genesis.fees !== "zero-development-only"
    )
      throw Error("Unsupported genesis rules");
    bytes(genesis.chainId);
    bytes(genesis.proofImageId);
    if (Buffer.from(genesis.validatorPublicKey, "base64").length !== 2592)
      throw Error("Invalid validator key");
    this.genesis = genesis;
    this.genesisHash = genesisHash(genesis);
    this.directory = directory;
    this.secretKey = secretKey;
    this.verifier = verifier;
    this.statementHint = statementHint;
    this.deterministicVerifier = deterministicVerifier === true;
    this.upgrades = validateUpgrades(genesis, upgrades);
    this.leaves = [];
    this.spent = new Set();
    this.assets = new Map();
    this.trades = [];
    this.blocks = [];
    this.roots = new Set([tree([]).root]);
    // State root after each height (index = height, 0 = empty tree). Derived
    // from accepted blocks only; statement v3 accepts a root from the last
    // ROOT_WINDOW entries instead of "every root ever".
    this.rootHistory = [tree([]).root];
    // v3 transaction id (journals only) -> height. Rebuilt on load.
    this.transactions = new Map();
    this.transactionIds = new Map(); // height -> id
    this.clock = clock;
    // `domain` journal field every v3 statement on this chain must carry.
    this.domainV3 = statementDomain(genesis.chainId, this.genesisHash).toString(
      "hex",
    );
    // SHA-256 of every accepted transaction's proof string. Admission-path
    // replay shortcut only; rebuilt from the journal on load, never persisted.
    this.proofs = new Set();
    this.tail = Promise.resolve();
    // Internal mutex: propose() and apply() always run under it, whether or
    // not the caller also wraps them in exclusive().
    this.queue = Promise.resolve();
    // Set when a journal append fails: the file may end in a torn line, so no
    // further block may be appended by this process.
    this.halted = false;
    fs.mkdirSync(directory, { recursive: true });
    this.file = path.join(directory, "blocks.jsonl");
  }
  /**
   * Caller-level ordering queue (unchanged). Lets a caller group several
   * ledger calls and its own I/O into one ordered section. It is NOT what
   * makes propose()/apply() safe; they serialise themselves through serial().
   */
  exclusive(fn) {
    const result = this.tail.then(fn);
    this.tail = result.catch(() => {});
    return result;
  }
  /** Internal mutex. Not re-entrant: never call propose/apply from inside it. */
  serial(fn) {
    const result = this.queue.then(fn);
    this.queue = result.catch(() => {});
    return result;
  }
  tip() {
    return this.blocks.at(-1)?.commitment || this.genesisHash;
  }
  state() {
    return {
      genesis: this.genesis,
      genesisHash: this.genesisHash,
      height: this.blocks.length,
      root: tree(this.leaves).root,
      leaves: this.leaves,
      nullifiers: [...this.spent],
      assets: [...this.assets.values()],
      tip: this.tip(),
      upgrades: this.upgrades,
      nextProofRule: this.rule(),
    };
  }
  /**
   * Proof rule for a block at `height`: the latest schedule entry whose
   * activation height is at or below it, else the genesis rule. The schedule
   * is validated as strictly increasing, so "latest" is the last match.
   */
  ruleAt(height) {
    const upgrade = this.upgrades.findLast(
      (u) => u.payload.activationHeight <= height,
    );
    return upgrade
      ? {
          version: upgrade.payload.statementVersion,
          imageId: upgrade.payload.proofImageId,
        }
      : {
          version: this.genesis.statementVersion || 1,
          imageId: this.genesis.proofImageId,
        };
  }
  /** Rule the NEXT block must satisfy. */
  rule() {
    return this.ruleAt(this.blocks.length + 1);
  }
  /** Time (ms) of the last block, or null when it is an untimed (pre-v3) block. */
  tipTime() {
    const tip = this.blocks.at(-1);
    return tip?.version === TIMED_BLOCK_VERSION ? tip.time : null;
  }
  /** Roots a v3 statement may be proven against right now. */
  acceptedRootsV3() {
    return new Set(
      this.rootHistory.slice(Math.max(0, this.blocks.length - ROOT_WINDOW)),
    );
  }
  async load() {
    if (fs.existsSync(this.file)) {
      const raw = fs.readFileSync(this.file, "utf8");
      // Fail closed, never repair: a torn final line (no terminating newline)
      // or an unparseable line stops startup and leaves the file untouched.
      // NOT detectable here: whole missing trailing lines load as a shorter,
      // valid history (docs/security/hardening-ledger.md, "Journal").
      if (raw && !raw.endsWith("\n"))
        throw Error("Incomplete journal tail; preserve the file for recovery");
      let number = 0;
      for (const line of raw.trim().split("\n").filter(Boolean)) {
        number++;
        let block;
        try {
          block = JSON.parse(line);
        } catch {
          throw Error(
            `Corrupt journal line ${number}; preserve the file for recovery`,
          );
        }
        // Replay of this node's own journal: block-time monotonicity is
        // checked, drift against today's clock is not.
        await this.apply(block, false, { replay: true });
      }
    }
    return this;
  }
  /**
   * Synchronous checks that need no proof verification: upgrade checkpoint,
   * container shape, proof size, envelope encoding. With `admission: true`
   * (client submissions, never signed-block replay) it additionally refuses
   *  - a proof string that is already on chain, and
   *  - a proof whose unauthenticated journal tail already fails the public
   *    rules (wrong chain, unaccepted root, expiry, spent nullifier, existing
   *    output, full tree, issued asset, envelope binding),
   * so that neither costs a verifier run. Passing this proves nothing.
   */
  prevalidate(transaction, { admission = false } = {}) {
    for (const { payload: p } of this.upgrades)
      if (
        p.activationHeight === this.blocks.length + 1 &&
        (p.anchorRoot !== tree(this.leaves).root || p.anchorBlock !== this.tip())
      )
        throw reject("Upgrade checkpoint does not match verified history");
    // From a signed v3 activation height only the v3 container is accepted
    // (and before it, only the v1/v2 container below).
    if (this.rule().version >= 3)
      return this.prevalidateV3(transaction, this.rule(), admission);
    shape(transaction, ["proof", "envelopes"]);
    if (
      typeof transaction.proof !== "string" ||
      transaction.proof.length > 44 * 1024 * 1024
    )
      throw reject("Invalid proof size");
    if (
      !Array.isArray(transaction.envelopes) ||
      transaction.envelopes.length !== 2
    )
      throw reject("Two output envelopes required");
    for (const envelope of transaction.envelopes) {
      if (
        typeof envelope !== "string" ||
        Buffer.from(envelope, "base64").length !== ENVELOPE_BYTES ||
        Buffer.from(envelope, "base64").toString("base64") !== envelope
      )
        throw reject("Invalid fixed-size output envelope");
    }
    const rule = this.rule();
    if (admission) {
      if (
        this.deterministicVerifier &&
        this.proofs.has(proofDigest(transaction.proof))
      )
        throw reject("Nullifier already spent or repeated");
      let hint = null;
      try {
        hint = this.statementHint
          ? this.statementHint(transaction.proof, rule)
          : null;
      } catch {
        hint = null;
      }
      if (hint && rule.version === 2 && hint.version === rule.version)
        this.validateStatement(hint, transaction, rule);
    }
    return rule;
  }
  /** Public rules over a statement. Run on the VERIFIED journal (and, as an
   * early refusal only, on the admission hint). */
  validateStatement(p, transaction, rule) {
    if (
      p.version !== rule.version ||
      hex(bytes(p.chain)) !== this.genesis.chainId ||
      !this.roots.has(hex(bytes(p.root)))
    )
      throw reject("Wrong chain or unaccepted root");
    if (
      !Number.isSafeInteger(p.expires) ||
      p.expires < this.blocks.length + 1 ||
      p.expires > this.blocks.length + 1000
    )
      throw reject("Transaction expired or expiry out of range");
    if (
      !Array.isArray(p.nullifiers) ||
      p.nullifiers.length !== 2 ||
      !Array.isArray(p.outputs) ||
      p.outputs.length !== 2 ||
      !Array.isArray(p.envelopes) ||
      p.envelopes.length !== 2
    )
      throw reject("Invalid statement shape");
    const nullifiers = p.nullifiers.map((x) => hex(bytes(x))),
      outputs = p.outputs.map((x) => hex(bytes(x)));
    if (
      new Set(nullifiers).size !== 2 ||
      nullifiers.some((n) => this.spent.has(n))
    )
      throw reject("Nullifier already spent or repeated");
    if (
      new Set(outputs).size !== 2 ||
      outputs.some((c) => c === "00".repeat(32) || this.leaves.includes(c)) ||
      this.leaves.length + 2 > CAPACITY
    )
      throw reject("Invalid output commitment or full development tree");
    for (let i = 0; i < 2; i++)
      if (
        hex(bytes(p.envelopes[i])) !==
        hex(envelopeHash(transaction.envelopes[i]))
      )
        throw reject("Output envelope binding mismatch");
    if (p.issuance) {
      const asset = hex(bytes(p.issuance.asset));
      if (
        this.assets.has(asset) ||
        (p.version === 1
          ? !Number.isSafeInteger(p.issuance.supply) || p.issuance.supply <= 0
          : hex(bytes(p.issuance.cap)) === "00".repeat(32))
      )
        throw reject("Asset already issued or invalid public cap");
    }
    if (p.swap) {
      if (p.version !== 2 || p.issuance) throw reject("Invalid public swap");
      for (const a of [p.swap.asset_a, p.swap.asset_b]) bytes(a);
      if (
        ![p.swap.amount_a, p.swap.amount_b].every(
          (n) => Number.isSafeInteger(n) && n > 0,
        ) ||
        hex(bytes(p.swap.asset_a)) === hex(bytes(p.swap.asset_b))
      )
        throw reject("Invalid swap quantities");
    }
    return {
      statement: p,
      nullifiers,
      outputs,
      root: tree([...this.leaves, ...outputs]).root,
      // The state this result was computed against; commit() refuses it if
      // the ledger has moved since.
      height: this.blocks.length,
      tip: this.tip(),
    };
  }
  /**
   * Full admission/validity check of one transaction. Read-only. May be
   * called outside the mutex; the result is only valid for the state it was
   * computed against, which commit() re-checks.
   */
  async check(transaction, options = {}) {
    const rule = this.prevalidate(transaction, options);
    if (rule.version >= 3) return this.checkV3(transaction, rule);
    let verified;
    try {
      verified = await this.verifier(
        "verify",
        {
          proof: transaction.proof,
        },
        { version: rule.version },
      );
    } catch (error) {
      if (typeof error === "object" && error !== null)
        verifierFailures.add(error);
      throw error;
    }
    // Strict verdict: only the boolean `true` and the exact pinned image-ID
    // string are accepted.
    if (
      !verified ||
      typeof verified !== "object" ||
      verified.verified !== true ||
      typeof verified.imageId !== "string" ||
      verified.imageId !== rule.imageId
    )
      throw reject("Untrusted spend verifier");
    // The await above yields. Everything below is evaluated against the state
    // as it is NOW, and the proof rule must still be the one that was verified.
    const current = this.rule();
    if (current.version !== rule.version || current.imageId !== rule.imageId)
      throw reject("Proof rule changed during verification");
    return this.validateStatement(verified.statement, transaction, rule);
  }
  // -------------------------------------------------------------------------
  // Statement v3 (docs/protocol/phase2-wallet-exchange.md section 4.7)
  //
  // Transaction: { proofs: [p] | [p0, p1], envelopes: [2 per proof] }.
  // One proof is a SPEND or an ISSUANCE. Two proofs are the two halves of ONE
  // exchange, role 0 first; they are accepted together or not at all. There
  // is no pending-half pool: a half on its own is never admitted or stored.
  // -------------------------------------------------------------------------
  /** Synchronous v3 container checks, plus (admission only) the journal-tail pre-check. */
  prevalidateV3(transaction, rule, admission) {
    shape(transaction, ["proofs", "envelopes"]);
    const { proofs, envelopes } = transaction;
    if (!Array.isArray(proofs) || proofs.length < 1 || proofs.length > 2)
      throw reject("One or two proofs required");
    for (const proof of proofs)
      if (
        typeof proof !== "string" ||
        proof.length === 0 ||
        proof.length > MAX_PROOF_CHARS_V3
      )
        throw reject("Invalid proof size");
    if (proofs.length === 2 && proofs[0] === proofs[1])
      throw reject("Mismatched exchange halves");
    if (!Array.isArray(envelopes) || envelopes.length !== 2 * proofs.length)
      throw reject("Two output envelopes required per proof");
    const chain = Buffer.from(this.genesis.chainId, "hex");
    for (const envelope of envelopes) {
      if (typeof envelope !== "string" || envelope.length > 2 * ENVELOPE_BYTES)
        throw reject("Invalid fixed-size output envelope");
      const data = Buffer.from(envelope, "base64");
      if (data.length !== ENVELOPE_BYTES || data.toString("base64") !== envelope)
        throw reject("Invalid fixed-size output envelope");
      // Structure check (review finding CR-011): note-envelope header.
      if (
        !data.subarray(0, 4).equals(ENVELOPE_MAGIC) ||
        !data.subarray(4, 36).equals(chain)
      )
        throw reject("Invalid output envelope header");
    }
    if (admission) {
      if (
        this.deterministicVerifier &&
        proofs.some((proof) => this.proofs.has(proofDigest(proof)))
      )
        throw reject("Nullifier already spent or repeated");
      let hints = null;
      try {
        hints = this.statementHint
          ? proofs.map((proof) => this.statementHint(proof, rule))
          : null;
      } catch {
        hints = null;
      }
      // Unauthenticated: used only to refuse early, and only when every
      // proof of the transaction yielded a hint.
      if (hints && hints.every((hint) => hint && hint.version === rule.version))
        this.validateStatementsV3(hints, transaction, rule);
    }
    return rule;
  }
  /**
   * Public v3 rules over the statement(s) of one transaction. Run on the
   * VERIFIED journals (and, as an early refusal only, on admission hints).
   * Read-only; everything it returns is derived from the statements.
   */
  validateStatementsV3(list, transaction, rule) {
    const height = this.blocks.length,
      count = transaction.proofs.length;
    if (!Array.isArray(list) || list.length !== count)
      throw reject("Invalid statement shape");
    let statements;
    try {
      // Exact field set, canonical u64 strings, and the per-kind zero rules
      // every honest v3 journal satisfies. Anything else is refused, not
      // interpreted.
      statements = list.map((s) =>
        assertCanonicalStatement(normalizeStatement(s)),
      );
    } catch {
      throw reject("Invalid statement shape");
    }
    const roots = this.acceptedRootsV3();
    statements.forEach((s, k) => {
      if (
        s.version !== rule.version ||
        s.chain !== this.genesis.chainId ||
        s.domain !== this.domainV3
      )
        throw reject("Wrong chain or genesis domain");
      if (!roots.has(s.root)) throw reject("Unaccepted or stale root");
      const expires = BigInt(s.expires);
      if (
        expires < BigInt(height + 1) ||
        expires > BigInt(height + EXPIRY_MAX)
      )
        throw reject("Transaction expired or expiry out of range");
      // Phase 2: fees are reserved and must be zero.
      if (s.fee_asset !== ZERO32 || s.fee_amount !== "0")
        throw reject("Fees are not enabled");
      for (let j = 0; j < 2; j++)
        if (
          s.envelopes[j] !==
          envelopeHashV3(
            this.genesis.chainId,
            j,
            transaction.envelopes[2 * k + j],
          ).toString("hex")
        )
          throw reject("Output envelope binding mismatch");
    });
    const nullifiers = statements.flatMap((s) => s.nullifiers),
      outputs = statements.flatMap((s) => s.outputs);
    if (
      new Set(nullifiers).size !== nullifiers.length ||
      nullifiers.some((n) => this.spent.has(n))
    )
      throw reject("Nullifier already spent or repeated");
    // Never-repeat-a-commitment is an explicit consensus rule: it is what
    // makes a binding (which fixes four commitments) settle at most once.
    if (
      new Set(outputs).size !== outputs.length ||
      outputs.some((c) => c === ZERO32 || this.leaves.includes(c)) ||
      this.leaves.length + outputs.length > CAPACITY
    )
      throw reject("Invalid output commitment or full development tree");
    const { issuance, trade } = transactionRulesV3(statements);
    if (issuance && this.assets.has(issuance.asset))
      throw reject("Asset already issued or invalid public cap");
    return {
      v3: true,
      statements,
      nullifiers,
      outputs,
      issuance,
      trade,
      id: transactionId(statements.map((s) => encodeJournal(s))).toString("hex"),
      root: tree([...this.leaves, ...outputs]).root,
      height,
      tip: this.tip(),
    };
  }
  /**
   * Verifies every proof of a v3 transaction with the image the schedule
   * pins for this height, then applies the public rules to the verified
   * journals. Read-only: nothing is applied here, so a transaction whose
   * second half fails leaves no trace of its first.
   */
  async checkV3(transaction, rule) {
    const verdicts = [];
    for (const proof of transaction.proofs) {
      let verified;
      try {
        verified = await this.verifier(
          "verify",
          { proof },
          { version: rule.version },
        );
      } catch (error) {
        if (typeof error === "object" && error !== null)
          verifierFailures.add(error);
        throw error;
      }
      if (
        !verified ||
        typeof verified !== "object" ||
        verified.verified !== true ||
        typeof verified.imageId !== "string" ||
        verified.imageId !== rule.imageId
      )
        throw reject("Untrusted spend verifier");
      // Optional cross-check: a verifier that also returns the raw journal
      // must return exactly the bytes its statement encodes to.
      if ("journal" in verified) {
        let same = false;
        try {
          same =
            typeof verified.journal === "string" &&
            verified.journal.length === 2 * JOURNAL_BYTES &&
            encodeJournal(verified.statement).toString("hex") ===
              verified.journal;
        } catch {}
        if (!same) throw reject("Invalid statement shape");
      }
      verdicts.push(verified.statement);
    }
    const current = this.rule();
    if (current.version !== rule.version || current.imageId !== rule.imageId)
      throw reject("Proof rule changed during verification");
    return this.validateStatementsV3(verdicts, transaction, rule);
  }
  /**
   * The public tape. Until statement v3 is active this is exactly what it
   * always was (v2 amounts are JSON numbers). Once v3 is active every amount,
   * including those of earlier v2 entries, is a decimal string, and entries
   * from timed blocks carry that block's `time` (ms). Entries are
   * unauthenticated self-reported trades: see TAPE_NOTICE.
   */
  async publicTrades() {
    if (this.rule().version < 3) return this.trades.map((t) => ({ ...t }));
    return this.trades.map((t) => ({
      ...t,
      amountA: String(t.amountA),
      amountB: String(t.amountB),
    }));
  }
  /**
   * Public description of the proof rules: the active rule, the schedule, and
   * (once a v3 entry is scheduled) the constants a wallet needs to build v3
   * statements. Derived from genesis, the signed schedule and accepted blocks.
   */
  protocol() {
    const height = this.blocks.length,
      v3 = this.upgrades.find((u) => u.payload.statementVersion === 3);
    return {
      chainId: this.genesis.chainId,
      genesisHash: this.genesisHash,
      height,
      tipTime: this.tipTime(),
      rule: this.rule(),
      schedule: this.upgrades.map(({ payload: p }) => ({
        statementVersion: p.statementVersion,
        activationHeight: p.activationHeight,
        proofImageId: p.proofImageId,
      })),
      v3: v3
        ? {
            activationHeight: v3.payload.activationHeight,
            active: height + 1 >= v3.payload.activationHeight,
            proofImageId: v3.payload.proofImageId,
            domain: this.domainV3,
            journalBytes: JOURNAL_BYTES,
            envelopeBytes: ENVELOPE_BYTES,
            maxProofChars: MAX_PROOF_CHARS_V3,
            maxAmount: MAX_AMOUNT.toString(10),
            rootWindow: ROOT_WINDOW,
            oldestAcceptedRootHeight: Math.max(0, height - ROOT_WINDOW),
            expiryMax: EXPIRY_MAX,
            feesEnabled: false,
            blockTime: {
              unit: "milliseconds",
              futureDriftMs: BLOCK_TIME_FUTURE_DRIFT_MS,
              pastDriftMs: BLOCK_TIME_PAST_DRIFT_MS,
            },
          }
        : null,
    };
  }
  /** Time for a block this ledger is about to sign, or a refusal. */
  nextBlockTime() {
    const now = this.clock(),
      time = Math.max(now, (this.tipTime() ?? 0) + 1);
    if (
      !Number.isSafeInteger(now) ||
      !Number.isSafeInteger(time) ||
      time < 1 ||
      time > now + BLOCK_TIME_FUTURE_DRIFT_MS
    )
      throw reject("Block time outside the allowed clock drift");
    return time;
  }
  propose(transaction) {
    return this.serial(async () => {
      if (!this.secretKey) throw reject("Follower cannot propose blocks");
      const checked = await this.check(transaction, { admission: true });
      // Blocks at and after v3 activation carry a proposer-set time, taken
      // after verification (the moment of signing). Earlier blocks keep the
      // original format exactly.
      const timed = this.rule().version >= 3;
      const block = {
        version: timed ? TIMED_BLOCK_VERSION : 1,
        chain: this.genesis.chainId,
        genesis: this.genesisHash,
        height: this.blocks.length + 1,
        previous: this.tip(),
        stateRoot: checked.root,
        ...(timed ? { time: this.nextBlockTime() } : {}),
        transaction,
        commitment: "",
        signature: "",
      };
      block.commitment = blockCommitment(block);
      block.signature = Buffer.from(
        signHeader(header(block), this.secretKey),
      ).toString("base64");
      if (
        !verifyHeader(
          header(block),
          Buffer.from(block.signature, "base64"),
          Buffer.from(this.genesis.validatorPublicKey, "base64"),
        )
      )
        throw reject("Signing key does not match pinned genesis");
      this.commit(block, checked, true);
      return block;
    });
  }
  /**
   * @param options.replay  this node re-reading its own journal: block-time
   *                        drift against today's clock is not checked
   * @param options.live    the block was pushed as freshly proposed (gossip):
   *                        its time must also not be too far in the past
   */
  apply(block, persist = true, { replay = false, live = false } = {}) {
    return this.serial(async () => {
      const timed =
        !!block &&
        typeof block === "object" &&
        block.version === TIMED_BLOCK_VERSION &&
        Object.hasOwn(block, "time");
      shape(block, [
        "version",
        "chain",
        "genesis",
        "height",
        "previous",
        "stateRoot",
        ...(timed ? ["time"] : []),
        "transaction",
        "commitment",
        "signature",
      ]);
      if (
        block.version !== (timed ? TIMED_BLOCK_VERSION : 1) ||
        block.chain !== this.genesis.chainId ||
        block.genesis !== this.genesisHash ||
        !Number.isSafeInteger(block.height) ||
        block.height < 1 ||
        typeof block.signature !== "string" ||
        // The block format is fixed by height: timed from the signed v3
        // activation height, the original format before it. Neither format
        // is ever accepted on the other side of the boundary.
        timed !== this.ruleAt(block.height).version >= 3 ||
        (timed && (!Number.isSafeInteger(block.time) || block.time < 1))
      )
        throw reject("Invalid block header");
      // Signature first: it covers only the fixed-size header, so an
      // unauthenticated body is not canonicalised and hashed before it is
      // known to carry the validator's signature. The signature text must be
      // canonical base64 (as propose() writes it), like upgrades and envelopes.
      const signature = Buffer.from(block.signature, "base64");
      if (
        signature.toString("base64") !== block.signature ||
        !verifyHeader(
          header(block),
          signature,
          Buffer.from(this.genesis.validatorPublicKey, "base64"),
        ) ||
        blockCommitment(block) !== block.commitment
      )
        throw reject("Required ML-DSA block signature failed");
      if (block.height <= this.blocks.length) {
        if (this.blocks[block.height - 1]?.commitment === block.commitment)
          return;
        throw reject("Conflicting historical block");
      }
      if (
        block.height !== this.blocks.length + 1 ||
        block.previous !== this.tip()
      )
        throw reject("Block order mismatch");
      if (timed) {
        // Monotonicity is a consensus rule and is checked always, including
        // on replay. The first timed block has no timed parent.
        const parent = this.tipTime();
        if (parent !== null && block.time <= parent)
          throw reject("Block time does not advance");
        // Timeliness is judged against this validator's own clock and only
        // when the block is new to it, never when replaying its own journal.
        if (!replay) {
          const now = this.clock();
          if (
            !Number.isSafeInteger(now) ||
            block.time > now + BLOCK_TIME_FUTURE_DRIFT_MS ||
            (live && block.time < now - BLOCK_TIME_PAST_DRIFT_MS)
          )
            throw reject("Block time outside the allowed clock drift");
        }
      }
      const checked = await this.check(block.transaction);
      if (checked.root !== block.stateRoot) throw reject("State root mismatch");
      this.commit(block, checked, persist);
    });
  }
  /**
   * Synchronous by design: the re-check and every mutation happen in one
   * turn, so nothing can interleave between them. Callers hold the mutex.
   */
  commit(block, checked, persist) {
    if (this.halted)
      throw reject("Journal write failed earlier; restart before appending");
    if (checked.v3) return this.commitV3(block, checked, persist);
    const statement = checked.statement,
      asset = statement.issuance ? hex(bytes(statement.issuance.asset)) : null;
    // Re-check against the state as it is now. With the mutex these can only
    // fail if a caller bypassed propose()/apply(); they are cheap and final.
    if (
      block.height !== this.blocks.length + 1 ||
      block.previous !== this.tip() ||
      checked.height !== this.blocks.length ||
      checked.tip !== this.tip()
    )
      throw reject("Ledger state changed during verification");
    if (!this.roots.has(hex(bytes(statement.root))))
      throw reject("Wrong chain or unaccepted root");
    if (
      new Set(checked.nullifiers).size !== 2 ||
      checked.nullifiers.some((n) => this.spent.has(n))
    )
      throw reject("Nullifier already spent or repeated");
    if (
      new Set(checked.outputs).size !== 2 ||
      checked.outputs.some((c) => this.leaves.includes(c)) ||
      this.leaves.length + 2 > CAPACITY
    )
      throw reject("Invalid output commitment or full development tree");
    if (asset !== null && this.assets.has(asset))
      throw reject("Asset already issued or invalid public cap");
    if (checked.root !== block.stateRoot) throw reject("State root mismatch");
    if (persist) this.append(block);
    this.rootHistory.push(checked.root);
    this.leaves.push(...checked.outputs);
    for (const nf of checked.nullifiers) this.spent.add(nf);
    if (statement.issuance) {
      const p = statement.issuance;
      this.assets.set(asset, {
        asset,
        ...(statement.version === 1
          ? { supply: p.supply }
          : { capCommitment: hex(bytes(p.cap)) }),
      });
    }
    this.roots.add(checked.root);
    this.proofs.add(proofDigest(block.transaction.proof));
    this.blocks.push(block);
    const swap = statement.swap;
    if (swap)
      this.trades.push({
        height: block.height,
        assetA: hex(bytes(swap.asset_a)),
        amountA: swap.amount_a,
        assetB: hex(bytes(swap.asset_b)),
        amountB: swap.amount_b,
      });
  }
  /** Durable append of one block line; halts the ledger if it may be torn. */
  append(block) {
    try {
      const fd = fs.openSync(this.file, "a", 0o600);
      try {
        fs.writeFileSync(fd, JSON.stringify(block) + "\n");
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
    } catch (error) {
      // The append may have been partial. Appending again after a torn
      // line would corrupt the journal, so stop accepting blocks.
      this.halted = true;
      throw error;
    }
  }
  /**
   * The single atomic state update of a v3 transaction (one proof, or both
   * halves of an exchange). Synchronous: the re-check and every mutation
   * happen in one turn. If any re-check fails nothing has been changed.
   */
  commitV3(block, checked, persist) {
    const count = 2 * checked.statements.length;
    if (
      block.version !== TIMED_BLOCK_VERSION ||
      block.height !== this.blocks.length + 1 ||
      block.previous !== this.tip() ||
      checked.height !== this.blocks.length ||
      checked.tip !== this.tip()
    )
      throw reject("Ledger state changed during verification");
    const roots = this.acceptedRootsV3();
    if (checked.statements.some((s) => !roots.has(s.root)))
      throw reject("Unaccepted or stale root");
    if (
      checked.nullifiers.length !== count ||
      new Set(checked.nullifiers).size !== count ||
      checked.nullifiers.some((n) => this.spent.has(n))
    )
      throw reject("Nullifier already spent or repeated");
    if (
      checked.outputs.length !== count ||
      new Set(checked.outputs).size !== count ||
      checked.outputs.some((c) => this.leaves.includes(c)) ||
      this.leaves.length + count > CAPACITY
    )
      throw reject("Invalid output commitment or full development tree");
    if (checked.issuance && this.assets.has(checked.issuance.asset))
      throw reject("Asset already issued or invalid public cap");
    if (checked.root !== block.stateRoot) throw reject("State root mismatch");
    if (persist) this.append(block);
    // Role 0's outputs first, then role 1's: leaf order is journal order.
    this.rootHistory.push(checked.root);
    this.leaves.push(...checked.outputs);
    for (const nf of checked.nullifiers) this.spent.add(nf);
    if (checked.issuance)
      this.assets.set(checked.issuance.asset, { ...checked.issuance });
    this.roots.add(checked.root);
    for (const proof of block.transaction.proofs)
      this.proofs.add(proofDigest(proof));
    this.transactions.set(checked.id, block.height);
    this.transactionIds.set(block.height, checked.id);
    this.blocks.push(block);
    // Exactly one tape entry for a public swap pair, taken only from the
    // verified journals; nothing for a private exchange, spend or issuance.
    if (checked.trade)
      this.trades.push({
        height: block.height,
        time: block.time,
        ...checked.trade,
      });
  }
}
