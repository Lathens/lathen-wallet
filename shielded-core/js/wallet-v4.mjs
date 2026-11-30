// Statement v4 wallet: one party, one store, one chain (a FRESH v4 chain; nothing of v1-v3).
//
// This file is the chain follower and the wallet's state. Operations (issue, pay, exchange,
// launch, pool trades) are in wallet-v4-ops.mjs and are mixed into WalletV4.prototype.
//
// What the wallet trusts a node for: availability only. Every block it accepts must
//   - carry a COMMIT CERTIFICATE: ML-DSA-87 precommit signatures, by more than two thirds
//     of the voting power of the validator set in force at that height, over a header
//     commitment the wallet recomputes; link to the previous accepted block and move time
//     forward. The wallet follows the validator set itself: it starts from the genesis set
//     and applies each quorum-signed set update it finds in a certified header (the update
//     and the equivocation evidence of a block are bound by the header's consensus root,
//     which the wallet recomputes),
//   - have a note root and note count that the wallet's own tree reproduces from the leaves
//     it was served, and a nullifier digest and count it reproduces from the nullifiers.
// The wallet does NOT download proofs and does not re-verify them: that the validators
// checked every proof is what their precommits assert (so the wallet trusts more than two
// thirds of the voting power for validity; with ONE validator, that one key). The transaction root (which covers
// proofs and envelopes) is therefore not recomputed; a wrong envelope can only hide a note
// from the wallet, never make it credit one, because a note is credited only when its
// commitment recomputes to the leaf under the signed note root.
//
// "Included" always means: found in a block this wallet verified as above. A node's HTTP
// acknowledgement is never treated as settlement.
import {
  ZERO32,
  noteBinding,
  noteLeaf,
  noteNullifier,
  parseAmount,
} from "./v4-codec.mjs";
import { WitnessSet, Frontier, DEPTH, EMPTY_ROOT_HEX } from "./v4-tree.mjs";
import { validateGenesisV4, genesisHashV4, genesisDomainV4 } from "./v4-genesis.mjs";
import { genesisLeavesV4, nativeSupplyV4, NATIVE_ASSET_ID, NATIVE_TICKER, NATIVE_DECIMALS, formatNativeAmount } from "./v4-native.mjs";
import {
  blockCommitmentV4,
  consensusRootV4,
  consensusAfterV4,
  foldOffenceV4,
  genesisTipV4,
  foldNullifierV4,
} from "./v4-ledger.mjs";
import { ValidatorSetTracker, evidenceId } from "./consensus-types.mjs";
import { fetchJson, resolveLimits, printable } from "./wallet-net.mjs";
import { exportBackupV4, encodeReceivingCardV4 } from "./wallet-v4-keys.mjs";
import {
  ENVELOPE_BYTES,
  NOTE_REJECTIONS_V4,
  tryOpenEnvelope,
  parsePlaintextV4,
  commitmentOf,
} from "./wallet-v4-note.mjs";
import { v4Operations, emptyOps, OPEN_OPERATION_STATES } from "./wallet-v4-ops.mjs";

const HEX32 = /^[0-9a-f]{64}$/;
const isHash = (v) => typeof v === "string" && HEX32.test(v);
const isCount = (v) => Number.isSafeInteger(v) && v >= 0;
const MAX_UNRESOLVED = 256;
const bad = (why) => Error(`The node served an invalid block: ${why}`);

export class WalletV4 {
  /**
   * @param options.genesis   the v4 genesis document
   * @param options.store     an opened store (js/wallet-v4-keys.mjs)
   * @param options.node      base URL of the node that is followed and submitted to
   * @param options.checkNode optional second node; its header at the wallet's height must
   *                          carry the same commitment
   * @param options.checkNodeRequired  true (default): a sync fails when the check node cannot
   *                          be compared; false: an unreachable check node is tolerated
   * @param options.prover / options.verifier  (command, input, {version: 4, imageId});
   *                          default: the local proof host through js/proof-process.mjs
   * @param options.market    the market module; default: ./v4-market.mjs when the genesis
   *                          enables markets
   */
  constructor({
    genesis,
    store,
    node = "http://127.0.0.1:4870",
    checkNode = null,
    checkNodeRequired = true,
    prover,
    verifier,
    market,
    fetchImpl = (...args) => fetch(...args),
    limits = {},
    records = null,
  } = {}) {
    validateGenesisV4(genesis);
    if (!store || store.genesis.chainId !== genesis.chainId) throw Error("A store of this chain is required");
    if (genesis.envelopeBytes !== ENVELOPE_BYTES)
      throw Error("This wallet supports only the ML-KEM-1024 envelope size of 3680 bytes");
    this.statementVersion = 4;
    this.mode = "single";
    this.genesis = genesis;
    this.store = store;
    this.directory = store.directory;
    this.name = store.name;
    this.chainId = genesis.chainId;
    this.genesisHash = genesisHashV4(genesis);
    this.domain = genesisDomainV4(genesis);
    this.imageId = genesis.proofImageId;
    this.owner = store.public.owner;
    this.kemPublic = store.public.kemPublic;
    this.node = node;
    this.checkNode = checkNode;
    this.checkNodeRequired = checkNodeRequired !== false;
    this.proverOption = prover;
    this.verifierOption = verifier;
    this.market = market;
    this.fetchImpl = fetchImpl;
    this.limits = resolveLimits(limits);
    this.restoredRecords = records;
    this.status = "Not synchronized yet";
    this.onPhase = null;
    this.crosscheck = { configured: !!checkNode, required: this.checkNodeRequired, status: checkNode ? "pending" : "off" };
    this.queue = Promise.resolve();
  }

  #setOptions() {
    return {
      chainId: this.chainId,
      genesisHash: this.genesisHash,
      validators: this.genesis.consensus.validators,
      setUpdateDelay: this.genesis.consensus.params.setUpdateDelay,
    };
  }
  async init() {
    if (this.market === undefined) {
      this.market = null;
      if (this.genesis.market.enabled === true) this.market = await import("./v4-market.mjs");
    }
    if (!this.proverOption || !this.verifierOption) {
      const { proofProcess } = await import("./proof-process.mjs");
      this.proverOption ??= (command, input, options) => proofProcess(command, input, options);
      this.verifierOption ??= (command, input, options) => proofProcess(command, input, options);
    }
    this.prover = this.proverOption;
    this.verifier = this.verifierOption;
    this.kemSecret = Uint8Array.from(Buffer.from(this.store.keys.kemSecret, "base64"));
    const stored = this.store.readState();
    if (stored) {
      this.s = stored.chain;
      this.tree = WitnessSet.fromJSON(stored.tree);
      this.notes = stored.notes;
      this.unresolved = stored.unresolved;
      this.rejected = stored.rejected;
      this.ops = { ...emptyOps(), ...stored.ops };
      if (this.tree.size !== this.s.noteCount || this.tree.rootHex() !== this.s.window.at(-1).root)
        throw Error("Wallet state file is inconsistent; restore from a backup and rescan");
      try {
        this.sets = ValidatorSetTracker.fromJSON(this.#setOptions(), this.s.validatorSets);
      } catch {
        throw Error("Wallet state file is inconsistent; restore from a backup and rescan");
      }
    } else {
      const tip = genesisTipV4(this.chainId, this.genesisHash);
      this.s = {
        height: 0,
        tip,
        tipTime: this.genesis.time.genesisTime,
        noteCount: 0,
        nullifierDigest: ZERO32,
        nullifierCount: 0,
        // Consensus state the wallet follows: validator sets by first height, and the
        // accumulator of recorded equivocations (both bound by each header's consensusRoot).
        validatorSets: null,
        offenceDigest: ZERO32,
        offenceCount: 0,
        tapeCursor: 0,
        // Height 0 is the empty tree. The last rootWindow+1 heights are kept.
        window: [{ height: 0, root: EMPTY_ROOT_HEX, commitment: tip, marketRoot: null }],
      };
      this.sets = new ValidatorSetTracker(this.#setOptions());
      this.s.validatorSets = this.sets.toJSON();
      this.tree = new WitnessSet(DEPTH);
      this.notes = [];
      this.unresolved = [];
      this.rejected = {};
      this.ops = { ...emptyOps(), ...(this.restoredRecords ?? {}) };
      this.byLeaf = new Map();
      this.byNullifier = new Map();
      this.#applyGenesisNotes();
    }
    this.restoredRecords = null;
    this.byNullifier = new Map(this.notes.filter((n) => n.spentHeight === null).map((n) => [n.nullifier, n]));
    this.byLeaf = new Map(this.notes.map((n) => [n.leaf, n]));
    // A proof that never left this machine died with the process that was making it: its
    // reservation is dropped. Anything that was sent stays reserved until the chain decides.
    for (const op of this.ops.operations) if (op.state === "proving") op.state = "abandoned";
    this.ops.locks = this.ops.locks.filter((lock) => lock.sent === true);
    this.reconcile();
    this.save();
    return this;
  }

  /**
   * Height 0: the XLH genesis notes (js/v4-native.mjs). Their leaves are computed from the
   * PUBLIC (amount, binding) pairs of the genesis document the wallet already trusts; the
   * wallet recognises its own by trial-decrypting each note's envelope (the opening sealed to
   * its KEM key) and credits a note only if the opening names its owner value and recomputes
   * to the leaf - exactly as for a payment. The root at height 0 is the genesis note root.
   */
  #applyGenesisNotes() {
    const leaves = genesisLeavesV4(this.genesis);
    if (!leaves.length) return;
    const tx = { leaves, envelopes: this.genesis.native.allocation.map((n) => n.envelope) };
    leaves.forEach((leaf, i) => {
      const found = this.recognise(tx, i, new Map()),
        position = this.tree.append(Buffer.from(leaf, "hex"), !!found?.note);
      if (found?.note) this.credit(found.note, leaf, position, 0, "genesis");
    });
    this.s.noteCount = leaves.length;
    this.s.window[0].root = this.tree.rootHex();
  }
  /** Runs `fn` after every earlier wallet action has finished. */
  exclusive(fn) {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => {});
    return run;
  }
  phase(phase, extra = {}) {
    try {
      this.onPhase?.({ phase, ...extra });
    } catch {
      /* A progress listener can never fail an operation. */
    }
  }
  save() {
    this.store.writeState({
      chain: this.s,
      tree: this.tree.toJSON(),
      notes: this.notes,
      unresolved: this.unresolved,
      rejected: this.rejected,
      ops: this.ops,
    });
  }

  // ---- node access ---------------------------------------------------------------------------
  async get(route, { what, base = this.node, maxBytes = this.limits.maxStateBytes, timeoutMs = this.limits.timeoutMs } = {}) {
    const r = await fetchJson(this.fetchImpl, base + route, { timeoutMs, maxBytes, what });
    if (!r.ok) {
      // 410: the node is honest about not holding what was asked for (it started from a
      // snapshot, or it pruned). The wallet's own state is untouched; it needs another node.
      if (r.status === 410 && r.data && typeof r.data === "object") {
        const first = Number.isSafeInteger(r.data.firstHeight) ? r.data.firstHeight : null,
          error = Error(
            `${what}: this node does not hold the history this wallet needs` +
              (first !== null ? ` (it holds blocks from height ${first}; the wallet needs them from height ${this.s.height + 1})` : "") +
              `. ${printable(r.data.error)}. Nothing was changed. Connect the wallet to a node that keeps the full history; once it is synchronised past block ${first !== null ? first - 1 : "that point"} it can use this node again`,
          );
        error.code = "HISTORY_UNAVAILABLE";
        error.firstHeight = first;
        throw error;
      }
      throw Error(`${what}: the node answered with status ${Number(r.status) || 0}`);
    }
    return r.data;
  }

  // ---- synchronisation -----------------------------------------------------------------------
  /**
   * Follows the node in bounded batches. Each batch overlaps the wallet's tip by one header,
   * so a node that serves a different history is detected before anything is applied.
   * State is written after every batch; an interrupted sync resumes where it stopped.
   */
  async sync() {
    const batch = Math.min(this.limits.syncBatch, 64);
    for (let round = 0; ; round++) {
      if (round >= this.limits.maxSyncRounds) throw Error("Synchronization did not finish within the round limit");
      const known = this.s.height,
        headers = await this.get(`/headers?from=${Math.max(known, 1)}&limit=${known >= 1 ? batch + 1 : batch}`, {
          what: "Block headers",
        });
      if (!Array.isArray(headers) || headers.length > batch + 1) throw bad("malformed header page");
      let fresh = headers;
      if (known >= 1) {
        if (!headers.length || headers[0]?.height !== known || headers[0]?.commitment !== this.s.tip)
          throw Error(
            "The node does not serve the chain this wallet verified (history conflict). Nothing was changed",
          );
        fresh = headers.slice(1);
      }
      if (!fresh.length) break;
      const effects = await this.get(`/effects?from=${known + 1}&limit=${fresh.length}`, {
        what: "Block effects",
        maxBytes: this.limits.maxBlocksBytes,
        timeoutMs: this.limits.blocksTimeoutMs,
      });
      if (!Array.isArray(effects) || effects.length > fresh.length) throw bad("malformed effects page");
      const count = Math.min(fresh.length, effects.length);
      if (count === 0) throw bad("headers without block effects");
      const tape = await this.pullTape(known + count);
      for (let i = 0; i < count; i++) this.applyBlock(fresh[i], effects[i], tape);
      this.reconcile();
      this.save();
    }
    await this.resolvePoolOutputs();
    await this.crossCheck();
    this.reconcile();
    this.save();
    this.status = "Ready";
    return { height: this.s.height };
  }

  /**
   * Public pool settlements up to `upTo`, by output commitment. The tape is unauthenticated;
   * an entry is only ever used as a CANDIDATE (asset, amount) that must recompute to a leaf
   * under the signed note root.
   */
  async pullTape(upTo) {
    const found = new Map();
    if (!this.market) return found;
    for (let round = 0; round < 256; round++) {
      const page = await this.get(`/tape?after=${this.s.tapeCursor}&limit=512`, { what: "Public trade tape" });
      const trades = page?.trades;
      if (!Array.isArray(trades) || trades.length > 512) throw Error("Public trade tape: malformed page");
      let stop = false;
      for (const entry of trades) {
        if (!entry || !Number.isSafeInteger(entry.height)) throw Error("Public trade tape: malformed entry");
        if (entry.height > upTo) {
          stop = true;
          break;
        }
        this.s.tapeCursor++;
        const candidate = tapeCandidate(entry);
        if (candidate) found.set(candidate.commitment, candidate);
      }
      if (stop || page.more !== true || trades.length === 0) break;
    }
    return found;
  }

  /** Verifies one block against the wallet's state and applies it. Throws before any change. */
  applyBlock(header, effects, tape) {
    const s = this.s;
    if (
      !header ||
      typeof header !== "object" ||
      header.version !== 4 ||
      header.chain !== this.chainId ||
      header.genesis !== this.genesisHash ||
      !Number.isSafeInteger(header.time) ||
      ![
        header.previous,
        header.transactionsRoot,
        header.noteRoot,
        header.nullifierDigest,
        header.marketRoot,
        header.registryRoot,
        header.validatorSetHash,
        header.consensusRoot,
        header.commitment,
      ].every(isHash) ||
      ![header.transactionCount, header.noteCount, header.nullifierCount].every(isCount) ||
      !Array.isArray(header.evidence) ||
      header.evidence.length > 16 ||
      (header.setUpdate !== null && (typeof header.setUpdate !== "object" || Array.isArray(header.setUpdate)))
    )
      throw bad("malformed header");
    if (header.height !== s.height + 1) throw bad("unexpected height");
    if (header.previous !== s.tip) throw bad("does not extend the verified chain");
    if (header.time <= s.tipTime) throw bad("time does not move forward");
    // The commit certificate, against the validator set in force at THIS height.
    try {
      if (blockCommitmentV4(header) !== header.commitment) throw Error();
      this.sets.verifyCertificate(header.certificate, { height: header.height, blockId: header.commitment });
    } catch {
      throw bad("validator signature does not verify");
    }
    if (header.validatorSetHash !== this.sets.at(header.height).binding.setHash)
      throw bad("validator signature does not verify");
    // The evidence and set update served with the header are the certified ones only if
    // the consensus root recomputes from them and from the wallet's own view of the sets.
    let nextSet = null,
      offenceDigest = Buffer.from(s.offenceDigest ?? ZERO32, "hex");
    try {
      if (header.setUpdate !== null) nextSet = this.sets.check(header.setUpdate, header.height);
      for (const item of header.evidence) offenceDigest = foldOffenceV4(offenceDigest, evidenceId(item));
      const expected = consensusRootV4(
        header.evidence,
        header.setUpdate,
        consensusAfterV4(
          this.sets,
          header.height,
          header.setUpdate,
          nextSet,
          offenceDigest,
          (s.offenceCount ?? 0) + header.evidence.length,
        ),
      );
      if (expected !== header.consensusRoot) throw Error();
    } catch {
      throw bad("validator-set update or evidence does not match the certified header");
    }
    if (
      !effects ||
      effects.height !== header.height ||
      effects.commitment !== header.commitment ||
      !Array.isArray(effects.transactions) ||
      effects.transactions.length !== header.transactionCount ||
      effects.transactions.length > this.genesis.limits.maxTransactionsPerBlock
    )
      throw bad("effects do not belong to the signed header");
    const leaves = [],
      nullifiers = [];
    for (const tx of effects.transactions) {
      if (
        !tx ||
        !Array.isArray(tx.leaves) ||
        ![2, 3, 4].includes(tx.leaves.length) ||
        !tx.leaves.every(isHash) ||
        !Array.isArray(tx.envelopes) ||
        tx.envelopes.length !== tx.leaves.length ||
        !Array.isArray(tx.nullifiers) ||
        tx.nullifiers.length !== (tx.leaves.length === 4 ? 4 : 2) ||
        !tx.nullifiers.every(isHash)
      )
        throw bad("malformed transaction effects");
      leaves.push(...tx.leaves);
      nullifiers.push(...tx.nullifiers);
    }
    if (header.noteCount !== s.noteCount + leaves.length) throw bad("note count does not match the leaves served");
    if (header.nullifierCount !== s.nullifierCount + nullifiers.length)
      throw bad("nullifier count does not match the nullifiers served");
    // Recompute both signed accumulators on copies before the wallet's own state is touched.
    const frontier = this.tree.frontier.clone();
    for (const leaf of leaves) frontier.append(Buffer.from(leaf, "hex"));
    if (frontier.rootHex() !== header.noteRoot) throw bad("note root does not match the leaves served");
    let digest = Buffer.from(s.nullifierDigest, "hex");
    for (const n of nullifiers) digest = foldNullifierV4(digest, Buffer.from(n, "hex"));
    if (digest.toString("hex") !== header.nullifierDigest) throw bad("nullifier digest does not match the nullifiers served");

    // ---- verified: apply ----
    for (const tx of effects.transactions) {
      tx.leaves.forEach((leaf, i) => {
        const found = this.recognise(tx, i, tape),
          position = this.tree.append(Buffer.from(leaf, "hex"), !!found);
        if (found?.note) this.credit(found.note, leaf, position, header.height, found.source);
        else if (found?.hint) {
          this.unresolved.push({ leaf, position, height: header.height, hint: found.hint });
          while (this.unresolved.length > MAX_UNRESOLVED) this.tree.forget(this.unresolved.shift().position);
        }
      });
      for (const n of tx.nullifiers) {
        const note = this.byNullifier.get(n);
        if (!note) continue;
        note.spentHeight = header.height;
        this.byNullifier.delete(n);
        this.tree.forget(note.position);
      }
      this.matchTransaction(tx, header.height);
    }
    if (this.tree.rootHex() !== header.noteRoot) throw Error("Wallet tree diverged from a verified block");
    s.height = header.height;
    s.tip = header.commitment;
    s.tipTime = header.time;
    if (nextSet) this.sets.apply(header.setUpdate, header.height);
    s.validatorSets = this.sets.toJSON();
    s.offenceDigest = offenceDigest.toString("hex");
    s.offenceCount = (s.offenceCount ?? 0) + header.evidence.length;
    s.noteCount = header.noteCount;
    s.nullifierCount = header.nullifierCount;
    s.nullifierDigest = header.nullifierDigest;
    s.window.push({
      height: header.height,
      root: header.noteRoot,
      commitment: header.commitment,
      marketRoot: header.marketRoot,
    });
    while (s.window.length > this.genesis.rootWindow + 1) s.window.shift();
  }

  /**
   * Trial-decrypts the envelope of leaf `i` of a transaction. Returns {note, source} for a
   * note this wallet owns and can spend, {hint} for a pool output whose settlement is not
   * known yet, or null. Strict: a decrypted note is credited only if it names this wallet's
   * owner value AND its commitment recomputes to the public leaf.
   */
  recognise(tx, i, tape) {
    const plaintext = tryOpenEnvelope(tx.envelopes[i], this.kemSecret, this.chainId);
    if (!plaintext) return null;
    const leaf = tx.leaves[i],
      parsed = parsePlaintextV4(plaintext),
      refuse = (reason) => {
        this.rejected[reason] = (this.rejected[reason] ?? 0) + 1;
        return null;
      };
    if (parsed.reason) return refuse(parsed.reason);
    if (parsed.dummy) return null;
    if (this.byLeaf.has(leaf)) return null;
    if (parsed.note) {
      if (parsed.note.owner !== this.owner) return refuse("owner");
      if (commitmentOf(this.chainId, parsed.note) !== leaf) return refuse("commitment");
      return { note: parsed.note, source: "note" };
    }
    // Pool-output hint: only meaningful for the ledger-created third leaf.
    if (i !== 2 || tx.leaves.length !== 3) return refuse("slot");
    if (parsed.pool.owner !== this.owner) return refuse("owner");
    const candidate = tape.get(leaf);
    if (!candidate) return { hint: parsed.pool };
    const note = poolNote(this.chainId, parsed.pool, candidate, leaf);
    return note ? { note, source: "pool" } : refuse("commitment");
  }
  credit(note, leaf, position, height, source) {
    const record = {
      ...note,
      leaf,
      position,
      height,
      spentHeight: null,
      source,
      nullifier: noteNullifier(this.store.keys.nk, this.chainId, leaf).toString("hex"),
    };
    this.notes.push(record);
    this.byLeaf.set(leaf, record);
    this.byNullifier.set(record.nullifier, record);
  }
  /** Pool outputs seen before their settlement entry was available: retry from the tape. */
  async resolvePoolOutputs() {
    if (!this.unresolved.length) return;
    const wanted = new Set(this.unresolved.map((u) => u.leaf)),
      found = new Map();
    for (let after = 0, round = 0; round < 256 && found.size < wanted.size; round++) {
      const page = await this.get(`/tape?after=${after}&limit=512`, { what: "Public trade tape" });
      if (!Array.isArray(page?.trades) || page.trades.length === 0) break;
      for (const entry of page.trades) {
        const candidate = tapeCandidate(entry);
        if (candidate && wanted.has(candidate.commitment)) found.set(candidate.commitment, candidate);
      }
      after += page.trades.length;
      if (page.more !== true) break;
    }
    this.unresolved = this.unresolved.filter((u) => {
      const candidate = found.get(u.leaf);
      if (!candidate) return true;
      const note = poolNote(this.chainId, u.hint, candidate, u.leaf);
      if (note) this.credit(note, u.leaf, u.position, u.height, "pool");
      else {
        this.rejected.commitment = (this.rejected.commitment ?? 0) + 1;
        this.tree.forget(u.position);
      }
      return false;
    });
  }

  /** Compares the wallet's verified tip with a second node (equivocation check). */
  async crossCheck() {
    if (!this.checkNode) return;
    const height = this.s.height;
    if (height === 0) return void (this.crosscheck.status = "nothing to compare yet");
    // On a peer-to-peer network the second node receives a new block a moment after the first
    // one: "not there yet" is retried for a short, bounded time before it is reported.
    const deadline = Date.now() + (this.limits.crossCheckWaitMs ?? 8000);
    let headers, other;
    for (;;) {
      try {
        headers = await this.get(`/headers?from=${height}&limit=1`, { what: "Check node", base: this.checkNode });
      } catch (error) {
        // A node that says it does not hold that height (snapshot start) is not an equivocation
        // check: it is reported like an unreachable node.
        this.crosscheck.status = "unreachable";
        if (this.checkNodeRequired) throw Error("The second node could not be reached; refusing to rely on one node alone");
        return;
      }
      other = Array.isArray(headers) ? headers[0] : null;
      if (other || Date.now() >= deadline) break;
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
    if (!other) {
      this.crosscheck.status = "behind";
      if (this.checkNodeRequired)
        throw Error("The second node has not reached the wallet's height; synchronize again shortly");
      return;
    }
    if (other.height !== height || other.commitment !== this.s.tip) {
      this.crosscheck.status = "CONFLICT";
      throw Error(
        "The two nodes disagree about the block at the wallet's height. The validator may have signed two histories; do not transact",
      );
    }
    this.crosscheck.status = "agrees";
    this.crosscheck.height = height;
  }

  // ---- reads ---------------------------------------------------------------------------------
  /** Roots the ledger still accepts as anchors, as far as this wallet has verified. */
  acceptedRoots() {
    return new Set(this.s.window.map((w) => w.root));
  }
  lockedNullifiers() {
    return new Set(this.ops.locks.map((lock) => lock.nullifier));
  }
  /** Unspent, unreserved notes of one asset, oldest first. */
  spendable(asset) {
    const locked = this.lockedNullifiers();
    return this.notes.filter((n) => n.spentHeight === null && n.asset === asset && !locked.has(n.nullifier));
  }
  balances() {
    const locked = this.lockedNullifiers(),
      byAsset = new Map();
    for (const n of this.notes) {
      if (n.spentHeight !== null) continue;
      const b = byAsset.get(n.asset) ?? { total: 0n, reserved: 0n, notes: 0 };
      b.total += BigInt(n.amount);
      if (locked.has(n.nullifier)) b.reserved += BigInt(n.amount);
      b.notes++;
      byAsset.set(n.asset, b);
    }
    return [...byAsset.entries()].map(([asset, b]) => ({
      asset,
      label: this.ops.labels[asset] ?? (asset === NATIVE_ASSET_ID ? NATIVE_TICKER : null),
      ...(asset === NATIVE_ASSET_ID
        ? { native: true, ticker: NATIVE_TICKER, decimals: NATIVE_DECIMALS, display: formatNativeAmount(b.total - b.reserved) }
        : {}),
      amount: b.total.toString(10),
      reserved: b.reserved.toString(10),
      available: (b.total - b.reserved).toString(10),
      notes: b.notes,
    }));
  }
  receivingCard() {
    const card = this.store.card();
    return { card, text: encodeReceivingCardV4(card) };
  }
  /** Everything the page shows. Public values and this wallet's own balances; no secret. */
  view() {
    return {
      statementVersion: 4,
      mode: "single",
      name: this.name,
      chainId: this.chainId,
      height: this.s.height,
      tip: this.s.tip,
      tipTime: this.s.tipTime,
      status: this.status,
      keyProtection: this.store.encrypted ? "passphrase (scrypt, AES-256-GCM)" : "DEVELOPMENT ONLY: keys are stored unencrypted",
      owner: this.owner,
      balances: this.balances(),
      unspentNotes: this.byNullifier.size,
      pendingPoolOutputs: this.unresolved.length,
      rejectedNotes: Object.entries(this.rejected).map(([reason, count]) => ({
        reason: NOTE_REJECTIONS_V4[reason] ?? reason,
        count,
      })),
      crosscheck: { ...this.crosscheck },
      protocol: {
        rootWindow: this.genesis.rootWindow,
        expiryMax: this.genesis.expiryMax,
        marketEnabled: !!this.market,
        maxIntentTtl: this.genesis.market.maxIntentTtl,
        launchFee: { ...this.genesis.market.launchFee },
        proofImageId: this.imageId,
      },
      // The native coin (XLH): asset id, ticker, 8 decimals, constant total supply.
      native: nativeSupplyV4(this.genesis),
      labels: { ...this.ops.labels },
      contacts: Object.keys(this.ops.contacts),
      requests: this.ops.requests.map(({ requestId, asset, amount, validUntilHeight, status }) => ({
        requestId,
        asset,
        amount,
        validUntilHeight,
        status,
      })),
      exchanges: this.exchangeList(),
      trades: this.ops.trades.map((t) => this.tradeSummary(t)),
      launches: this.ops.launches.map(({ id, poolId, tokenAsset, paramsHash, params, state, height }) => ({
        id,
        poolId,
        tokenAsset,
        paramsHash,
        name: params.name,
        ticker: params.ticker,
        state,
        ...(height ? { height } : {}),
      })),
      operations: this.ops.operations.slice(-12).map(({ id, action, state, expires, height, reason }) => ({
        id,
        action,
        state,
        expires,
        ...(height ? { height } : {}),
        ...(reason ? { reason: printable(reason) } : {}),
      })),
    };
  }

  // ---- backup --------------------------------------------------------------------------------
  /** Private records that cannot be rebuilt from the chain (no notes, no in-flight proofs). */
  backupRecords() {
    return {
      labels: this.ops.labels,
      contacts: this.ops.contacts,
      issuances: this.ops.issuances,
      requests: this.ops.requests,
      launches: this.ops.launches,
    };
  }
  /** Encrypted backup bytes (scrypt + AES-256-GCM). */
  exportBackup(passphrase, options = {}) {
    return exportBackupV4(this.store, this.backupRecords(), passphrase, options);
  }
}

function tapeCandidate(entry) {
  const o = entry?.output;
  if (entry?.kind !== "pool-trade" || !o || !isHash(o.commitment) || !isHash(o.asset) || typeof o.amount !== "string")
    return null;
  try {
    if (parseAmount(o.amount) <= 0n) return null;
  } catch {
    return null;
  }
  return { commitment: o.commitment, asset: o.asset, amount: o.amount };
}
/** The ledger-created note for a hint, if (asset, amount) from the tape recompute to `leaf`. */
function poolNote(chainId, hint, candidate, leaf) {
  const binding = noteBinding(chainId, hint.owner, hint.salt);
  if (noteLeaf(candidate.asset, BigInt(candidate.amount), binding).toString("hex") !== leaf) return null;
  return { asset: candidate.asset, amount: candidate.amount, owner: hint.owner, salt: hint.salt };
}

Object.assign(WalletV4.prototype, v4Operations);
export { OPEN_OPERATION_STATES };
