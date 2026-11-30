// The v5 wallet core: one implementation for the web wallet (inside a Web Worker) and for the
// downloadable Node wallet. Storage, randomness, HTTP and the prover are injected; this file
// imports nothing platform-specific.
//
// Trust: the node is trusted for availability only. Every block applied must carry a commit
// certificate of the genesis validator set over a header commitment the wallet recomputes,
// extend the verified chain, and have a note root / nullifier accumulator the wallet
// reproduces from the leaves and nullifiers it was served (chain.mjs). A decrypted note is
// credited only if its commitment recomputes to the leaf under that signed root. "Included"
// means: seen in a block this wallet verified - never a node's HTTP answer.
import {
  KIND, ZERO32, MAX_AMOUNT, NATIVE_ASSET_ID, encodeWitness, decodeJournal, envelopeHash, transactionId,
  noteBinding, noteLeaf, noteNullifier, merkleRoot, assetId, issuanceCap, randomDigest, isCanonicalDigest, parseAmount,
} from "../v5-codec.mjs";
import { WitnessSet } from "./tree.mjs";
import { readGenesis, blockCommitment, verifyCertificate, foldNullifier, genesisLeaves, quietConsensusRoot, BLOCK_VERSION } from "./chain.mjs";
import { tryOpenEnvelope } from "./envelope.mjs";
import {
  parsePlaintext, commitmentOf, dummyInput, makeOutput, freshSalt, encodePoolHint, makeCard, encodeCard, decodeCard,
  validateCard, encodePaymentRequest, decodePaymentRequest, REQUEST_TYPE, NOTE_REJECTIONS, INTENT_TYPE, validateIntent,
  intentKind, intentBinding, exchangeId, legs, encodeMessage, decodeMessage, TERM_FIELDS,
} from "./note.mjs";
import { sealEnvelope } from "./envelope.mjs";
import { launchIds, validateLaunchParams, paramsToJson, readPool, quotePool, poolIdOf } from "./market.mjs";
import { sealState, openState } from "./vault.mjs";
import { formatUnits, XLH_DECIMALS, XLH_TICKER } from "./amount.mjs";
import { printable } from "./net.mjs";
import { bytesToHex, isHex } from "./bytes.mjs";

export const OP_PHASES = Object.freeze(["preparing", "proving", "submitting", "submitted", "included"]);
export const POLL_FIRST_MS = 100;
/** Wait before poll number `i` (0-based): 100, 200, 400, 800 ms, then `max`. */
export const pollDelay = (i, max = 1000) => Math.min(max, POLL_FIRST_MS * 2 ** Math.min(i, 20));
export const OPEN_STATES = Object.freeze(["preparing", "proving", "submitting", "submitted"]);
export const DEFAULT_SLIPPAGE_BPS = 50, MAX_SLIPPAGE_BPS = 2000, DEFAULT_POOL_TTL = 8, DEFAULT_EXPIRY = 64, DEFAULT_EXCHANGE_EXPIRY = 32;
export const DISCLOSURES = Object.freeze({
  common: "Visible to everyone: two spent-note markers, two new note commitments, two encrypted notes, the tree root used, an expiry height and the time it is sent.",
  pay: "The recipient learns the asset and amount received. Nobody else learns who paid whom or how much.",
  pool: "A trade publishes the pool, the direction, the exact amount paid in, the minimum accepted output and, at settlement, the exact output amount. It never publishes an address or account.",
  launch: "A launch publishes the token's name, ticker, decimals, description, image hash and curve settings, permanently. It does not publish who launched it.",
  exchangePrivate: "A private exchange publishes neither the assets nor the amounts; that an exchange happened is visible.",
  exchangePublic: "A public exchange publishes both assets and both amounts. It never publishes an address or account.",
});
const FAILURES = [
  ["slippage", /E_SLIPPAGE/], ["expired", /E_EXPIRED|E_WINDOW|expired or expiry|intent window/i], ["overflow", /E_OVERFLOW|E_OUTPUT_RANGE/],
  ["asset", /E_ASSET/], ["amount", /E_AMOUNT|E_DUST/], ["supply", /E_SUPPLY/], ["unknown-pool", /E_POOL/], ["stale-root", /stale root/i], ["spent", /already spent/i],
];
const category = (text) => (FAILURES.find(([, re]) => re.test(text)) ?? ["rejected"])[0];
const opError = (message, extra = {}) => Object.assign(Error(message), extra);
const big = (v) => BigInt(v);

const clone = (v) => JSON.parse(JSON.stringify(v));
const OP_RANK = { included: 3, failed: 2, abandoned: 0 };
const MERGE_KEY = { operations: "id", locks: "nullifier", issuances: "asset", requests: "requestId", exchanges: "id", trades: "id", launches: "id", accounts: "index", unresolved: "leaf" };
/**
 * Three-way merge of the wallet's own records when another open page of the same wallet saved in
 * between: per entry, this page's change since `base` wins, otherwise what the other page stored.
 * Of two versions of one operation the one further along wins.
 */
export function mergeRecords(base, ours, theirs) {
  const out = {};
  for (const field of new Set([...Object.keys(ours), ...Object.keys(theirs)])) {
    const id = MERGE_KEY[field],
      index = (v) => new Map(id ? (v?.[field] ?? []).map((x) => [x[id], x]) : Object.entries(v?.[field] ?? {})),
      b = index(base), o = index(ours), t = index(theirs), kept = [];
    if (!id && [ours[field], theirs[field]].some((v) => v !== undefined && (v === null || typeof v !== "object" || Array.isArray(v)))) {
      out[field] = ours[field] ?? theirs[field];
      continue;
    }
    for (const k of new Set([...t.keys(), ...o.keys()])) {
      const x = o.get(k), y = t.get(k), was = JSON.stringify(b.get(k)),
        changed = JSON.stringify(x) !== was;
      let v = changed ? x : y;
      if (field === "operations" && x && y && changed && JSON.stringify(y) !== was) v = (OP_RANK[y.state] ?? 1) > (OP_RANK[x.state] ?? 1) ? y : x;
      if (v !== undefined) kept.push([k, v]);
    }
    out[field] = id ? kept.map(([, v]) => v) : Object.fromEntries(kept);
  }
  out.operations?.sort((x, y) => (x.createdAt ?? 0) - (y.createdAt ?? 0));
  out.accounts?.sort((x, y) => x.index - y.index);
  const done = new Set((out.operations ?? []).filter((op) => !OPEN_STATES.includes(op.state)).map((op) => op.id));
  if (out.locks) out.locks = out.locks.filter((l) => !done.has(l.op));
  return out;
}

export class WalletCore {
  /**
   * @param genesis   v5 genesis document (the wallet trusts its validator set)
   * @param keys      keys.mjs deriveKeys() result (secrets; stays in this object)
   * @param storage   { get(key), put(key, value) } async, JSON values
   * @param random    (n) -> Uint8Array(n), platform CSPRNG
   * @param http      net.mjs makeHttp() result
   * @param prover    prover.mjs createProverAdapter() result
   * @param nodeUrl   base URL of the node followed and submitted to
   * @param sleep     (ms) -> Promise, for bounded waits (injected so tests need not wait)
   */
  constructor({ genesis, keys, storage, random, http, prover, nodeUrl, name = "", sleep = (ms) => new Promise((r) => setTimeout(r, ms)), syncBatch = 16, records = null }) {
    this.g = readGenesis(genesis);
    this.genesis = genesis;
    Object.assign(this, { keys, storage, random, http, prover, nodeUrl: String(nodeUrl || "").replace(/\/+$/, ""), name, sleep, syncBatch: Math.min(64, syncBatch) });
    this.chainId = this.g.chainId;
    this.domain = this.g.domain;
    this.owner = keys.owner;
    this.walletId = keys.walletId;
    this.restoredRecords = records;
    this.writer = bytesToHex(random(8));
    this.base = null;
    this.queue = Promise.resolve();
    this.onPhase = null;
    this.onChange = null;
    this.status = "Not synchronised yet";
  }
  static async open(options) {
    const w = new WalletCore(options);
    await w.init();
    return w;
  }
  async init() {
    const stored = await this.storage.get("state");
    if (stored) {
      const st = await openState(this.keys.storageKey, this.walletId, stored);
      if (st.chainId !== this.chainId) throw Error("This wallet state belongs to another chain");
      this.s = st.chain;
      this.tree = WitnessSet.fromJSON(st.tree);
      this.notes = st.notes;
      this.rejected = st.rejected;
      this.ops = st.ops;
      this.base = clone(st.ops);
      this.revision = st.revision ?? 0;
      if (this.tree.size !== this.s.noteCount || this.tree.rootHex() !== this.s.window.at(-1).root) throw Error("Wallet state is inconsistent; restore from the phrase to rescan");
    } else {
      this.revision = 0;
      this.s = { height: 0, tip: this.g.tip, tipTime: this.g.genesisTime, noteCount: 0, nullifierDigest: ZERO32, nullifierCount: 0, window: [{ height: 0, root: null }] };
      this.tree = new WitnessSet();
      this.notes = [];
      this.rejected = {};
      this.ops = { operations: [], locks: [], labels: {}, contacts: {}, issuances: [], requests: [], exchanges: [], trades: [], launches: [], sites: {}, ...(this.restoredRecords ?? {}) };
      this.#index();
      this.#applyGenesis();
    }
    this.restoredRecords = null;
    this.#index();
    // A proof that never left this wallet died with the context that made it.
    for (const op of this.ops.operations)
      if (op.state === "preparing" || op.state === "proving") {
        op.state = "abandoned";
        op.reason = "Interrupted before it was sent; nothing was published";
        this.ops.locks = this.ops.locks.filter((l) => l.op !== op.id);
      } else if (op.state === "submitting") {
        // It may or may not have reached the node: keep the inputs reserved until the chain decides.
        op.state = "submitted";
        op.uncertain = true;
      }
    await this.save();
    return this;
  }
  #index() {
    this.byLeaf = new Map(this.notes.map((n) => [n.leaf, n]));
    this.byNullifier = new Map(this.notes.filter((n) => n.spentHeight === null && n.nullifier).map((n) => [n.nullifier, n]));
  }
  #applyGenesis() {
    const entries = genesisLeaves(this.genesis);
    entries.forEach((e, i) => {
      const found = this.recognise({ leaves: entries.map((x) => x.leaf), envelopes: entries.map((x) => x.envelope), output: null }, i),
        position = this.tree.append(e.leaf, !!found?.note && !this.keys.watchOnly);
      if (found?.note) this.credit(found.note, e.leaf, position, 0, "genesis");
    });
    this.s.noteCount = entries.length;
    this.s.window[0].root = this.tree.rootHex();
  }
  exclusive(fn) {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => {});
    return run;
  }
  phase(op, phase, extra = {}) {
    op.state = phase;
    op.timeline.push({ phase, atMs: Date.now() - op.createdAt });
    Object.assign(op, extra);
    try {
      this.onPhase?.({ id: op.id, action: op.action, phase, ...extra });
    } catch {
      /* listeners never fail an operation */
    }
  }
  /** Takes in records another page of this wallet stored since this page last saved. */
  async #mergeStored() {
    const stored = await this.storage.get("state");
    if (!stored || !this.base) return;
    const st = await openState(this.keys.storageKey, this.walletId, stored).catch(() => null);
    if (!st || st.chainId !== this.chainId || st.writer === this.writer) return;
    // In place: running operations hold references to their own records.
    const merged = mergeRecords(this.base, clone(this.ops), st.ops),
      live = new Map(this.ops.operations.map((op) => [op.id, op]));
    merged.operations = merged.operations.map((op) => (live.has(op.id) ? Object.assign(live.get(op.id), op) : op));
    Object.assign(this.ops, merged);
    this.revision = Math.max(this.revision, st.revision ?? 0);
  }
  async save() {
    await this.#mergeStored();
    this.revision++;
    this.base = clone(this.ops);
    const sealed = await sealState(this.keys.storageKey, this.walletId, { chainId: this.chainId, writer: this.writer, revision: this.revision, chain: this.s, tree: this.tree.toJSON(), notes: this.notes, rejected: this.rejected, ops: this.ops }, this.random);
    await this.storage.put("state", sealed);
    try {
      this.onChange?.();
    } catch {
      /* ignore */
    }
  }

  // ---- node ----------------------------------------------------------------------------
  async get(route, what, opts) {
    const r = await this.http.get(this.nodeUrl + route, opts);
    if (r.status === 410) throw Error(`${what}: this node does not keep the history this wallet needs; use a node with full history`);
    if (!r.ok) throw Error(`${what}: the node answered with status ${Number(r.status) || 0}`);
    return r.data;
  }

  // ---- synchronisation -----------------------------------------------------------------
  async sync() {
    const batch = this.syncBatch;
    for (let round = 0; round < 100000; round++) {
      const known = this.s.height,
        headers = await this.get(`/headers?from=${Math.max(known, 1)}&limit=${known >= 1 ? batch + 1 : batch}`, "Block headers");
      if (!Array.isArray(headers) || headers.length > batch + 1) throw Error("The node served a malformed header page");
      let fresh = headers;
      if (known >= 1) {
        if (!headers.length || headers[0]?.height !== known || headers[0]?.commitment !== this.s.tip)
          throw Error("The node does not serve the chain this wallet verified (history conflict). Nothing was changed");
        fresh = headers.slice(1);
      }
      if (!fresh.length) break;
      const effects = await this.get(`/effects?from=${known + 1}&limit=${fresh.length}`, "Block effects", { maxBytes: this.http.limits?.maxBlocksBytes });
      if (!Array.isArray(effects) || effects.length === 0 || effects.length > fresh.length) throw Error("The node served malformed block effects");
      this.tape = await this.pullTape(known + effects.length);
      for (let i = 0; i < effects.length; i++) this.applyBlock(fresh[i], effects[i]);
      this.reconcile();
      await this.save();
    }
    this.reconcile();
    await this.resolvePoolOutputs();
    // Names of tokens received from pools (public pool data; a missing name is only cosmetic).
    for (const poolId of new Set(this.unlabelled ?? []))
      try {
        const p = await this.pool(poolId);
        this.ops.labels[p.tokenDigest] ??= { ticker: p.ticker, decimals: p.decimals };
      } catch {
        /* shown by id until the next sync */
      }
    this.unlabelled = [];
    this.status = "Ready";
    await this.save();
    return { height: this.s.height };
  }

  /** Verifies one block against the wallet's state and applies it. Throws before any change. */
  applyBlock(h, effects) {
    const s = this.s,
      bad = (why) => {
        throw Error(`The node served an invalid block: ${why}`);
      },
      hash = (v) => isHex(v);
    if (!h || typeof h !== "object" || h.version !== BLOCK_VERSION || h.chain !== this.chainId || h.genesis !== this.g.genesisHash || !Number.isSafeInteger(h.time) ||
      ![h.previous, h.transactionsRoot, h.noteRoot, h.nullifierDigest, h.marketRoot, h.registryRoot, h.validatorSetHash, h.consensusRoot, h.commitment].every(hash) ||
      ![h.transactionCount, h.noteCount, h.nullifierCount].every((n) => Number.isSafeInteger(n) && n >= 0))
      bad("malformed header");
    if (h.height !== s.height + 1) bad("unexpected height");
    if (h.previous !== s.tip) bad("does not extend the verified chain");
    if (h.time <= s.tipTime) bad("time does not move forward");
    if ((h.setUpdate !== undefined && h.setUpdate !== null) || (Array.isArray(h.evidence) && h.evidence.length))
      throw Error("This block changes the validator set or records validator evidence; this wallet version follows the genesis validator set only. Nothing was changed");
    if (blockCommitment(h) !== h.commitment || h.validatorSetHash !== this.g.set.setHash) bad("validator signature does not verify");
    if (h.consensusRoot !== quietConsensusRoot(this.g.set.setHash)) bad("consensus root does not match the genesis validator set");
    try {
      verifyCertificate(this.g.set, this.chainId, this.g.genesisHash, h.certificate, { height: h.height, blockId: h.commitment });
    } catch {
      bad("validator signature does not verify");
    }
    if (!effects || effects.height !== h.height || effects.commitment !== h.commitment || !Array.isArray(effects.transactions) ||
      effects.transactions.length !== h.transactionCount || effects.transactions.length > this.g.maxTransactions)
      bad("effects do not belong to the signed header");
    const leaves = [],
      nullifiers = [];
    for (const tx of effects.transactions) {
      const n = tx?.leaves?.length;
      if (!tx || ![2, 3, 4].includes(n) || !tx.leaves.every(hash) || !Array.isArray(tx.envelopes) || tx.envelopes.length !== n ||
        !Array.isArray(tx.nullifiers) || tx.nullifiers.length !== (n === 4 ? 4 : 2) || !tx.nullifiers.every(hash))
        bad("malformed transaction effects");
      leaves.push(...tx.leaves);
      nullifiers.push(...tx.nullifiers);
    }
    if (h.noteCount !== s.noteCount + leaves.length) bad("note count does not match the leaves served");
    if (h.nullifierCount !== s.nullifierCount + nullifiers.length) bad("nullifier count does not match the nullifiers served");
    const frontier = this.tree.frontier.clone();
    for (const leaf of leaves) frontier.append(leaf);
    if (frontier.rootHex() !== h.noteRoot) bad("note root does not match the leaves served");
    let digest = s.nullifierDigest;
    for (const n of nullifiers) digest = foldNullifier(digest, n);
    if (digest !== h.nullifierDigest) bad("nullifier digest does not match the nullifiers served");
    // ---- verified: apply ----
    for (const tx of effects.transactions) {
      // A transaction that spends this wallet's notes is its own: what it returns here is change, not a receipt.
      const own = tx.nullifiers.some((n) => this.byNullifier.has(n));
      tx.leaves.forEach((leaf, i) => {
        const found = this.recognise(tx, i),
          position = this.tree.append(leaf, !!(found?.note || found?.hint) && !this.keys.watchOnly);
        if (found?.note) this.credit(found.note, leaf, position, h.height, found.source, { own, time: h.time });
        else if (found?.hint) {
          this.ops.unresolved = [...(this.ops.unresolved ?? []), { leaf, position, height: h.height, hint: found.hint }];
          while (this.ops.unresolved.length > 256) this.tree.forget(this.ops.unresolved.shift().position);
        }
      });
      for (const n of tx.nullifiers) {
        const note = this.byNullifier.get(n);
        if (!note) continue;
        note.spentHeight = h.height;
        this.byNullifier.delete(n);
        this.tree.forget(note.position);
      }
      this.matchTransaction(tx, h.height);
    }
    if (this.tree.rootHex() !== h.noteRoot) throw Error("Wallet tree diverged from a verified block");
    Object.assign(s, { height: h.height, tip: h.commitment, tipTime: h.time, noteCount: h.noteCount, nullifierCount: h.nullifierCount, nullifierDigest: h.nullifierDigest });
    s.window.push({ height: h.height, root: h.noteRoot });
    while (s.window.length > this.g.rootWindow + 1) s.window.shift();
  }

  /**
   * Trial-decrypts leaf `i`'s envelope. {note, source} for a note this wallet owns, else null.
   * Strict: the plaintext must parse, name this wallet's owner value, and recompute to the leaf.
   * A pool output (third leaf) is credited from the slot-2 hint plus the public settlement
   * (asset, amount) only if H_3(binding ‖ asset ‖ amount) equals the leaf.
   */
  recognise(tx, i) {
    // `hintOnly`: a pool-output hint decrypted earlier, now completed from the tape.
    const plaintext = tx.hintOnly ? null : tryOpenEnvelope(tx.envelopes[i], this.keys.kemSecret, this.chainId);
    if (!plaintext && !tx.hintOnly) return null;
    const leaf = tx.leaves[i],
      parsed = tx.hintOnly ? { pool: tx.hintOnly } : parsePlaintext(plaintext),
      refuse = (reason) => ((this.rejected[reason] = (this.rejected[reason] ?? 0) + 1), null);
    if (parsed.reason) return refuse(parsed.reason);
    if (parsed.dummy || this.byLeaf.has(leaf)) return null;
    if (parsed.note) {
      if (parsed.note.owner !== this.owner) return refuse("owner");
      if (commitmentOf(this.chainId, parsed.note) !== leaf) return refuse("commitment");
      return { note: parsed.note, source: "note" };
    }
    if (i !== 2 || tx.leaves.length !== 3) return refuse("slot");
    const hint = parsed.pool,
      out = tx.output ?? this.tape?.get(leaf);
    if (hint.owner === this.owner && !out) return { hint };
    if (hint.owner !== this.owner) return refuse("owner");
    if (!out || !isHex(out.asset) || !isCanonicalDigest(out.asset) || typeof out.amount !== "string") return refuse("commitment");
    let amount;
    try {
      amount = parseAmount(out.amount);
    } catch {
      return refuse("amount");
    }
    if (amount === 0n || noteLeaf(noteBinding(this.chainId, hint.owner, hint.salt), out.asset, amount) !== leaf) return refuse("commitment");
    return { note: { asset: out.asset, amount: amount.toString(), owner: hint.owner, salt: hint.salt, poolId: hint.poolId }, source: "pool" };
  }
  /**
   * Pool settlements (the public tape) up to height `upTo`, by output commitment. The tape is
   * unauthenticated: an entry is only a CANDIDATE (asset, amount) that must recompute to a leaf
   * under the signed note root.
   */
  async pullTape(upTo) {
    const found = new Map();
    if (!this.g.market.enabled) return found;
    this.s.tapeCursor ??= 0;
    for (let round = 0; round < 256; round++) {
      const page = await this.get(`/tape?after=${this.s.tapeCursor}&limit=512`, "Public trade tape");
      const trades = page?.trades;
      if (!Array.isArray(trades) || trades.length > 512) throw Error("Public trade tape: malformed page");
      let stop = false;
      for (const e of trades) {
        if (!e || !Number.isSafeInteger(e.height)) throw Error("Public trade tape: malformed entry");
        if (e.height > upTo) {
          stop = true;
          break;
        }
        this.s.tapeCursor = Number.isSafeInteger(e.seq) ? e.seq : this.s.tapeCursor + 1;
        const o = e.output;
        if (e.kind === "pool-trade" && o && isHex(o.commitment) && isHex(o.asset) && typeof o.amount === "string") found.set(o.commitment, { asset: o.asset, amount: o.amount });
      }
      if (stop || page.more !== true || trades.length === 0) break;
    }
    return found;
  }
  /** Pool outputs seen before their tape entry: retried from the start of the tape. */
  async resolvePoolOutputs() {
    const pending = this.ops.unresolved ?? [];
    if (!pending.length) return;
    const wanted = new Set(pending.map((u) => u.leaf)), found = new Map();
    for (let after = 0, round = 0; round < 256 && found.size < wanted.size; round++) {
      const page = await this.get(`/tape?after=${after}&limit=512`, "Public trade tape");
      if (!Array.isArray(page?.trades) || !page.trades.length) break;
      for (const e of page.trades) if (e?.output && wanted.has(e.output.commitment)) found.set(e.output.commitment, { asset: e.output.asset, amount: e.output.amount });
      after = page.trades.at(-1).seq ?? after + page.trades.length;
      if (page.more !== true) break;
    }
    this.ops.unresolved = pending.filter((u) => {
      const c = found.get(u.leaf);
      if (!c) return true;
      const r = this.recognise({ leaves: [null, null, u.leaf], envelopes: [], output: c, hintOnly: u.hint }, 2);
      if (r?.note) this.credit(r.note, u.leaf, u.position, u.height, "pool");
      else this.tree.forget(u.position);
      return false;
    });
  }
  credit(note, leaf, position, height, source, { own = false, time = null } = {}) {
    const record = { ...note, leaf, position, height, time, own, spentHeight: null, source, nullifier: this.keys.watchOnly ? null : noteNullifier(this.keys.nk, leaf, this.chainId) };
    if (note.poolId && !this.ops.labels[note.asset]) this.unlabelled = [...(this.unlabelled ?? []), note.poolId];
    this.notes.push(record);
    this.byLeaf.set(leaf, record);
    if (record.nullifier) this.byNullifier.set(record.nullifier, record);
    for (const r of this.ops.requests) if (r.commitment === leaf && r.status === "open") r.status = "paid";
  }
  /** An open operation is "included" only when its own nullifiers and outputs are in a verified block. */
  matchTransaction(tx, height) {
    for (const op of this.ops.operations) {
      if (!OPEN_STATES.includes(op.state) || !op.nullifiers?.length) continue;
      const mine = op.nullifiers.every((n) => tx.nullifiers.includes(n));
      if (!mine) {
        if (op.nullifiers.some((n) => tx.nullifiers.includes(n) && this.#realNullifier(n))) this.#finish(op, "failed", height, "An input was spent by another transaction");
        continue;
      }
      if (op.outputs.every((c) => tx.leaves.includes(c))) {
        this.#finish(op, "included", height);
        const trade = this.ops.trades.find((t) => t.op === op.id);
        if (trade && tx.leaves.length === 3) Object.assign(trade, { state: "settled", height, amountOut: tx.output?.amount ?? null, outputLeaf: tx.leaves[2] });
        const launch = this.ops.launches.find((l) => l.op === op.id);
        if (launch) Object.assign(launch, { state: "included", height });
        const ex = this.ops.exchanges.find((e) => e.op === op.id);
        if (ex) Object.assign(ex, { state: "settled", height });
      } else this.#finish(op, "failed", height, "An input was spent by another transaction");
    }
  }
  #realNullifier(n) {
    return this.notes.some((note) => note.nullifier === n);
  }
  #finish(op, state, height, reason) {
    op.state = state;
    op.height = height;
    op.timeline.push({ phase: state, atMs: Date.now() - op.createdAt });
    if (reason) op.reason = reason;
    this.ops.locks = this.ops.locks.filter((l) => l.op !== op.id);
    const trade = this.ops.trades.find((t) => t.op === op.id);
    if (trade && state === "failed") trade.state = "failed";
    try {
      this.onPhase?.({ id: op.id, action: op.action, phase: state });
    } catch {
      /* ignore */
    }
  }
  /** Expiry: an operation not included by its expiry height failed; its inputs are free again. */
  reconcile() {
    for (const op of this.ops.operations)
      if (OPEN_STATES.includes(op.state) && op.expires && this.s.height >= op.expires) this.#finish(op, "failed", this.s.height, "Expired without being included");
    for (const e of this.ops.exchanges) if (["offered", "accepted"].includes(e.state) && this.s.height >= e.intent.expires) e.state = "expired";
    for (const e of this.ops.exchanges) if (e.state === "expired" || e.state === "cancelled") this.ops.locks = this.ops.locks.filter((l) => l.exchange !== e.id || l.sent);
  }

  // ---- reads ---------------------------------------------------------------------------
  locked() {
    return new Set(this.ops.locks.map((l) => l.nullifier));
  }
  spendable(asset) {
    const locked = this.locked();
    return this.notes.filter((n) => n.spentHeight === null && n.asset === asset && !locked.has(n.nullifier) && !this.ops.frozen?.[n.nullifier] && this.tree.has(n.position));
  }
  assetInfo(asset) {
    if (asset === NATIVE_ASSET_ID) return { ticker: XLH_TICKER, decimals: XLH_DECIMALS, native: true };
    const l = this.ops.labels[asset];
    return l ? { ticker: l.ticker, decimals: l.decimals ?? 0, native: false } : { ticker: null, decimals: 0, native: false };
  }
  balances() {
    const locked = this.locked(),
      by = new Map();
    for (const n of this.notes) {
      if (n.spentHeight !== null) continue;
      const b = by.get(n.asset) ?? { total: 0n, reserved: 0n, notes: 0 };
      b.total += big(n.amount);
      if (locked.has(n.nullifier) || this.ops.frozen?.[n.nullifier]) b.reserved += big(n.amount);
      b.notes++;
      by.set(n.asset, b);
    }
    return [...by.entries()].map(([asset, b]) => {
      const info = this.assetInfo(asset);
      return { asset, label: info.ticker, ticker: info.ticker, decimals: info.decimals, native: info.native, amount: b.total.toString(), reserved: b.reserved.toString(), available: (b.total - b.reserved).toString(), display: formatUnits(b.total - b.reserved, info.decimals), notes: b.notes };
    }).sort((a, b) => (a.native ? -1 : b.native ? 1 : 0));
  }
  /** Unspent coins (notes), for coin control. */
  coins() {
    const locked = this.locked();
    return this.notes.filter((n) => n.spentHeight === null).map((n) => ({ id: n.position, asset: n.asset, amount: n.amount, ...this.assetInfo(n.asset), height: n.height, time: n.time ?? null, pending: locked.has(n.nullifier), frozen: !!this.ops.frozen?.[n.nullifier] }));
  }
  /** A frozen coin is never chosen to pay with. */
  async freezeCoin(id, on) {
    const note = this.notes.find((n) => n.position === id && n.spentHeight === null);
    if (!note) throw Error("That coin was already spent");
    this.ops.frozen ??= {};
    if (on) this.ops.frozen[note.nullifier] = true;
    else delete this.ops.frozen[note.nullifier];
    await this.save();
  }
  /** Everything this address did and received, with the wallet's own private notes. */
  history() {
    const note = (id) => this.ops.txNotes?.[id] ?? "";
    return {
      operations: this.ops.operations.map(({ id, action, summary, state, createdAt, height, reason, proofMs, provedReal, txId, toCheck, asset, amount, reference }) => ({ id, action, summary, state, createdAt, height, reason: reason ? printable(reason) : undefined, proofMs, provedReal, txId, toCheck, asset, amount, reference, note: note(id) })),
      received: this.receipts(5000).map((r) => ({ ...r, note: note(r.id) })),
    };
  }
  async setNote(id, text) {
    this.ops.txNotes ??= {};
    const t = String(text ?? "").slice(0, 500);
    if (t) this.ops.txNotes[String(id)] = t;
    else delete this.ops.txNotes[String(id)];
    await this.save();
  }
  /** Notes other people sent here (change and the wallet's own outputs excluded), oldest first. */
  receipts(limit = 50) {
    const made = new Set(this.ops.operations.flatMap((op) => op.outputs ?? []));
    return this.notes.filter((n) => n.source !== "pool" && !n.own && !made.has(n.leaf)).slice(-limit).map((n) => {
      const info = this.assetInfo(n.asset);
      return { id: `in-${n.position}`, asset: n.asset, amount: n.amount, ticker: info.ticker, decimals: info.decimals, height: n.height, reference: n.reference ?? "", time: n.time ?? (n.height === 0 ? this.g.genesisTime : null), genesis: n.source === "genesis" };
    });
  }
  card() {
    return makeCard({ chainId: this.chainId, genesisHash: this.g.genesisHash, name: this.name, owner: this.owner, kemPublic: this.keys.kemPublic });
  }
  receivingCard() {
    const card = this.card();
    return { card, text: encodeCard(card) };
  }
  view() {
    return {
      statementVersion: 5, name: this.name, walletId: this.walletId, chainId: this.chainId, height: this.s.height, tip: this.s.tip, tipTime: this.s.tipTime, status: this.status,
      native: NATIVE_ASSET_ID, balances: this.balances(), received: this.receipts(), unspentNotes: this.byNullifier.size,
      rejectedNotes: Object.entries(this.rejected).map(([reason, count]) => ({ reason: NOTE_REJECTIONS[reason] ?? reason, count })),
      protocol: { rootWindow: this.g.rootWindow, expiryMax: this.g.expiryMax, market: { enabled: !!this.g.market.enabled, maxIntentTtl: this.g.market.maxIntentTtl ?? 64, launchFee: this.g.market.launchFee ?? null }, prover: this.prover.info() },
      labels: { ...this.ops.labels },
      contacts: Object.keys(this.ops.contacts),
      requests: this.ops.requests.map(({ requestId, asset, amount, validUntilHeight, status }) => ({ requestId, asset, amount, validUntilHeight, status })),
      exchanges: this.ops.exchanges.map((e) => ({ id: e.id, role: e.role, state: e.state, kind: e.intent.kind, give: e.give, take: e.take, expires: e.intent.expires })),
      trades: this.ops.trades.map(({ id, poolId, side, amountIn, minOut, quoted, amountOut, state, expires, height }) => ({ id, poolId, side, amountIn, minOut, quoted, amountOut, state, expires, height })),
      launches: this.ops.launches.map(({ id, poolId, tokenDigest, name, ticker, state, height }) => ({ id, poolId, tokenDigest, name, ticker, state, height })),
      operations: this.ops.operations.slice(-20).map(({ id, action, state, createdAt, expires, height, reason, timeline, proofMs, provedReal, txId, uncertain, summary }) => ({ id, action, state, createdAt, expires, height, reason: reason ? printable(reason) : undefined, timeline, proofMs, provedReal, txId, uncertain: !!uncertain, summary })),
      sites: Object.values(this.ops.sites),
    };
  }

  // ---- building blocks -------------------------------------------------------------------
  #root() {
    const root = this.tree.rootHex();
    if (root !== this.s.window.at(-1).root) throw Error("Synchronise first");
    return root;
  }
  #inputWitness(note, root) {
    const path = this.tree.path(note.position);
    if (merkleRoot(note.leaf, note.position, path) !== root) throw Error("Internal: witness does not reach the root");
    return { note: { asset: note.asset, amount: note.amount, owner: note.owner, salt: note.salt }, ask: this.keys.ask, nk: this.keys.nk, index: note.position, path };
  }
  /** Picks at most two unreserved notes of `asset` covering `amount`; null if none do. */
  select(asset, amount) {
    const notes = this.spendable(asset).sort((a, b) => (big(a.amount) < big(b.amount) ? -1 : 1)),
      one = notes.find((n) => big(n.amount) >= amount);
    if (one) return [one];
    if (notes.length >= 2) {
      const [x, y] = notes.slice(-2);
      if (big(x.amount) + big(y.amount) >= amount) return [y, x];
    }
    return null;
  }
  #self(asset, amount) {
    return { asset, amount, owner: this.owner, kemPublic: this.keys.kemPublic };
  }
  #statement(kind, fields) {
    return {
      version: 5, kind, role: 0, expires: "0", chain: this.chainId, domain: this.domain, root: ZERO32, nullifiers: [ZERO32, ZERO32], outputs: [ZERO32, ZERO32], envelopes: [ZERO32, ZERO32],
      fee_asset: ZERO32, fee_amount: "0", issuance_asset: ZERO32, issuance_cap: ZERO32, exchange_binding: ZERO32, swap_asset_a: ZERO32, swap_amount_a: "0", swap_asset_b: ZERO32, swap_amount_b: "0",
      market_ref: ZERO32, value_asset: ZERO32, value_amount: "0", min_out: "0", recipient_binding: ZERO32, market_envelope: ZERO32, ...fields,
    };
  }
  /**
   * Inputs (own notes; padded with a dummy), outputs (specs or prebuilt), the statement and
   * the witness. Output order is randomised unless `fixedOrder` (exchange halves).
   */
  build({ kind, role = 0, inputs, outputs, expires, fields = {}, witnessFields = {}, fixedOrder = false }) {
    const root = this.#root(),
      ins = inputs.map((n) => ({ witness: this.#inputWitness(n, root), nullifier: n.nullifier }));
    while (ins.length < 2) ins.push(dummyInput(this.chainId, this.random));
    let outs = outputs.map((o) => (o.commitment ? o : makeOutput(this.chainId, o, this.random)));
    while (outs.length < 2) outs.push(makeOutput(this.chainId, this.#self(ZERO32, 0n), this.random));
    if (!fixedOrder && (this.random(1)[0] & 1)) outs = [outs[1], outs[0]];
    const statement = this.#statement(kind, {
      role, expires: String(expires), root, nullifiers: ins.map((i) => i.nullifier), outputs: outs.map((o) => o.commitment),
      envelopes: outs.map((o, j) => envelopeHash(this.chainId, j, o.envelope)), ...fields,
    });
    const witness = {
      public: statement, inputs: ins.map((i) => i.witness), outputs: outs.map((o) => o.note),
      issuance_secret: ZERO32, issuance_supply: "0", issuance_salt: ZERO32,
      terms: { asset_a: ZERO32, amount_a: "0", asset_b: ZERO32, amount_b: "0", counter_outputs: [ZERO32, ZERO32], nonce: ZERO32 },
      recipient_owner: ZERO32, recipient_salt: ZERO32, ...witnessFields,
    };
    return { witness, outputs: outs, nullifiers: ins.map((i) => i.nullifier), envelopes: outs.map((o) => o.envelope), root };
  }
  #newOp(action, summary, inputs, extra = {}) {
    const op = { id: bytesToHex(this.random(8)), action, summary, state: "preparing", createdAt: Date.now(), timeline: [{ phase: "preparing", atMs: 0 }], nullifiers: [], outputs: [], ...extra };
    this.ops.operations.push(op);
    while (this.ops.operations.length > 1000) this.ops.operations.shift();
    for (const n of inputs) this.ops.locks.push({ nullifier: n.nullifier, op: op.id, sent: false, ...(extra.exchange ? { exchange: extra.exchange } : {}) });
    return op;
  }
  async #prove(op, built) {
    this.phase(op, "proving");
    await this.save();
    const proved = await this.prover.prove(encodeWitness(built.witness));
    op.proofMs = proved.ms;
    op.provedReal = proved.real;
    return proved;
  }
  async #submit(op, container) {
    this.phase(op, "submitting");
    for (const l of this.ops.locks) if (l.op === op.id) l.sent = true;
    await this.save();
    let r;
    try {
      r = await this.http.post(this.nodeUrl + "/transactions", container, { timeoutMs: 120000 });
    } catch (error) {
      // Unknown outcome: never resubmitted; the chain settles it as included or, at expiry, failed.
      this.phase(op, "submitted", { uncertain: true });
      await this.save();
      return op;
    }
    if (!r.ok) {
      const text = printable(r.data?.error ?? `status ${r.status}`);
      this.#finish(op, "failed", this.s.height, text);
      op.failure = { category: category(text) };
      await this.save();
      throw opError(`The node refused the transaction: ${text}`, { failure: op.failure });
    }
    this.phase(op, "submitted", { txId: transactionId(container.journals) });
    await this.save();
    return op;
  }
  /**
   * Synchronises until `op` is included or failed, a bounded number of times. The first check is immediate and
   * the waits grow from POLL_FIRST_MS to `intervalMs` (no fixed one-second sleep): a block that is already
   * there when the transaction is accepted is seen after one sync with no sleep at all, and one that lands a
   * moment later is seen within ~100 ms of it.
   */
  async settle(op, { polls = 34, intervalMs = 1000 } = {}) {
    for (let i = 0; i < polls && OPEN_STATES.includes(op.state); i++) {
      await this.sync();
      if (!OPEN_STATES.includes(op.state)) break;
      await this.sleep(pollDelay(i, intervalMs));
    }
    return { id: op.id, state: op.state, height: op.height ?? null, reason: op.reason ?? null };
  }
  /**
   * Follows a submitted operation until it is included or failed WITHOUT holding the operation queue between
   * polls (each sync is queued on its own), so a later payment is never stuck behind a wait. Resolves with the
   * final state, or null for an unknown id.
   */
  async watch(id, { polls = 40, intervalMs = 1000 } = {}) {
    const find = () => this.ops.operations.find((o) => o.id === id);
    for (let i = 0; i < polls; i++) {
      const op = find();
      if (!op) return null;
      if (!OPEN_STATES.includes(op.state)) return op.state;
      await this.exclusive(() => this.sync());
      if (!OPEN_STATES.includes(find()?.state)) break;
      await this.sleep(pollDelay(i, intervalMs));
    }
    return find()?.state ?? null;
  }
  /** One-proof operation: build -> prove -> submit -> wait for inclusion. Retries a stale root twice. */
  async #single(action, summary, inputs, plan, { container = {}, wait = true, extra = {} } = {}) {
    for (let attempt = 0; ; attempt++) {
      const built = plan(),
        op = this.#newOp(action, summary, inputs, { expires: Number(built.witness.public.expires), ...extra });
      op.nullifiers = built.nullifiers;
      op.outputs = built.outputs.map((o) => o.commitment);
      try {
        const proved = await this.#prove(op, built);
        await this.#submit(op, { proofs: [proved.proof], journals: [proved.journal], envelopes: [...built.envelopes, ...(container.extraEnvelopes ?? [])], ...(container.launch ? { launch: container.launch } : {}) });
        built.after?.(op);
        return wait ? { ...(await this.settle(op)), txId: op.txId } : { id: op.id, state: op.state, txId: op.txId };
      } catch (error) {
        if (OPEN_STATES.includes(op.state) && op.state !== "submitted") {
          this.#finish(op, "failed", this.s.height, printable(error.message));
          await this.save();
        }
        if (op.failure?.category === "stale-root" && attempt < 2) {
          await this.sync();
          continue;
        }
        throw error;
      }
    }
  }
  #expiry(blocks = DEFAULT_EXPIRY) {
    return this.s.height + Math.max(2, Math.min(blocks, this.g.expiryMax - 1));
  }
  #amount(v, what = "Amount") {
    const a = typeof v === "bigint" ? v : parseAmount(String(v));
    if (a <= 0n || a > MAX_AMOUNT) throw Error(`${what} must be positive`);
    return a;
  }
  /** Inputs for `amount` of `asset`, merging notes first (one proof each) when no two cover it. */
  async #inputsFor(asset, amount) {
    if (this.keys.watchOnly) throw Error("A receive-only key cannot spend");
    for (let i = 0; i < 16; i++) {
      const picked = this.select(asset, amount);
      if (picked) return picked;
      const notes = this.spendable(asset);
      const total = notes.reduce((t, n) => t + big(n.amount), 0n);
      if (notes.length < 2 || total < amount) throw opError("Not enough available balance for this amount", { failure: { category: "balance" } });
      await this.merge(asset);
    }
    throw Error("Too many notes to combine; try a smaller amount");
  }

  // ---- operations ----------------------------------------------------------------------
  /** Spends own notes of `asset` to itself: two largest notes -> one. */
  async merge(asset) {
    const notes = this.spendable(asset).sort((a, b) => (big(a.amount) > big(b.amount) ? -1 : 1)).slice(0, 2);
    if (notes.length < 2) throw Error("Nothing to combine");
    const total = big(notes[0].amount) + big(notes[1].amount);
    return this.#single("merge", "Combine notes", notes, () => this.build({ kind: KIND.SPEND, inputs: notes, outputs: [this.#self(asset, total)], expires: this.#expiry() }));
  }
  /** Moves `amount` of one own note into a separate note. */
  async split({ asset, amount }) {
    const a = this.#amount(amount);
    const inputs = await this.#inputsFor(asset, a + 1n);
    const total = inputs.reduce((t, n) => t + big(n.amount), 0n);
    return this.#single("split", "Split a note", inputs, () => this.build({ kind: KIND.SPEND, inputs, outputs: [this.#self(asset, a), this.#self(asset, total - a)], expires: this.#expiry() }));
  }
  createPaymentRequest(asset, amount, { validBlocks = 1000 } = {}) {
    const a = this.#amount(amount),
      out = makeOutput(this.chainId, this.#self(asset, a), this.random),
      request = { type: REQUEST_TYPE, chainId: this.chainId, genesisHash: this.g.genesisHash, asset, amount: a.toString(), owner: out.note.owner, salt: out.note.salt, commitment: out.commitment, envelope: out.envelope, requestId: bytesToHex(this.random(16)), validUntilHeight: this.s.height + validBlocks };
    this.ops.requests.push({ requestId: request.requestId, asset, amount: request.amount, commitment: out.commitment, validUntilHeight: request.validUntilHeight, status: "open" });
    return { request, text: encodePaymentRequest(request) };
  }
  importContact(text, { alias } = {}) {
    const card = decodeCard(text, { chainId: this.chainId }),
      name = String(alias || card.name || card.owner.slice(0, 8)).slice(0, 64);
    this.ops.contacts[name] = card;
    return { alias: name };
  }
  /** Pay to a receiving card text / contact alias, or to a payment request text. */
  async pay({ to, request, asset, amount, reference = "", wait = true }) {
    if (request !== undefined) {
      const r = decodePaymentRequest(request);
      if (r.chainId !== this.chainId || r.genesisHash !== this.g.genesisHash) throw Error("This payment request is for another chain");
      if (this.s.height >= r.validUntilHeight) throw Error("This payment request has expired");
      const a = big(r.amount),
        inputs = await this.#inputsFor(r.asset, a),
        total = inputs.reduce((t, n) => t + big(n.amount), 0n),
        prebuilt = { note: { asset: r.asset, amount: r.amount, owner: r.owner, salt: r.salt }, commitment: r.commitment, envelope: r.envelope };
      return this.#single("pay", `Pay ${formatUnits(a, this.assetInfo(r.asset).decimals)} ${this.assetInfo(r.asset).ticker ?? ""}`.trim(), inputs, () =>
        this.build({ kind: KIND.SPEND, inputs, outputs: [prebuilt, ...(total > a ? [this.#self(r.asset, total - a)] : [])], expires: this.#expiry() }), { wait });
    }
    const card = typeof to === "string" && this.ops.contacts[to] ? this.ops.contacts[to] : typeof to === "string" ? decodeCard(to, { chainId: this.chainId }) : validateCard(to, { chainId: this.chainId });
    if (card.genesisHash !== this.g.genesisHash) throw Error("This receiving card is for another chain");
    const a = this.#amount(amount),
      inputs = await this.#inputsFor(asset, a),
      total = inputs.reduce((t, n) => t + big(n.amount), 0n);
    return this.#single("pay", `Pay ${formatUnits(a, this.assetInfo(asset).decimals)} ${this.assetInfo(asset).ticker ?? ""}`.trim(), inputs, () =>
      this.build({ kind: KIND.SPEND, inputs, outputs: [{ asset, amount: a, owner: card.owner, kemPublic: card.kemPublic, reference }, ...(total > a ? [this.#self(asset, total - a)] : [])], expires: this.#expiry() }), { wait, extra: { toCheck: card.check, asset, amount: a.toString(), ...(reference ? { reference } : {}) } });
  }
  /** Creates a plain asset (kind 1). The ticker is a local label. */
  async issue(ticker, supply, { decimals = 0 } = {}) {
    const s = this.#amount(supply, "Supply"),
      secret = freshSalt(this.random),
      salt = freshSalt(this.random),
      asset = assetId(this.chainId, secret),
      cap = issuanceCap(salt, asset, s);
    this.ops.issuances.push({ asset, secret, salt, supply: s.toString(), ticker: String(ticker || "").slice(0, 12) });
    this.ops.labels[asset] = { ticker: String(ticker || "").slice(0, 12) || null, decimals };
    await this.save();
    const r = await this.#single("issue", `Create ${ticker || "an asset"}`, [], () =>
      this.build({ kind: KIND.ISSUANCE, inputs: [], outputs: [this.#self(asset, s)], expires: this.#expiry(), fields: { issuance_asset: asset, issuance_cap: cap }, witnessFields: { issuance_secret: secret, issuance_supply: s.toString(), issuance_salt: salt } }));
    return { ...r, asset };
  }

  // ---- exchange: offer -> accept -> complete ---------------------------------------------
  async createOffer({ kind = "private", giveAsset, giveAmount, takeAsset, takeAmount, expiryBlocks = DEFAULT_EXCHANGE_EXPIRY }) {
    const give = this.#amount(giveAmount), take = this.#amount(takeAmount);
    if (giveAsset === takeAsset) throw Error("Give and take assets must differ");
    if (!isCanonicalDigest(takeAsset)) throw Error("Unknown asset");
    const inputs = await this.#inputsFor(giveAsset, give),
      total = inputs.reduce((t, n) => t + big(n.amount), 0n),
      outs = [makeOutput(this.chainId, this.#self(takeAsset, take), this.random), total > give ? makeOutput(this.chainId, this.#self(giveAsset, total - give), this.random) : makeOutput(this.chainId, this.#self(ZERO32, 0n), this.random)],
      intent = {
        type: INTENT_TYPE, chainId: this.chainId, genesisHash: this.g.genesisHash, statementVersion: 5, circuitId: this.prover.info().circuitId ?? ZERO32, kind,
        assetA: giveAsset, amountA: give.toString(), assetB: takeAsset, amountB: take.toString(), initiatorRole: 0,
        expires: this.#expiry(expiryBlocks), nonce: freshSalt(this.random), outputsRole0: outs.map((o) => o.commitment), outputsRole1: null,
      };
    validateIntent(intent, { complete: false });
    const id = exchangeId(intent.nonce);
    for (const n of inputs) this.ops.locks.push({ nullifier: n.nullifier, op: null, exchange: id, sent: false });
    this.ops.exchanges.push({ id, role: 0, intent, inputs: inputs.map((n) => n.nullifier), outputs: outs, state: "offered", give: { asset: giveAsset, amount: intent.amountA }, take: { asset: takeAsset, amount: intent.amountB } });
    await this.save();
    return { id, message: encodeMessage("PROPOSE", intent), state: "offered" };
  }
  /** What an offer asks of this wallet, recomputed locally. */
  inspectOffer(text) {
    const m = decodeMessage(text);
    if (m.step !== "PROPOSE") throw Error("This is not an offer");
    const i = m.intent;
    if (i.chainId !== this.chainId || i.genesisHash !== this.g.genesisHash) throw Error("This offer is for another chain");
    const { give, take } = legs(i, 1 - i.initiatorRole);
    return { id: exchangeId(i.nonce), kind: i.kind, give: { asset: give.asset, amount: give.amount.toString() }, take: { asset: take.asset, amount: take.amount.toString() }, expires: i.expires, blocksLeft: i.expires - this.s.height, publishes: i.kind === "public" ? DISCLOSURES.exchangePublic : DISCLOSURES.exchangePrivate };
  }
  #half(intent, role, inputs, outs, counter) {
    const k = intentKind(intent),
      binding = intentBinding(intent, this.domain);
    return this.build({
      kind: k, role, inputs, outputs: outs, expires: intent.expires, fixedOrder: true,
      fields: { exchange_binding: binding, ...(k === KIND.EXCHANGE_PUBLIC ? { swap_asset_a: intent.assetA, swap_amount_a: intent.amountA, swap_asset_b: intent.assetB, swap_amount_b: intent.amountB } : {}) },
      witnessFields: { terms: { asset_a: intent.assetA, amount_a: intent.amountA, asset_b: intent.assetB, amount_b: intent.amountB, counter_outputs: counter, nonce: intent.nonce } },
    });
  }
  /** Responder: proves its half and returns the ACCEPT message. `expect` pins the terms the user saw. */
  async acceptOffer(text, expect = null) {
    const m = decodeMessage(text);
    if (m.step !== "PROPOSE") throw Error("This is not an offer");
    const seen = this.inspectOffer(text),
      i = m.intent,
      role = 1 - i.initiatorRole;
    if (expect && (expect.give?.amount !== seen.give.amount || expect.take?.amount !== seen.take.amount || expect.give?.asset !== seen.give.asset || expect.take?.asset !== seen.take.asset))
      throw Error("The offer differs from what was reviewed");
    if (i.expires <= this.s.height + 2) throw Error("This offer expires too soon");
    if (this.ops.exchanges.some((e) => e.id === seen.id)) throw Error("This offer was already answered");
    const { give, take } = legs(i, role),
      inputs = await this.#inputsFor(give.asset, give.amount),
      total = inputs.reduce((t, n) => t + big(n.amount), 0n),
      outs = [makeOutput(this.chainId, this.#self(take.asset, take.amount), this.random), total > give.amount ? makeOutput(this.chainId, this.#self(give.asset, total - give.amount), this.random) : makeOutput(this.chainId, this.#self(ZERO32, 0n), this.random)],
      complete = { ...i, [`outputsRole${role}`]: outs.map((o) => o.commitment) };
    validateIntent(complete, { complete: true });
    const op = this.#newOp("exchange-accept", "Exchange (your half)", inputs, { expires: i.expires, exchange: seen.id });
    const built = this.#half(complete, role, inputs, outs, complete[`outputsRole${i.initiatorRole}`]);
    op.nullifiers = built.nullifiers;
    op.outputs = built.outputs.map((o) => o.commitment);
    const proved = await this.#prove(op, built);
    // From here the half is out of this wallet's hands: its inputs stay reserved until expiry.
    for (const l of this.ops.locks) if (l.op === op.id) l.sent = true;
    this.phase(op, "submitted", { txId: null });
    this.ops.exchanges.push({ id: seen.id, role, intent: complete, op: op.id, state: "accepted", give: seen.give, take: seen.take });
    await this.save();
    return { id: seen.id, message: encodeMessage("ACCEPT", complete, { proof: proved.proof, journal: proved.journal, envelopes: built.envelopes }), state: "accepted" };
  }
  /** Initiator: verifies the counterparty's half, proves its own and submits both. */
  async completeExchange(text) {
    const m = decodeMessage(text);
    if (m.step !== "ACCEPT") throw Error("This is not an accepted exchange");
    const i = m.intent,
      ex = this.ops.exchanges.find((e) => e.id === exchangeId(i.nonce) && e.role === i.initiatorRole);
    if (!ex || ex.state !== "offered") throw Error("No open offer of this wallet matches this message");
    for (const f of TERM_FIELDS) if (JSON.stringify(ex.intent[f]) !== JSON.stringify(i[f])) throw Error("The counterparty changed the terms");
    if (JSON.stringify(ex.intent[`outputsRole${ex.role}`]) !== JSON.stringify(i[`outputsRole${ex.role}`])) throw Error("The counterparty changed this wallet's outputs");
    const other = 1 - ex.role,
      half = m.half,
      s = decodeJournal(half.journal);
    if (!(await this.prover.verify(half.journal, half.proof))) throw Error("The counterparty's half does not verify");
    if (s.kind !== intentKind(i) || s.role !== other || s.chain !== this.chainId || s.domain !== this.domain || s.expires !== String(i.expires) ||
      s.exchange_binding !== intentBinding(i, this.domain) || JSON.stringify(s.outputs) !== JSON.stringify(i[`outputsRole${other}`]) ||
      half.envelopes.some((e, j) => envelopeHash(this.chainId, j, e) !== s.envelopes[j]))
      throw Error("The counterparty's half does not match the agreed terms");
    if (!this.s.window.some((w) => w.root === s.root)) await this.sync();
    if (!this.s.window.some((w) => w.root === s.root)) throw Error("The counterparty's half uses a root this wallet has not verified; synchronise and retry");
    const inputs = this.notes.filter((n) => ex.inputs.includes(n.nullifier) && n.spentHeight === null);
    if (inputs.length !== ex.inputs.length) throw Error("An input of this offer was spent meanwhile");
    this.ops.locks = this.ops.locks.filter((l) => l.exchange !== ex.id);
    const op = this.#newOp("exchange", "Exchange", inputs, { expires: i.expires, exchange: ex.id });
    ex.op = op.id;
    const built = this.#half(i, ex.role, inputs, ex.outputs, i[`outputsRole${other}`]);
    op.nullifiers = built.nullifiers;
    op.outputs = built.outputs.map((o) => o.commitment);
    try {
      const proved = await this.#prove(op, built),
        mineFirst = ex.role === 0;
      ex.state = "submitted";
      await this.#submit(op, {
        proofs: mineFirst ? [proved.proof, half.proof] : [half.proof, proved.proof],
        journals: mineFirst ? [proved.journal, half.journal] : [half.journal, proved.journal],
        envelopes: mineFirst ? [...built.envelopes, ...half.envelopes] : [...half.envelopes, ...built.envelopes],
      });
    } catch (error) {
      if (OPEN_STATES.includes(op.state) && op.state !== "submitted") this.#finish(op, "failed", this.s.height, printable(error.message));
      ex.state = "failed";
      await this.save();
      throw error;
    }
    return { id: ex.id, ...(await this.settle(op)) };
  }
  async cancelExchange(id) {
    const ex = this.ops.exchanges.find((e) => e.id === id);
    if (!ex || ex.state !== "offered") throw Error("Only an offer that was not answered can be withdrawn for free");
    ex.state = "cancelled";
    this.ops.locks = this.ops.locks.filter((l) => l.exchange !== id);
    await this.save();
    return { id, state: "cancelled" };
  }

  // ---- markets ---------------------------------------------------------------------------
  /** Completes launch parameters (fresh salt, quote asset) and derives the identifiers. */
  launchPreview(params) {
    if (!this.g.market.enabled) throw Error("Markets are not enabled on this chain");
    const p = { quoteAsset: this.g.market.quoteAsset ?? NATIVE_ASSET_ID, metadataHash: ZERO32, decimals: 8, feeBps: 100, protocolFeeShareBps: 0, graduationQuote: "0", ...params, launchSalt: params?.launchSalt ?? bytesToHex(this.random(32)) };
    const v = validateLaunchParams(p),
      ids = launchIds(this.chainId, p),
      fee = this.g.market.launchFee ?? { asset: ZERO32, amount: "0" };
    return { params: paramsToJson(v), ids, fee, publishes: DISCLOSURES.launch };
  }
  async launch(params) {
    const preview = this.launchPreview(params),
      fee = big(preview.fee.amount),
      payAsset = fee > 0n ? preview.fee.asset : NATIVE_ASSET_ID,
      inputs = await this.#inputsFor(payAsset, fee > 0n ? fee : 1n),
      total = inputs.reduce((t, n) => t + big(n.amount), 0n),
      { ids, params: json } = preview;
    const r = await this.#single("launch", `Launch ${json.ticker}`, inputs, () => {
      const b = this.build({
        kind: KIND.LAUNCH, inputs, outputs: total > fee ? [this.#self(payAsset, total - fee)] : [], expires: this.#expiry(),
        fields: { market_ref: ids.paramsHash, ...(fee > 0n ? { value_asset: preview.fee.asset, value_amount: fee.toString() } : {}) },
      });
      b.after = (op) => this.ops.launches.push({ id: op.id, op: op.id, paramsHash: ids.paramsHash, tokenAsset: ids.tokenAsset, tokenDigest: ids.tokenDigest, poolId: ids.poolId, name: json.name, ticker: json.ticker, params: json, state: "submitted" });
      return b;
    }, { container: { launch: json } });
    this.ops.labels[ids.tokenDigest] = { ticker: json.ticker, decimals: json.decimals };
    await this.save();
    return { ...r, ...ids };
  }
  async pools() {
    const all = [];
    for (let round = 0; round < 50; round++) {
      const page = await this.get(round ? `/pools?after=${all.length}` : "/pools", "Pools"),
        items = Array.isArray(page?.pools) ? page.pools : Array.isArray(page) ? page : [];
      all.push(...items);
      if (page?.more !== true || !items.length) break;
    }
    // A pool listed under a token it does not belong to is not shown.
    return all.filter((p) => isHex(p?.tokenAsset) && poolIdOf(this.chainId, p.tokenAsset) === p.poolId);
  }
  /** The pool of a token by its contract address (or by a pool id); null if there is none. */
  async findPool(id) {
    if (!isHex(id)) throw Error("A contract address is 64 characters, 0-9 and a-f");
    for (const poolId of [poolIdOf(this.chainId, id), id]) {
      const r = await this.http.get(`${this.nodeUrl}/pools/${poolId}`);
      if (r.status === 404) continue;
      if (!r.ok) throw Error(`Pool: the node answered with status ${Number(r.status) || 0}`);
      const p = r.data?.pool ?? r.data;
      if (p?.poolId !== poolId || !isHex(p.tokenAsset) || poolIdOf(this.chainId, p.tokenAsset) !== poolId) throw Error("The node answered with a different token. Nothing was selected");
      return p;
    }
    return null;
  }
  async pool(poolId) {
    if (!isHex(poolId)) throw Error("Unknown pool");
    const pool = readPool(await this.get(`/pools/${poolId}`, "Pool"));
    // The pool id commits to the token: a node cannot answer with another one.
    if (pool.poolId !== poolId || poolIdOf(this.chainId, pool.tokenAsset) !== poolId) throw Error("The node answered with a different token");
    return pool;
  }
  /** The wallet's own quote from the pool state the node serves (see market.mjs). */
  async quote({ poolId, side, amountIn, slippageBps = DEFAULT_SLIPPAGE_BPS }) {
    if (!Number.isSafeInteger(slippageBps) || slippageBps < 0 || slippageBps > MAX_SLIPPAGE_BPS) throw Error("Slippage tolerance out of range");
    const pool = await this.pool(poolId),
      q = quotePool(pool, side, this.#amount(amountIn), slippageBps),
      info = this.assetInfo(q.outputAsset);
    if (!this.ops.labels[pool.tokenDigest]) this.ops.labels[pool.tokenDigest] = { ticker: pool.ticker, decimals: pool.decimals };
    return { ...q, ticker: pool.ticker, outputDecimals: info.decimals || (side === "buy" ? pool.decimals : XLH_DECIMALS), inputDecimals: side === "buy" ? XLH_DECIMALS : pool.decimals, publishes: DISCLOSURES.pool };
  }
  /** Pool buy/sell (kinds 4/5). min_out from the wallet's own fresh quote unless given. */
  async poolTrade({ poolId, side, amountIn, slippageBps = DEFAULT_SLIPPAGE_BPS, minOut, ttlBlocks = DEFAULT_POOL_TTL, wait = true }) {
    if (!this.g.market.enabled) throw Error("Markets are not enabled on this chain");
    const q = await this.quote({ poolId, side, amountIn, slippageBps }),
      a = big(q.amountIn),
      min = minOut !== undefined ? this.#amount(minOut, "Minimum output") : big(q.minOut),
      ttl = Math.max(1, Math.min(ttlBlocks, this.g.market.maxIntentTtl ?? 64)),
      expires = this.s.height + ttl,
      inputs = await this.#inputsFor(q.inputAsset, a),
      total = inputs.reduce((t, n) => t + big(n.amount), 0n);
    return this.#single(side === "buy" ? "pool-buy" : "pool-sell", `${side === "buy" ? "Pool order" : "Pool sale"} ${q.ticker ?? ""}`.trim(), inputs, () => {
      const salt = freshSalt(this.random),
        binding = noteBinding(this.chainId, this.owner, salt),
        hint = sealEnvelope(encodePoolHint({ poolId, side, outputAsset: q.outputAsset, owner: this.owner, salt, amountIn: a, minOut: min }), this.keys.kemPublic, this.chainId, this.random),
        b = this.build({
          kind: side === "buy" ? KIND.POOL_BUY : KIND.POOL_SELL, inputs, outputs: total > a ? [this.#self(q.inputAsset, total - a)] : [], expires,
          fields: { market_ref: poolId, value_asset: q.inputAsset, value_amount: a.toString(), min_out: min.toString(), recipient_binding: binding, market_envelope: envelopeHash(this.chainId, 2, hint) },
          witnessFields: { recipient_owner: this.owner, recipient_salt: salt },
        });
      b.envelopes = [...b.envelopes, hint];
      b.after = (op) => this.ops.trades.push({ id: op.id, op: op.id, poolId, side, amountIn: a.toString(), minOut: min.toString(), quoted: q.amountOut, expires, state: "submitted" });
      return b;
    }, { wait });
  }

  // ---- connected sites (web wallet) -------------------------------------------------------
  grantSite(origin, permissions) {
    this.ops.sites[origin] = { origin, permissions: [...new Set(permissions)], grantedAt: Date.now() };
    return this.save();
  }
  revokeSite(origin) {
    delete this.ops.sites[origin];
    return this.save();
  }
  sitePermissions(origin) {
    return this.ops.sites[origin]?.permissions ?? null;
  }

  // ---- backup ----------------------------------------------------------------------------
  backupRecords() {
    const { labels, contacts, issuances, requests, launches, accounts, txNotes, invoices } = this.ops;
    return { labels, contacts, issuances, requests, launches, ...(accounts ? { accounts } : {}), ...(txNotes ? { txNotes } : {}), ...(invoices ? { invoices } : {}) };
  }
}
export { randomDigest };
