// Statement v4 wallet operations, mixed into WalletV4.prototype by wallet-v4.mjs.
//
// A wallet proves only with its own keys. What crosses to a counterparty is an intent,
// output commitments, receipts, journals and ciphertexts: never ask, nk, a KEM secret, the
// opening of an input note or a Merkle path. Every witness is checked with the local copy of
// the relation's rules (wallet-v4-relation.mjs) before the prover is asked for anything.
//
// Phases reported to the caller: preparing -> proving -> submitting -> submitted -> included.
// "submitted" is the node's HTTP acknowledgement. "included" is reported only after this
// wallet found its own nullifiers and output commitments in a block it verified.
//
// Errors raised here carry fixed text and public values only.
import { randomBytes } from "node:crypto";
import {
  KIND,
  ZERO32,
  parseAmount,
  encodeWitness,
  decodeJournal,
  noteBinding,
  envelopeHash,
  assetId,
  issuanceCap,
} from "./v4-codec.mjs";
import { transactionRulesV4 } from "./v4-ledger.mjs";
import { NATIVE_ASSET_ID } from "./v4-native.mjs";
import { printable, fetchJson } from "./wallet-net.mjs";
import { selectNotes } from "./wallet-v3.mjs";
import { parseReceivingCardV4 } from "./wallet-v4-keys.mjs";
import { checkWitnessBytes } from "./wallet-v4-relation.mjs";
import {
  INTENT_TYPE_V4,
  REQUEST_TYPE_V4,
  TERM_FIELDS_V4,
  dummyInputV4,
  makeOutput,
  shuffled,
  sealEnvelope,
  encodePoolHint,
  envelopeBytesOf,
  encodePaymentRequestV4,
  decodePaymentRequestV4,
  encodeMessageV4,
  decodeMessageV4,
  intentKindV4,
  intentBindingV4,
  exchangeIdV4,
  legsV4,
} from "./wallet-v4-note.mjs";

export const STALE_ROOT_RETRIES = 2,
  SPEND_TTL_BLOCKS = 64,
  EXCHANGE_EXPIRY_BLOCKS = 32,
  PAYMENT_REQUEST_BLOCKS = 200,
  // Short by default: a pending intent cannot be withdrawn, only outlived or out-spent.
  DEFAULT_POOL_TTL_BLOCKS = 8,
  // Low by default: the tolerance is what a block producer can take (see DISCLOSURES_V4.slippage).
  DEFAULT_SLIPPAGE_BPS = 50,
  MAX_SLIPPAGE_BPS = 5000;
export const OPEN_OPERATION_STATES = Object.freeze(["proving", "sent", "rejected"]);
const TERMINAL_EXCHANGE = ["included", "cancelled", "expired", "failed"];
const STALE = /Unaccepted or stale root/;

/** What each action makes public. The page shows these sentences unchanged. */
export const DISCLOSURES_V4 = Object.freeze({
  common:
    "Every transaction publishes two nullifiers, two output commitments, two encrypted notes, the anchor root (which shows roughly when this wallet last synchronized), an expiry height, the proof and its time of submission.",
  pay: "A payment publishes nothing else: no asset, no amount, no sender and no recipient. The recipient learns the asset and the amount they receive.",
  issue:
    "Creating an asset publishes its identifier and a salted commitment to its supply. The supply and the holder are not published; that an asset was created is.",
  exchangePrivate:
    "Private exchange: no asset and no quantity is published and there is no tape entry. That a two-party exchange happened is visible. Your counterparty learns both assets, both quantities and your two output commitments.",
  exchangePublic:
    "Public swap: both assets and both quantities are published on the trade tape. No address or account is published. Exact public quantities can be correlated with outside information.",
  launch:
    "A launch permanently publishes every launch parameter (name, ticker, decimals, metadata hash, quote asset, curve supply, virtual quote reserve, fee settings, graduation threshold, launch salt), the derived asset and pool identifiers and the launch fee. Who launched is not published. The parameters cannot be changed afterwards.",
  pool:
    "A pool trade publishes the pool, the side, the exact amount you pay in, your minimum output, the expiry height, the anchor root and a one-time recipient value. At settlement the ledger also publishes the exact amount you receive and the commitment of the note that holds it. No address or account is published. Because that note's exact amount is public, selling or swapping exactly that amount later links the two trades.",
  slippage:
    "One block producer orders transactions. When your trade is large relative to the pool it can trade ahead of you and leave you with only your minimum output: the whole tolerance. The tolerance is the most you can lose this way, so keep it low. A low tolerance makes a refused trade more likely; a refused trade costs proving time, not funds.",
  pending:
    "A submitted pool intent cannot be withdrawn. It stays admissible until its expiry height unless one of its input notes is spent first.",
});

export const emptyOps = () => ({
  locks: [], // { nullifier, op, expires, sent }
  operations: [], // { id, action, state, outputs, nullifiers, expires, height, reason }
  requests: [],
  exchanges: [],
  trades: [],
  launches: [],
  issuances: [],
  labels: {},
  contacts: {},
});

const newId = () => randomBytes(8).toString("hex");
function amountText(value, what) {
  let parsed;
  try {
    if (typeof value !== "string") throw Error();
    parsed = parseAmount(value);
  } catch {
    throw Error(`${what} must be a canonical decimal string`);
  }
  if (parsed <= 0n) throw Error(`${what} must be positive`);
  return parsed;
}
function assetText(value, what) {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value) || value === ZERO32)
    throw Error(`${what} must be a 32-byte asset identifier in lowercase hex`);
  return value;
}
const uncertain = (error) => Object.assign(error, { uncertain: true });

// ---- market wording --------------------------------------------------------------------------
const MARKET_CODES = Object.freeze({
  E_SLIPPAGE: ["slippage", "the pool price moved and the output would be below your minimum"],
  E_EXPIRED: ["expired", "the intent's expiry height had passed"],
  E_WINDOW: ["expired", "the intent's expiry window is not admissible"],
  E_OVERFLOW: ["overflow", "the trade would exceed a pool counter's range"],
  E_OUTPUT_RANGE: ["overflow", "the output would exceed the largest amount a note can hold"],
  E_ASSET: ["asset", "the asset paid in does not match this pool and side"],
  E_POOL: ["unknown-pool", "this pool does not exist"],
  E_AMOUNT: ["amount", "the amount is zero or out of range"],
  E_DUST: ["amount", "the amount is too small: the fee consumes it or the output would be zero"],
  E_SUPPLY: ["supply", "the sale exceeds the circulating supply of the pool"],
  E_INSOLVENT: ["rejected", "the pool cannot pay this output"],
});
/** Category and wording for a market rejection code or a node's refusal text. */
export function classifyMarketFailure(text) {
  const code = /\bE_[A-Z_]+\b/.exec(String(text ?? ""))?.[0] ?? null;
  if (code && MARKET_CODES[code]) return { category: MARKET_CODES[code][0], code, detail: MARKET_CODES[code][1] };
  if (/expired or expiry out of range|Pool intent window out of range/.test(text))
    return { category: "expired", code, detail: "the intent's expiry height had passed" };
  return { category: "rejected", code, detail: printable(String(text ?? "")) || "the node refused it" };
}
/** ceil(quoted × (10000 − bps) / 10000), at least 1: never looser than requested. */
export function minOutFor(quotedOut, toleranceBps) {
  const q = BigInt(quotedOut),
    t = BigInt(toleranceBps),
    min = (q * (10_000n - t) + 9_999n) / 10_000n;
  return (min < 1n ? 1n : min).toString(10);
}

export const v4Operations = {
  // ---- reservations ---------------------------------------------------------------------------
  lockNotes(notes, op, { expires = null, sent = false } = {}) {
    for (const n of notes) this.ops.locks.push({ nullifier: n.nullifier, op, expires, sent });
    this.save();
  },
  unlock(op) {
    const before = this.ops.locks.length;
    this.ops.locks = this.ops.locks.filter((lock) => lock.op !== op);
    if (this.ops.locks.length !== before) this.save();
  },
  markSent(op, expires) {
    for (const lock of this.ops.locks) if (lock.op === op) Object.assign(lock, { sent: true, expires });
  },

  // ---- outputs --------------------------------------------------------------------------------
  ownOutput(asset, amount) {
    return makeOutput(this.chainId, { asset, amount, owner: this.owner, kemPublic: this.kemPublic });
  },

  // ---- bookkeeping of own transactions --------------------------------------------------------
  /**
   * Called for every transaction of every verified block. A wallet transaction is
   * "included" when its two output commitments sit together in one transaction that also
   * spends its input nullifiers; an exchange when exactly the four agreed commitments do.
   */
  matchTransaction(tx, height) {
    for (const op of this.ops.operations) {
      if (!OPEN_OPERATION_STATES.includes(op.state)) continue;
      const at = tx.leaves.indexOf(op.outputs[0]);
      if (at < 0) continue;
      const whole =
        at % 2 === 0 && tx.leaves[at + 1] === op.outputs[1] && op.nullifiers.every((n) => tx.nullifiers.includes(n));
      op.state = whole ? "included" : "failed";
      op.height = height;
      if (!whole) op.reason = "A block contains this wallet's outputs but not the transaction it built";
    }
    for (const record of this.ops.exchanges) {
      if (TERMINAL_EXCHANGE.includes(record.state)) continue;
      if (!tx.leaves.includes(record.outputs[0].commitment)) continue;
      const intent = record.intent,
        agreed = intent.outputsRole0 && intent.outputsRole1 ? [...intent.outputsRole0, ...intent.outputsRole1] : null,
        ok =
          !!agreed &&
          tx.leaves.length === 4 &&
          tx.leaves.join() === agreed.join() &&
          record.inputs.every((i) => tx.nullifiers.includes(i.nullifier));
      record.state = ok ? "included" : "failed";
      record.includedHeight = height;
      if (!ok) record.error = "A block contains this wallet's outputs but not the exchange that was agreed";
    }
  },
  /**
   * Runs after every batch of verified blocks: settles the wallet's own records from what
   * it verified itself, never from a node's or a counterparty's word, and frees
   * reservations only on a definite outcome.
   */
  reconcile() {
    const height = this.s.height,
      spent = (nullifier) => !this.byNullifier.has(nullifier) && this.notes.some((n) => n.nullifier === nullifier);
    for (const op of this.ops.operations) {
      if (op.state === "sent" || op.state === "rejected") {
        const gone = op.nullifiers.some(spent),
          late = Number.isSafeInteger(op.expires) && height >= op.expires;
        if (!gone && !late) continue;
        if (op.state === "sent")
          op.reason = gone
            ? "An input note was spent by another transaction"
            : "Expired: the expiry height passed without inclusion";
        op.state = "failed";
      }
    }
    while (this.ops.operations.length > 200) this.ops.operations.shift();
    for (const record of this.ops.exchanges) {
      if (!TERMINAL_EXCHANGE.includes(record.state)) {
        if (record.inputs.some((i) => spent(i.nullifier))) record.state = "cancelled";
        else if (height >= record.intent.expires) record.state = "expired";
        else continue;
      }
      // Receipts are public but large; they are not kept once the outcome is known.
      record.half = null;
      record.counterHalf = null;
      this.ops.locks = this.ops.locks.filter((lock) => lock.op !== "exchange:" + record.id);
    }
    this.ops.locks = this.ops.locks.filter(
      (lock) => !spent(lock.nullifier) && !(Number.isSafeInteger(lock.expires) && height >= lock.expires),
    );
    for (const request of this.ops.requests) {
      if (request.status !== "open") continue;
      if (this.byLeaf.has(request.commitment)) request.status = "paid";
      else if (height > request.validUntilHeight) request.status = "expired";
    }
    for (const trade of this.ops.trades) {
      if (trade.state === "failed" || (trade.state === "included" && trade.amountOut)) continue;
      const op = this.ops.operations.find((o) => o.id === trade.id);
      if (!op) continue;
      if (op.state === "included") {
        const note = this.notes.find((n) => n.source === "pool" && n.salt === trade.salt);
        trade.state = "included";
        trade.height = op.height;
        trade.failure = null;
        if (note) trade.amountOut = note.amount;
      } else if (op.state === "failed" && trade.state !== "failed") {
        trade.state = "failed";
        trade.failure ??= { category: "expired", detail: printable(op.reason ?? "") };
      }
    }
    for (const launch of this.ops.launches) {
      if (launch.state !== "submitted") continue;
      const op = this.ops.operations.find((o) => o.id === launch.id);
      if (op?.state === "included") Object.assign(launch, { state: "live", height: op.height });
      else if (op?.state === "failed") launch.state = "failed";
    }
  },

  // ---- proving and submitting -----------------------------------------------------------------
  /**
   * Builds the witness for one proof against the newest verified root, runs the local
   * relation checks and asks the prover. `notes` are this wallet's input notes (0-2);
   * `outputs` exactly two sealed outputs in their final order.
   */
  async proveStatement({ kind, role = 0, expires, notes, outputs, pub = {}, priv = {} }) {
    if (notes.some((n) => n.spentHeight !== null)) throw Error("An input note was already spent");
    const hex = (b) => b.toString("hex"),
      keys = this.store.keys,
      root = this.tree.rootHex();
    let inputs = notes.map((n) => ({
      witness: {
        note: { asset: n.asset, amount: n.amount, owner: n.owner, salt: n.salt },
        ask: keys.ask,
        nk: keys.nk,
        index: n.position,
        path: this.tree.path(n.position).map(hex),
      },
      nullifier: n.nullifier,
    }));
    while (inputs.length < 2) inputs.push(dummyInputV4(this.chainId));
    inputs = shuffled(inputs);
    const statement = {
        version: 4,
        kind,
        role,
        expires: String(expires),
        chain: this.chainId,
        domain: this.domain,
        root,
        nullifiers: inputs.map((i) => i.nullifier),
        outputs: outputs.map((o) => o.commitment),
        envelopes: outputs.map((o, j) => hex(envelopeHash(this.chainId, j, o.envelope, this.genesis.envelopeBytes))),
        fee_asset: ZERO32,
        fee_amount: "0",
        issuance_asset: ZERO32,
        issuance_cap: ZERO32,
        exchange_binding: ZERO32,
        swap_asset_a: ZERO32,
        swap_amount_a: "0",
        swap_asset_b: ZERO32,
        swap_amount_b: "0",
        market_ref: ZERO32,
        value_asset: ZERO32,
        value_amount: "0",
        min_out: "0",
        recipient_binding: ZERO32,
        market_envelope: ZERO32,
        ...pub,
      },
      witness = {
        public: statement,
        inputs: inputs.map((i) => i.witness),
        outputs: outputs.map((o) => o.note),
        issuance_secret: ZERO32,
        issuance_supply: "0",
        issuance_salt: ZERO32,
        terms: { asset_a: ZERO32, amount_a: "0", asset_b: ZERO32, amount_b: "0", counter_outputs: [ZERO32, ZERO32], nonce: ZERO32 },
        recipient_owner: ZERO32,
        recipient_salt: ZERO32,
        ...priv,
      };
    let wire, reason;
    try {
      wire = encodeWitness(witness);
      reason = checkWitnessBytes(wire);
    } catch {
      reason = "malformed witness";
    }
    if (reason !== null) throw Error(`Local pre-check of the statement failed: ${reason}`);
    const journal = wire.subarray(4, 672).toString("hex");
    this.status = "Generating a proof locally";
    this.phase("proving");
    const started = Date.now();
    let proved;
    try {
      proved = await this.prover("prove", witness, { version: 4, imageId: this.imageId });
    } finally {
      wire.fill(0);
    }
    if (!proved || proved.imageId !== this.imageId) throw Error("Wrong proof image");
    if (typeof proved.proof !== "string" || !proved.proof) throw Error("Prover returned no proof");
    if (proved.proof.length > this.genesis.limits.maxProofChars) throw Error("Prover returned an oversized proof");
    if (proved.journal !== journal) throw Error("Prover returned a different statement");
    return { proof: proved.proof, journal, root, proofSeconds: (Date.now() - started) / 1000, metrics: proved.metrics };
  },
  async postTransaction(transaction) {
    this.status = "Submitting proof and encrypted outputs";
    this.phase("submitting");
    let response;
    try {
      response = await fetchJson(this.fetchImpl, this.node + "/transactions", {
        timeoutMs: this.limits.submitTimeoutMs,
        maxBytes: this.limits.maxSubmitResponseBytes,
        what: "Transaction submission",
        init: { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(transaction) },
      });
    } catch (error) {
      // No answer: the transaction may or may not be included. Never resubmit automatically.
      throw uncertain(error);
    }
    const data = response.data && typeof response.data === "object" ? response.data : {};
    return { ok: response.ok, reason: response.ok ? null : printable(data.error) || "Transaction rejected" };
  },
  unseen(error) {
    return uncertain(
      Error(
        `The node acknowledged the transaction, but the wallet has not seen it in a block it verified (${error.message}). Do not treat it as settled and do not resubmit; synchronize first`,
      ),
    );
  },
  /**
   * One single-proof transaction (SPEND, ISSUANCE, LAUNCH, POOL_BUY, POOL_SELL). A
   * submission refused for a stale root is rebuilt against a fresh root and proven again.
   * A definite refusal throws an error with `rejected: true`; a lost answer one with
   * `uncertain: true` (reservations then stay until the chain decides).
   */
  async single({ action, kind, notes, outputs, pub, priv, ttl = SPEND_TTL_BLOCKS, slot2 = null, launch = null, opId = newId(), lockOp = null }) {
    const op = {
      id: opId,
      action,
      state: "proving",
      outputs: outputs.map((o) => o.commitment),
      nullifiers: notes.map((n) => n.nullifier),
      expires: null,
      created: this.s.height,
    };
    this.ops.operations.push(op);
    let acknowledged = false;
    try {
      for (let attempt = 0; ; attempt++) {
        op.expires = this.s.height + Math.min(ttl, this.genesis.expiryMax);
        op.state = "proving";
        this.save();
        const proved = await this.proveStatement({ kind, expires: op.expires, notes, outputs, pub, priv });
        op.state = "sent";
        if (lockOp) this.markSent(lockOp, op.expires);
        this.save();
        const sent = await this.postTransaction({
          proofs: [proved.proof],
          journals: [proved.journal],
          envelopes: [...outputs.map((o) => o.envelope), ...(slot2 ? [slot2] : [])],
          ...(launch ? { launch } : {}),
        });
        if (!sent.ok) {
          if (attempt < STALE_ROOT_RETRIES && STALE.test(sent.reason)) {
            await this.sync();
            this.phase("preparing");
            continue;
          }
          // The intent stays watched until its expiry: a node that refused it could still
          // include it later, and the wallet must then recognise its own transaction.
          op.state = "rejected";
          op.reason = sent.reason;
          this.save();
          throw Object.assign(Error(sent.reason), { rejected: true });
        }
        acknowledged = true;
        this.status = "Submitted; waiting to see it in a verified block";
        this.phase("submitted");
        await this.sync();
        if (op.state !== "included") throw Error("the node has not served a block containing it");
        this.status = "Ready";
        this.phase("included", { height: op.height });
        return {
          id: op.id,
          height: op.height,
          commitment: this.s.window.find((w) => w.height === op.height)?.commitment ?? null,
          proofSeconds: proved.proofSeconds,
          proofChars: proved.proof.length,
          proofAttempts: attempt + 1,
          metrics: proved.metrics,
        };
      }
    } catch (error) {
      this.status = "Operation failed; synchronize before retrying";
      if (!error.uncertain && !acknowledged && op.state === "proving") op.state = "failed";
      this.save();
      if (acknowledged && !error.uncertain) throw this.unseen(error);
      throw error;
    }
  },
  /**
   * Selects and reserves inputs for `quantity` of `asset`. When no two notes cover it, merges
   * notes first (one self-payment proof each) and reports how many merges were needed.
   */
  async fund(asset, quantity, lockOp, { lock = {}, fold = true } = {}) {
    let merges = 0;
    for (;;) {
      const candidates = this.spendable(asset).map((note) => ({ amount: BigInt(note.amount), note })),
        plan = selectNotes(candidates, quantity, { fold });
      if (plan.inputs) {
        const notes = plan.inputs.map((n) => n.note);
        this.lockNotes(notes, lockOp, lock);
        return { notes, total: plan.inputs.reduce((sum, n) => sum + n.amount, 0n), merges };
      }
      this.phase("preparing", { merges: plan.merges });
      const pair = plan.merge.map((n) => n.note),
        mergeOp = "merge:" + newId();
      this.lockNotes(pair, mergeOp);
      try {
        await this.single({
          action: "merge",
          kind: KIND.SPEND,
          notes: pair,
          outputs: shuffled([this.ownOutput(asset, plan.merge[0].amount + plan.merge[1].amount), this.ownOutput(ZERO32, 0n)]),
          lockOp: mergeOp,
        });
        this.unlock(mergeOp);
      } catch (error) {
        if (!error.uncertain) this.unlock(mergeOp);
        throw error;
      }
      merges++;
    }
  },
  /** Runs `work(funded, lockOp)` with reserved inputs; frees them unless the outcome is unknown. */
  async withFunds(asset, quantity, work, options) {
    const lockOp = "op:" + newId(),
      funded = await this.fund(asset, quantity, lockOp, options);
    try {
      const result = await work(funded, lockOp);
      this.unlock(lockOp);
      return { ...result, preparatoryProofs: funded.merges };
    } catch (error) {
      if (!error.uncertain) this.unlock(lockOp);
      throw error;
    }
  },

  // ---- issuance -------------------------------------------------------------------------------
  /** Creates a plain asset with a hidden supply, minted to this wallet. */
  async issue(ticker, supply) {
    if (typeof ticker !== "string" || !/^[A-Z][A-Z0-9]{1,11}$/.test(ticker))
      throw Error("Use a 2-12 character ticker (A-Z, 0-9, letter first)");
    const quantity = amountText(supply, "Supply");
    await this.sync();
    const secret = randomBytes(32).toString("hex"),
      salt = randomBytes(32).toString("hex"),
      asset = assetId(this.chainId, secret).toString("hex");
    // Recorded before anything is sent: the issuance secret and salt cannot be rebuilt.
    this.ops.issuances.push({ asset, ticker, supply: quantity.toString(10), secret, salt });
    this.ops.labels[asset] = ticker;
    this.save();
    const result = await this.single({
      action: "issue",
      kind: KIND.ISSUANCE,
      notes: [],
      outputs: shuffled([this.ownOutput(asset, quantity), this.ownOutput(ZERO32, 0n)]),
      pub: { issuance_asset: asset, issuance_cap: issuanceCap(asset, quantity, salt).toString("hex") },
      priv: { issuance_secret: secret, issuance_supply: quantity.toString(10), issuance_salt: salt },
    });
    return { ...result, asset, ticker };
  },

  // ---- contacts, payment requests, payments ---------------------------------------------------
  importContact(card, { alias } = {}) {
    const parsed = parseReceivingCardV4(this.genesis, card),
      name = alias ?? parsed.name;
    if (typeof name !== "string" || !/^[A-Za-z][A-Za-z0-9_-]{0,31}$/.test(name)) throw Error("Invalid contact name");
    if (parsed.owner === this.owner) throw Error("This is this wallet's own receiving card");
    this.ops.contacts[name] = parsed;
    this.save();
    return { name, owner: parsed.owner };
  },
  /**
   * The recipient fixes the note (salt, hence the commitment) and encrypts it to itself, so
   * a payer needs nothing but the request and cannot make the note unspendable.
   */
  async createPaymentRequest(asset, amount, { validBlocks = PAYMENT_REQUEST_BLOCKS } = {}) {
    assetText(asset, "Asset");
    const quantity = amountText(amount, "Amount");
    if (!Number.isSafeInteger(validBlocks) || validBlocks < 1 || validBlocks > 100000) throw Error("Invalid request validity");
    await this.sync();
    const output = this.ownOutput(asset, quantity),
      request = {
        type: REQUEST_TYPE_V4,
        chainId: this.chainId,
        genesisHash: this.genesisHash,
        ...output.note,
        commitment: output.commitment,
        envelope: output.envelope,
        requestId: randomBytes(16).toString("hex"),
        validUntilHeight: this.s.height + validBlocks,
      };
    this.ops.requests.push({
      requestId: request.requestId,
      asset,
      amount: output.note.amount,
      commitment: output.commitment,
      validUntilHeight: request.validUntilHeight,
      status: "open",
    });
    this.save();
    return { requestId: request.requestId, request: encodePaymentRequestV4(request) };
  },
  /**
   * Pays with change. Either `request` (a payment request) or `to` (a contact name or a
   * receiving card) with `asset` and `amount`.
   */
  async pay({ request, to, asset, amount } = {}) {
    let recipient, quantity;
    if (request !== undefined) {
      const r = decodePaymentRequestV4(request);
      if (r.chainId !== this.chainId || r.genesisHash !== this.genesisHash)
        throw Error("Payment request belongs to a different chain");
      await this.sync();
      if (r.validUntilHeight < this.s.height + 1) throw Error("Payment request is no longer valid");
      if (this.ops.requests.some((own) => own.commitment === r.commitment))
        throw Error("This is this wallet's own payment request");
      asset = r.asset;
      quantity = BigInt(r.amount);
      const fixed = {
        note: { asset: r.asset, amount: r.amount, owner: r.owner, salt: r.salt },
        commitment: r.commitment,
        envelope: r.envelope,
      };
      recipient = () => fixed;
    } else {
      const card = Object.hasOwn(this.ops.contacts, to) ? this.ops.contacts[to] : parseReceivingCardV4(this.genesis, to);
      if (card.owner === this.owner) throw Error("Invalid payment: the recipient is this wallet");
      assetText(asset, "Asset");
      quantity = amountText(amount, "Amount");
      await this.sync();
      recipient = () => makeOutput(this.chainId, { asset, amount: quantity, owner: card.owner, kemPublic: card.kemPublic });
    }
    return this.withFunds(asset, quantity, (funded, lockOp) =>
      this.single({
        action: "pay",
        kind: KIND.SPEND,
        notes: funded.notes,
        outputs: shuffled([recipient(), this.ownOutput(asset, funded.total - quantity)]),
        lockOp,
      }),
    );
  },

  /**
   * Splits this wallet's own funds: one SPEND whose two outputs are both this wallet's, one of
   * exactly `amount` and one with the rest of the inputs. Used to move part of a large note
   * (a 10^16 base-unit XLH genesis note) without paying anyone. Publishes what a payment does.
   */
  async split({ asset, amount } = {}) {
    assetText(asset, "Asset");
    const quantity = amountText(amount, "Amount");
    await this.sync();
    return this.withFunds(asset, quantity, (funded, lockOp) => {
      if (funded.total === quantity) throw Error("Nothing to split: the selected notes hold exactly that amount");
      return this.single({
        action: "split",
        kind: KIND.SPEND,
        notes: funded.notes,
        outputs: shuffled([this.ownOutput(asset, quantity), this.ownOutput(asset, funded.total - quantity)]),
        lockOp,
      });
    });
  },

  // ---- two-party exchange -----------------------------------------------------------------------
  findExchange(id) {
    const record = typeof id === "string" ? this.ops.exchanges.find((x) => x.id === id) : null;
    if (!record) throw Error("Unknown exchange");
    return record;
  },
  exchangeSummary(record) {
    const { give, take } = legsV4(record.intent, record.myRole),
      open = !TERMINAL_EXCHANGE.includes(record.state);
    return {
      id: record.id,
      party: record.role,
      kind: record.intent.kind,
      state: record.state,
      give: { asset: give.asset, amount: give.amount.toString(10) },
      take: { asset: take.asset, amount: take.amount.toString(10) },
      expires: record.intent.expires,
      blocksLeft: open ? Math.max(0, record.intent.expires - this.s.height) : 0,
      // True once this wallet's proven half has been handed out: only inclusion, expiry or an
      // on-chain spend of one of its inputs ends the commitment.
      released: record.released,
      ...(record.includedHeight ? { height: record.includedHeight } : {}),
      ...(record.error ? { error: record.error } : {}),
      disclosure: record.intent.kind === "public" ? DISCLOSURES_V4.exchangePublic : DISCLOSURES_V4.exchangePrivate,
    };
  },
  exchangeList() {
    return this.ops.exchanges.map((record) => this.exchangeSummary(record));
  },
  checkIntentChain(intent) {
    if (intent.chainId !== this.chainId || intent.genesisHash !== this.genesisHash)
      throw Error("Offer belongs to a different chain");
    if (intent.proofImageId !== this.imageId) throw Error("Offer expects a different proof image than this chain's");
  },
  /** Reads an offer without changing anything: what this wallet would give, take and disclose. */
  async inspectOffer(text) {
    const message = decodeMessageV4(text);
    if (message.step !== "PROPOSE") throw Error("This message is not a new offer");
    await this.sync();
    const intent = message.intent;
    this.checkIntentChain(intent);
    const { give, take } = legsV4(intent, 1 - intent.initiatorRole);
    return {
      id: exchangeIdV4(intent.nonce),
      kind: intent.kind,
      give: { asset: give.asset, amount: give.amount.toString(10) },
      take: { asset: take.asset, amount: take.amount.toString(10) },
      expires: intent.expires,
      blocksLeft: Math.max(0, intent.expires - this.s.height),
      disclosure: intent.kind === "public" ? DISCLOSURES_V4.exchangePublic : DISCLOSURES_V4.exchangePrivate,
    };
  },
  /** Reserves inputs and creates this party's two output notes for an intent. */
  async openExchange({ id, role, myRole, intent, state }) {
    const { give, take } = legsV4(intent, myRole),
      lockOp = "exchange:" + id,
      // No opportunistic second input: every input of a half stays encumbered until the
      // exchange settles, expires or is cancelled.
      funded = await this.fund(give.asset, give.amount, lockOp, { lock: { expires: intent.expires, sent: true }, fold: false });
    try {
      if (intent.expires < this.s.height + 2) throw Error("The offer would expire before it could settle");
      const outputs = shuffled([this.ownOutput(take.asset, take.amount), this.ownOutput(give.asset, funded.total - give.amount)]),
        mine = outputs.map((o) => o.commitment),
        other = intent[`outputsRole${1 - myRole}`];
      if (other && mine.some((c) => other.includes(c))) throw Error("Offer output commitments must be distinct");
      const record = {
        id,
        role,
        myRole,
        state,
        intent: { ...intent, [`outputsRole${myRole}`]: mine },
        binding: null,
        inputs: funded.notes.map((n) => ({ leaf: n.leaf, nullifier: n.nullifier })),
        outputs,
        half: null,
        counterHalf: null,
        released: false,
        created: this.s.height,
      };
      this.ops.exchanges.push(record);
      this.save();
      return record;
    } catch (error) {
      this.unlock(lockOp);
      throw error;
    }
  },
  /** Initiator: creates an offer. Returns the PROPOSE message to hand to the counterparty. */
  async createOffer({ kind, giveAsset, giveAmount, takeAsset, takeAmount, expiryBlocks = EXCHANGE_EXPIRY_BLOCKS } = {}) {
    if (kind !== "public" && kind !== "private") throw Error("Offer kind must be private or public");
    assetText(giveAsset, "Asset given");
    assetText(takeAsset, "Asset taken");
    if (giveAsset === takeAsset) throw Error("An exchange needs two different assets");
    const give = amountText(giveAmount, "Amount given"),
      take = amountText(takeAmount, "Amount taken");
    if (!Number.isSafeInteger(expiryBlocks) || expiryBlocks < 2 || expiryBlocks > this.genesis.expiryMax)
      throw Error(`Offer expiry must be between 2 and ${this.genesis.expiryMax} blocks`);
    await this.sync();
    const nonce = randomBytes(32).toString("hex"),
      record = await this.openExchange({
        id: exchangeIdV4(nonce),
        role: "initiator",
        myRole: 0,
        state: "proposed",
        intent: {
          type: INTENT_TYPE_V4,
          chainId: this.chainId,
          genesisHash: this.genesisHash,
          statementVersion: 4,
          proofImageId: this.imageId,
          kind,
          assetA: giveAsset,
          amountA: give.toString(10),
          assetB: takeAsset,
          amountB: take.toString(10),
          initiatorRole: 0,
          expires: this.s.height + expiryBlocks,
          nonce,
          outputsRole0: null,
          outputsRole1: null,
        },
      });
    return { ...this.exchangeSummary(record), message: encodeMessageV4("PROPOSE", record.intent) };
  },
  /**
   * Responder: accepts an offer, proves ONLY its own half and returns the ACCEPT message.
   * `expect`, when given, is what the operator reviewed; any difference refuses the offer
   * before anything is reserved.
   */
  async acceptOffer(text, expect) {
    const message = decodeMessageV4(text);
    if (message.step !== "PROPOSE") throw Error("This message is not a new offer");
    await this.sync();
    const intent = message.intent,
      height = this.s.height,
      id = exchangeIdV4(intent.nonce),
      myRole = 1 - intent.initiatorRole;
    this.checkIntentChain(intent);
    if (intent.expires < height + 2 || intent.expires > height + this.genesis.expiryMax)
      throw Error("Offer has expired or its expiry is out of range");
    if (this.ops.exchanges.some((x) => x.id === id)) throw Error("This wallet already holds this offer");
    const { give, take } = legsV4(intent, myRole);
    if (
      expect !== undefined &&
      !(
        expect &&
        expect.kind === intent.kind &&
        expect.giveAsset === give.asset &&
        expect.giveAmount === give.amount.toString(10) &&
        expect.takeAsset === take.asset &&
        expect.takeAmount === take.amount.toString(10)
      )
    )
      throw Error("Offer terms differ from the terms that were reviewed");
    const record = await this.openExchange({ id, role: "responder", myRole, intent, state: "accepted" });
    record.binding = intentBindingV4(record.intent, this.domain);
    this.save();
    await this.proveHalf(record);
    return this.exchangeMessage(id);
  },
  /** Proves this wallet's half of an exchange against the newest verified root. */
  async proveHalf(record) {
    const intent = record.intent;
    if (intent.expires < this.s.height + 1) throw Error("The offer has expired");
    const notes = record.inputs.map((ref) => this.byNullifier.get(ref.nullifier));
    if (notes.some((n) => !n)) throw Error("An input reserved for this exchange is no longer available");
    const proved = await this.proveStatement({
      kind: intentKindV4(intent),
      role: record.myRole,
      expires: intent.expires,
      notes,
      outputs: record.outputs,
      pub: {
        exchange_binding: record.binding,
        ...(intent.kind === "public"
          ? { swap_asset_a: intent.assetA, swap_amount_a: intent.amountA, swap_asset_b: intent.assetB, swap_amount_b: intent.amountB }
          : {}),
      },
      priv: {
        terms: {
          asset_a: intent.assetA,
          amount_a: intent.amountA,
          asset_b: intent.assetB,
          amount_b: intent.amountB,
          counter_outputs: intent[`outputsRole${1 - record.myRole}`],
          nonce: intent.nonce,
        },
      },
    });
    record.half = {
      proof: proved.proof,
      journal: proved.journal,
      envelopes: record.outputs.map((o) => o.envelope),
      root: proved.root,
    };
    record.proofSeconds = proved.proofSeconds;
    this.save();
    this.status = "Ready";
    return record.half;
  },
  /**
   * The message this wallet should hand to its counterparty next. Handing out a message
   * that carries a proven half commits this wallet's inputs until settlement, expiry or an
   * on-chain cancellation. After a restart a missing half is proven again.
   */
  async exchangeMessage(id) {
    const record = this.findExchange(id);
    if (TERMINAL_EXCHANGE.includes(record.state)) throw Error(`This exchange is already ${record.state}`);
    if (record.state === "proposed")
      return { ...this.exchangeSummary(record), message: encodeMessageV4("PROPOSE", record.intent) };
    if (!record.half) {
      await this.sync();
      if (TERMINAL_EXCHANGE.includes(record.state)) throw Error(`This exchange is already ${record.state}`);
      await this.proveHalf(record);
    }
    record.released = true;
    this.save();
    return {
      ...this.exchangeSummary(record),
      message: encodeMessageV4(record.role === "responder" ? "ACCEPT" : "HALF", record.intent, record.half),
    };
  },
  /**
   * Verifies a counterparty's half with this wallet's own verifier and checks that it is
   * the half of THIS agreement. Returns the verified statement.
   */
  async verifyCounterHalf(record, half) {
    const refused = (why) => Error(`The counterparty's half was refused: ${why}`),
      intent = record.intent,
      theirRole = 1 - record.myRole;
    let statement;
    try {
      const verdict = await this.verifier("verify", { proof: half.proof }, { version: 4, imageId: this.imageId });
      if (!verdict || verdict.verified !== true || verdict.imageId !== this.imageId || verdict.journal !== half.journal)
        throw Error();
      statement = decodeJournal(verdict.journal);
    } catch {
      throw refused("its proof did not verify under this chain's proof image");
    }
    if (statement.version !== 4 || statement.chain !== this.chainId || statement.domain !== this.domain)
      throw refused("it was made for a different chain");
    if (statement.kind !== intentKindV4(intent) || statement.role !== theirRole) throw refused("it has the wrong kind or role");
    if (statement.exchange_binding !== record.binding) throw refused("it is bound to different terms or outputs");
    if (statement.expires !== String(intent.expires)) throw refused("it has a different expiry");
    if (statement.outputs.join() !== intent[`outputsRole${theirRole}`].join())
      throw refused("it creates different outputs than agreed");
    if (
      intent.kind === "public" &&
      (statement.swap_asset_a !== intent.assetA ||
        statement.swap_amount_a !== intent.amountA ||
        statement.swap_asset_b !== intent.assetB ||
        statement.swap_amount_b !== intent.amountB)
    )
      throw refused("it discloses different terms");
    if (statement.fee_asset !== ZERO32 || statement.fee_amount !== "0") throw refused("it carries a fee");
    for (let j = 0; j < 2; j++) {
      const envelope = envelopeBytesOf(half.envelopes[j], this.chainId);
      if (!envelope || envelopeHash(this.chainId, j, envelope).toString("hex") !== statement.envelopes[j])
        throw refused("its envelopes do not match its proof");
    }
    if (!this.acceptedRoots().has(statement.root))
      throw refused("it was proven against a root this wallet does not know as accepted; ask the counterparty to prove again");
    return statement;
  },
  /**
   * Takes the counterparty's ACCEPT or HALF message: checks it against the offer this
   * wallet holds, verifies their half, proves this wallet's own half and submits both in
   * one request.
   */
  async completeExchange(text) {
    const message = decodeMessageV4(text);
    if (message.step === "PROPOSE") throw Error("This is a new offer, not a reply to one");
    await this.sync();
    const intent = message.intent,
      record = this.ops.exchanges.find((x) => x.id === exchangeIdV4(intent.nonce));
    if (!record) throw Error("This wallet did not create or accept this offer");
    const mine = `outputsRole${record.myRole}`,
      theirs = `outputsRole${1 - record.myRole}`;
    if (record.state === "included") return this.exchangeSummary(record);
    if (TERMINAL_EXCHANGE.includes(record.state)) throw Error(`This exchange is already ${record.state}`);
    if (TERM_FIELDS_V4.some((field) => record.intent[field] !== intent[field]))
      throw Error("The counterparty's message changes the agreed terms");
    if (intent[mine].join() !== record.intent[mine].join())
      throw Error("The counterparty's message changes this wallet's output commitments");
    if (record.intent[theirs] && intent[theirs].join() !== record.intent[theirs].join())
      throw Error("The counterparty's message changes the counterparty's agreed output commitments");
    if (intent.expires < this.s.height + 1) throw Error("The offer has expired");
    const binding = intentBindingV4(intent, this.domain),
      statement = await this.verifyCounterHalf({ ...record, intent, binding }, message.half);
    // Only now is the counterparty's pair recorded: a refused reply changes nothing.
    record.intent = { ...record.intent, [theirs]: [...intent[theirs]] };
    record.binding = binding;
    record.counterHalf = {
      proof: message.half.proof,
      journal: message.half.journal,
      envelopes: [...message.half.envelopes],
    };
    if (record.state === "proposed") record.state = "agreed";
    this.save();
    return this.settleExchange(record, statement);
  },
  async settleExchange(record, counterStatement) {
    let acknowledged = false;
    try {
      for (let attempt = 0; ; attempt++) {
        if (!record.half || !this.acceptedRoots().has(record.half.root)) await this.proveHalf(record);
        const own = decodeJournal(record.half.journal),
          halves = record.myRole === 0 ? [record.half, record.counterHalf] : [record.counterHalf, record.half];
        // The ledger's own state-independent pairing rules, before anything is sent.
        transactionRulesV4(record.myRole === 0 ? [own, counterStatement] : [counterStatement, own]);
        record.released = true;
        this.save();
        const sent = await this.postTransaction({
          proofs: halves.map((h) => h.proof),
          journals: halves.map((h) => h.journal),
          envelopes: halves.flatMap((h) => h.envelopes),
        });
        if (!sent.ok) {
          await this.sync();
          if (record.state === "included") break; // the counterparty submitted the same pair
          if (TERMINAL_EXCHANGE.includes(record.state)) throw Error(`This exchange is already ${record.state}`);
          if (attempt < STALE_ROOT_RETRIES && STALE.test(sent.reason)) {
            if (!this.acceptedRoots().has(counterStatement.root))
              throw Error("The counterparty's half was proven against a root that is no longer accepted; ask the counterparty to prove again");
            record.half = null;
            this.phase("preparing");
            continue;
          }
          throw Error(sent.reason);
        }
        acknowledged = true;
        this.status = "Submitted; waiting to see it in a verified block";
        this.phase("submitted");
        await this.sync();
        if (record.state !== "included")
          throw Error(record.error || "the node has not served a block containing the agreed exchange");
        break;
      }
      this.status = "Ready";
      this.phase("included", { height: record.includedHeight });
      return { ...this.exchangeSummary(record), proofSeconds: record.proofSeconds };
    } catch (error) {
      this.status = "Operation failed; synchronize before retrying";
      if (acknowledged && !error.uncertain) throw this.unseen(error);
      throw error;
    }
  },
  /**
   * Cancels an open exchange. If no proven half has left this wallet, the reservation is
   * simply dropped. Otherwise one reserved input is spent to this wallet itself, which makes
   * every half that used it unusable. If the exchange is included first, the cancellation
   * fails harmlessly and the exchange stands; whichever happened is reported.
   */
  async cancelExchange(id) {
    const record = this.findExchange(id);
    await this.sync();
    if (TERMINAL_EXCHANGE.includes(record.state)) return this.exchangeSummary(record);
    if (!record.released) {
      record.state = "cancelled";
      record.half = null;
      record.counterHalf = null;
      this.unlock("exchange:" + id);
      this.save();
      return this.exchangeSummary(record);
    }
    const note = this.byNullifier.get(record.inputs[0].nullifier);
    if (!note) throw Error("An input reserved for this exchange is no longer available");
    let result;
    try {
      result = await this.single({
        action: "cancel-exchange",
        kind: KIND.SPEND,
        notes: [note],
        outputs: shuffled([this.ownOutput(note.asset, BigInt(note.amount)), this.ownOutput(ZERO32, 0n)]),
      });
    } catch (error) {
      try {
        await this.sync();
      } catch {
        /* The original failure is reported below. */
      }
      if (record.state === "included") return this.exchangeSummary(record);
      throw error;
    }
    return { ...this.exchangeSummary(record), cancelHeight: result.height };
  },

  // ---- markets: public state ------------------------------------------------------------------
  requireMarket() {
    if (!this.market) throw Error("Markets are not enabled on this chain");
    return this.market;
  },
  /**
   * The node's market state, accepted only if its root equals the market root in the
   * newest header this wallet verified. Returns { state: null } before the first block.
   */
  async verifiedMarket() {
    const market = this.requireMarket();
    for (let attempt = 0; attempt < 3; attempt++) {
      await this.sync();
      if (this.s.height === 0) return { state: null, height: 0, marketRoot: null };
      const served = await this.get("/market", { what: "Market state" });
      let state, root;
      try {
        state = market.deserializeMarketState(served?.state);
        root = market.marketRoot(state);
      } catch {
        throw Error("The node served a malformed market state");
      }
      if (root === this.s.window.at(-1).marketRoot) return { state, height: this.s.height, marketRoot: root };
    }
    throw Error("The node's market state does not match the block this wallet verified; synchronize and retry");
  },
  async pools() {
    const { state, height, marketRoot } = await this.verifiedMarket();
    return { height, marketRoot, verified: true, pools: state ? this.market.listPools(state) : [] };
  },
  async pool(poolId) {
    const { state, height, marketRoot } = await this.verifiedMarket(),
      pool = state && /^[0-9a-f]{64}$/.test(String(poolId)) ? this.market.getPool(state, poolId) : null;
    if (!pool) throw Error("Unknown pool");
    return { height, marketRoot, verified: true, pool };
  },
  async launchList() {
    const { state, height, marketRoot } = await this.verifiedMarket(),
      launches = state && typeof this.market.listLaunches === "function" ? this.market.listLaunches(state) : [];
    return { height, marketRoot, verified: true, launches };
  },
  /**
   * A quote computed locally from the verified pool state. It describes that exact state;
   * it is not a price promise. `minOut` is what the intent would carry for `slippageBps`.
   */
  async quote({ poolId, side, amountIn, slippageBps = DEFAULT_SLIPPAGE_BPS } = {}) {
    if (side !== "buy" && side !== "sell") throw Error('Side must be "buy" or "sell"');
    assetText(poolId, "Pool");
    amountText(amountIn, "Amount");
    if (!Number.isSafeInteger(slippageBps) || slippageBps < 0 || slippageBps > MAX_SLIPPAGE_BPS)
      throw Error(`Slippage tolerance must be between 0 and ${MAX_SLIPPAGE_BPS} basis points`);
    const { state, height, marketRoot } = await this.verifiedMarket();
    if (!state) throw Error("Unknown pool");
    let q;
    try {
      q = this.market.quote(state, { poolId, side, amountIn });
    } catch (error) {
      const failure = classifyMarketFailure(error?.code ?? error?.message);
      throw Object.assign(Error(`No quote: ${failure.detail}`), { failure });
    }
    return {
      ...q,
      height,
      marketRoot,
      slippageBps,
      minOut: minOutFor(q.amountOut, slippageBps),
      defaultSlippageBps: DEFAULT_SLIPPAGE_BPS,
      ttlBlocks: Math.min(DEFAULT_POOL_TTL_BLOCKS, this.genesis.market.maxIntentTtl),
      maxIntentTtl: this.genesis.market.maxIntentTtl,
      publishes: DISCLOSURES_V4.pool,
      slippageNotice: DISCLOSURES_V4.slippage,
      pendingNotice: DISCLOSURES_V4.pending,
    };
  },
  tradeSummary(trade) {
    const { salt, ...publicPart } = trade;
    return publicPart;
  },

  // ---- markets: pool trade ----------------------------------------------------------------------
  /**
   * POOL_BUY / POOL_SELL. Pays exactly `amountIn`, change comes back as a private note, and
   * the ledger creates the output note for a fresh recipient binding whose opening this
   * wallet stores in the slot-2 envelope (encrypted to itself), so the note can be found
   * again after a restore. A refusal (slippage, expiry, ...) frees the reserved notes and
   * throws an error whose `failure.category` names the reason.
   */
  async poolTrade({ poolId, side, amountIn, slippageBps = DEFAULT_SLIPPAGE_BPS, minOut, ttlBlocks } = {}) {
    const quantity = amountText(amountIn, "Amount"),
      maxTtl = this.genesis.market.maxIntentTtl,
      ttl = ttlBlocks ?? Math.min(DEFAULT_POOL_TTL_BLOCKS, maxTtl);
    if (!Number.isSafeInteger(ttl) || ttl < 1 || ttl > maxTtl)
      throw Error(`The intent lifetime must be between 1 and ${maxTtl} blocks`);
    const q = await this.quote({ poolId, side, amountIn, slippageBps }),
      floor = minOut === undefined ? BigInt(q.minOut) : amountText(minOut, "Minimum output"),
      opId = newId(),
      salt = randomBytes(32).toString("hex"), // fresh for every trade (FORMAT.md 8.11)
      binding = noteBinding(this.chainId, this.owner, salt).toString("hex"),
      slot2 = sealEnvelope(
        encodePoolHint({
          poolId,
          side,
          outputAsset: q.outputAsset,
          owner: this.owner,
          salt,
          amountIn: quantity,
          minOut: floor,
        }),
        this.kemPublic,
        this.chainId,
      ),
      trade = {
        id: opId,
        poolId,
        side,
        inputAsset: q.inputAsset,
        outputAsset: q.outputAsset,
        amountIn: quantity.toString(10),
        quotedOut: q.amountOut,
        quotedAtSequence: q.sequence,
        minOut: floor.toString(10),
        slippageBps,
        salt,
        state: "preparing",
        failure: null,
        amountOut: null,
        created: this.s.height,
      };
    this.ops.trades.push(trade);
    while (this.ops.trades.length > 100) this.ops.trades.shift();
    try {
      const result = await this.withFunds(q.inputAsset, quantity, (funded, lockOp) => {
        trade.state = "pending";
        return this.single({
          action: "pool-" + side,
          kind: side === "buy" ? KIND.POOL_BUY : KIND.POOL_SELL,
          notes: funded.notes,
          outputs: shuffled([this.ownOutput(q.inputAsset, funded.total - quantity), this.ownOutput(ZERO32, 0n)]),
          pub: {
            market_ref: poolId,
            value_asset: q.inputAsset,
            value_amount: quantity.toString(10),
            min_out: floor.toString(10),
            recipient_binding: binding,
            market_envelope: envelopeHash(this.chainId, 2, slot2, this.genesis.envelopeBytes).toString("hex"),
          },
          priv: { recipient_owner: this.owner, recipient_salt: salt },
          ttl,
          slot2,
          opId,
          lockOp,
        });
      });
      this.reconcile();
      this.save();
      return { ...result, trade: this.tradeSummary(trade) };
    } catch (error) {
      if (error.uncertain) {
        trade.state = "unknown";
        this.save();
        throw error;
      }
      const op = this.ops.operations.find((o) => o.id === opId),
        failure = error.rejected ? classifyMarketFailure(error.message) : { category: "error", code: null, detail: printable(error.message) };
      trade.state = "failed";
      trade.failure = failure;
      this.save();
      if (!error.rejected) throw error;
      throw Object.assign(
        Error(
          `Trade not executed (${failure.category}): ${failure.detail}. Nothing was spent and the reserved notes were released.` +
            (op?.expires ? ` The intent stays admissible until block ${op.expires} unless one of its input notes is spent first.` : ""),
        ),
        { failure, rejected: true },
      );
    }
  },

  // ---- markets: launch --------------------------------------------------------------------------
  /** Completes and validates launch parameters and derives the identifiers. Changes nothing. */
  launchPreview(input = {}) {
    const market = this.requireMarket();
    if (!input || typeof input !== "object" || Array.isArray(input)) throw Error("Launch parameters must be an object");
    const params = {
      name: input.name,
      ticker: input.ticker,
      decimals: input.decimals ?? 6,
      metadataHash: input.metadataHash ?? ZERO32,
      // On a chain with a native coin every pool quotes in XLH (the ledger refuses anything else).
      quoteAsset: input.quoteAsset ?? (this.genesis.native ? NATIVE_ASSET_ID : undefined),
      curveSupply: input.curveSupply,
      virtualQuote: input.virtualQuote,
      feeBps: input.feeBps ?? 100,
      protocolFeeShareBps: input.protocolFeeShareBps ?? 0,
      graduationQuote: input.graduationQuote ?? "0",
      launchSalt: input.launchSalt ?? randomBytes(32).toString("hex"),
      // Optional token metadata (docs/protocol/token-metadata.md), passed through UNCHANGED so
      // the params hash proven here is the one the launchpad proposed. Absent: the v1 preimage.
      ...(input.description !== undefined ? { description: input.description } : {}),
      ...(input.image !== undefined ? { image: input.image } : {}),
    };
    let ids;
    try {
      // The market module's own rules, not a copy of them.
      market.validateLaunchParams(params);
      ids = market.launchIds(this.chainId, params);
    } catch (error) {
      throw Error(`Launch parameters refused: ${printable(String(error?.message ?? "invalid"))}`);
    }
    return {
      params,
      paramsHash: ids.paramsHash,
      tokenAsset: ids.tokenAsset,
      poolId: ids.poolId,
      launchFee: { ...this.genesis.market.launchFee },
      publishes: DISCLOSURES_V4.launch,
    };
  },
  /**
   * LAUNCH: a shielded spend bound to the launch parameters, paying the launch fee as a
   * public value leg. The ledger creates the pool; no token note is minted. With a zero fee
   * one note is still spent back to this wallet, because the ledger ties every launch to a
   * real spend.
   */
  async launch(input = {}) {
    const preview = this.launchPreview(input),
      fee = this.genesis.market.launchFee,
      feeAmount = BigInt(fee.amount);
    const { state } = await this.verifiedMarket();
    if (state && this.market.getPool(state, preview.poolId)) throw Error("This launch already exists");
    const opId = newId(),
      pub = {
        market_ref: preview.paramsHash,
        value_asset: feeAmount > 0n ? fee.asset : ZERO32,
        value_amount: feeAmount.toString(10),
      },
      record = {
        id: opId,
        poolId: preview.poolId,
        tokenAsset: preview.tokenAsset,
        paramsHash: preview.paramsHash,
        params: preview.params,
        state: "submitted",
      },
      run = (notes, asset, back, lockOp) => {
        this.ops.launches.push(record);
        this.ops.labels[preview.tokenAsset] = preview.params.ticker;
        return this.single({
          action: "launch",
          kind: KIND.LAUNCH,
          notes,
          outputs: shuffled([this.ownOutput(asset, back), this.ownOutput(ZERO32, 0n)]),
          pub,
          launch: preview.params,
          opId,
          lockOp,
        });
      };
    let result;
    try {
      if (feeAmount > 0n)
        result = await this.withFunds(fee.asset, feeAmount, (funded, lockOp) =>
          run(funded.notes, fee.asset, funded.total - feeAmount, lockOp),
        );
      else {
        // Any one note will do; prefer the asset named by the caller, then the quote asset.
        const wanted = [input.spendAsset, preview.params.quoteAsset].filter((a) => typeof a === "string"),
          locked = this.lockedNullifiers(),
          free = this.notes.filter((n) => n.spentHeight === null && !locked.has(n.nullifier)),
          note = wanted.map((a) => free.find((n) => n.asset === a)).find(Boolean) ?? free[0];
        if (!note) throw Error("A launch needs one unreserved note to spend back to this wallet; this wallet has none");
        const lockOp = "op:" + opId;
        this.lockNotes([note], lockOp);
        try {
          result = await run([note], note.asset, BigInt(note.amount), lockOp);
          this.unlock(lockOp);
        } catch (error) {
          if (!error.uncertain) this.unlock(lockOp);
          throw error;
        }
      }
    } catch (error) {
      if (!error.uncertain) record.state = "failed";
      this.save();
      if (error.rejected) throw Error(`Launch refused: ${printable(error.message)}`);
      throw error;
    }
    this.reconcile();
    this.save();
    return { ...result, poolId: preview.poolId, tokenAsset: preview.tokenAsset, paramsHash: preview.paramsHash, ticker: preview.params.ticker };
  },
};
