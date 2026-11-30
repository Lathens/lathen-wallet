// The v5 relation's checks (FORMAT.md section 8) as the wallet runs them on every witness
// before it is handed to the prover. A transcription for the wallet's own pre-check and for
// the test-only stub prover, NOT the proof: the shipped wasm module is the authority.
// Throws Error(reason) with the FORMAT.md reason name of the first failing check.
import {
  decodeWitness, validateStatement, encodeJournal, KIND, ZERO32, MAX_AMOUNT, ownerOf, noteNullifier, noteBinding,
  noteLeaf, merkleRoot, assetId, issuanceCap, exchangeBinding, WITNESS_BYTES,
} from "../v5-codec.mjs";

const fail = (reason) => {
  throw new RelationError(reason);
};
export class RelationError extends Error {
  constructor(reason) {
    super(reason);
    this.name = "RelationError";
    this.reason = reason;
  }
}

/** Runs checks 0-24 on 3584 witness bytes. Returns { statement, journal }. */
export function checkWitness(bytes) {
  let w;
  try {
    w = decodeWitness(bytes); // steps 0-5 (P and the decoder part of V)
  } catch (e) {
    fail(e.message);
  }
  const journal = bytes.slice(4, 672);
  let s;
  try {
    s = validateStatement(journal); // V: 2-4, 6, 7, 8 (public), 11, 12 (envelopes), 13, 16, 20, 22, 23
  } catch (e) {
    fail(e.message);
  }
  const chain = s.chain,
    kind = s.kind,
    exchange = kind === KIND.EXCHANGE_PRIVATE || kind === KIND.EXCHANGE_PUBLIC,
    pool = kind === KIND.POOL_BUY || kind === KIND.POOL_SELL;
  // 8: private amounts in range
  for (const a of [...w.inputs.map((i) => i.note.amount), ...w.outputs.map((o) => o.amount), w.issuance_supply, w.terms.amount_a, w.terms.amount_b])
    if (BigInt(a) > MAX_AMOUNT) fail("amount range");
  const leaves = [];
  // 9
  w.inputs.forEach((inp, i) => {
    if (ownerOf(inp.ask, inp.nk) !== inp.note.owner) fail("ownership");
    const leaf = noteLeaf(noteBinding(chain, inp.note.owner, inp.note.salt), inp.note.asset, BigInt(inp.note.amount));
    leaves.push(leaf);
    if (noteNullifier(inp.nk, leaf, chain) !== s.nullifiers[i]) fail("nullifier");
    const real = BigInt(inp.note.amount) > 0n;
    if (real && (inp.note.asset === ZERO32 || merkleRoot(leaf, inp.index, inp.path) !== s.root)) fail("membership");
    if (!real && inp.note.asset !== ZERO32) fail("invalid dummy input");
    if (!real && (inp.index !== 0 || inp.path.some((p) => p !== ZERO32))) fail("invalid dummy input");
  });
  const real = w.inputs.map((i) => BigInt(i.note.amount) > 0n);
  // 10 (11 is V)
  if (real[0] && real[1] && leaves[0] === leaves[1]) fail("repeated input");
  // 12
  w.outputs.forEach((o, j) => {
    if ((BigInt(o.amount) === 0n) !== (o.asset === ZERO32)) fail("invalid output");
    if (noteLeaf(noteBinding(chain, o.owner, o.salt), o.asset, BigInt(o.amount)) !== s.outputs[j]) fail("output binding");
  });
  // 14, 15
  if (kind !== KIND.ISSUANCE && !real[0] && !real[1]) fail("empty spend");
  if (kind === KIND.ISSUANCE && (real[0] || real[1])) fail("issuance inputs");
  // 17, 18
  if (kind === KIND.ISSUANCE) {
    if (BigInt(w.issuance_supply) === 0n || s.issuance_asset !== assetId(chain, w.issuance_secret)) fail("issuance identity");
    if (s.issuance_cap !== issuanceCap(w.issuance_salt, s.issuance_asset, BigInt(w.issuance_supply))) fail("issuance cap binding");
  }
  // 19-21
  const t = w.terms;
  if (exchange) {
    if (BigInt(t.amount_a) === 0n || BigInt(t.amount_b) === 0n || t.asset_a === ZERO32 || t.asset_b === ZERO32 || t.asset_a === t.asset_b || t.counter_outputs[0] === ZERO32 || t.counter_outputs[1] === ZERO32)
      fail("exchange terms");
    const own = s.outputs,
      binding = exchangeBinding({
        chain, domain: s.domain, kind, expires: BigInt(s.expires), assetA: t.asset_a, amountA: BigInt(t.amount_a), assetB: t.asset_b, amountB: BigInt(t.amount_b), nonce: t.nonce,
        outputsRole0: s.role === 0 ? own : t.counter_outputs,
        outputsRole1: s.role === 0 ? t.counter_outputs : own,
      });
    if (binding !== s.exchange_binding) fail("exchange binding");
    if (kind === KIND.EXCHANGE_PUBLIC && (s.swap_asset_a !== t.asset_a || s.swap_amount_a !== t.amount_a || s.swap_asset_b !== t.asset_b || s.swap_amount_b !== t.amount_b))
      fail("swap disclosure binding");
  }
  // 23
  if (pool && s.recipient_binding !== noteBinding(chain, w.recipient_owner, w.recipient_salt)) fail("recipient binding");
  // 24 conservation
  const bal = new Map(),
    add = (asset, amount, sign) => {
      if (asset === ZERO32 || BigInt(amount) === 0n) return;
      bal.set(asset, (bal.get(asset) ?? 0n) + sign * BigInt(amount));
    };
  w.inputs.forEach((i) => add(i.note.asset, i.note.amount, 1n));
  w.outputs.forEach((o) => add(o.asset, o.amount, -1n));
  if (kind === KIND.ISSUANCE) add(s.issuance_asset, w.issuance_supply, 1n);
  if (exchange) {
    const give = s.role === 0 ? [t.asset_a, t.amount_a] : [t.asset_b, t.amount_b],
      take = s.role === 0 ? [t.asset_b, t.amount_b] : [t.asset_a, t.amount_a];
    add(give[0], give[1], -1n);
    add(take[0], take[1], 1n);
  }
  add(s.fee_asset, s.fee_amount, -1n);
  add(s.value_asset, s.value_amount, -1n);
  for (const v of bal.values()) if (v !== 0n) fail("asset conservation");
  return { statement: s, journal };
}
export const assertWitnessLength = (bytes) => bytes instanceof Uint8Array && bytes.length === WITNESS_BYTES;
export { encodeJournal };
