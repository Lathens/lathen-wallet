// Statement v4: the relation's checks (FORMAT.md 6.2, checks 0-23) as the wallet runs them
// BEFORE it asks the prover for anything.
//
// This is a local pre-check, not a proof and not consensus code: the Rust relation in the
// guest image is the authority. Its purpose is that a witness the prover would refuse (a
// wrong key, a stale path, an unbalanced amount) fails here, immediately and with the
// relation's own reason, instead of after minutes of proving. tests/wallet-v4-relation.test
// compares it with the relation's published vectors and with the independent transcription
// used by the ledger fixtures.
//
// Returns null when the witness satisfies every check, otherwise the first failing reason
// (the same strings as FORMAT.md 6.2). Reasons never contain witness data.
import {
  KIND,
  ZERO32,
  MAX_AMOUNT,
  V4CodecError,
  decodeWitness,
  ownerOf,
  noteBinding,
  noteLeaf,
  noteNullifier,
  assetId,
  issuanceCap,
  exchangeBinding,
  merkleRoot,
} from "./v4-codec.mjs";

const hex = (buffer) => buffer.toString("hex");

export function checkWitnessBytes(bytes) {
  let w;
  try {
    w = decodeWitness(bytes); // checks 0-4
  } catch (error) {
    if (error instanceof V4CodecError) return error.message;
    throw error;
  }
  const s = w.public,
    t = w.terms,
    isExchange = s.kind === KIND.EXCHANGE_PRIVATE || s.kind === KIND.EXCHANGE_PUBLIC,
    isPool = s.kind === KIND.POOL_BUY || s.kind === KIND.POOL_SELL,
    isLaunch = s.kind === KIND.LAUNCH,
    isIssuance = s.kind === KIND.ISSUANCE;
  // 5
  if (s.version !== 4 || s.chain === ZERO32 || s.domain === ZERO32 || s.expires === "0")
    return "invalid domain";
  // 6
  if ((s.fee_amount === "0") !== (s.fee_asset === ZERO32)) return "invalid fee";
  // 7
  const amounts = [
    w.inputs[0].note.amount,
    w.inputs[1].note.amount,
    w.outputs[0].amount,
    w.outputs[1].amount,
    s.fee_amount,
    w.issuance_supply,
    t.amount_a,
    t.amount_b,
    s.value_amount,
    s.min_out,
  ].map((x) => BigInt(x));
  if (amounts.some((a) => a > MAX_AMOUNT)) return "amount range";
  // 8
  const leaves = [],
    real = [];
  for (let i = 0; i < 2; i++) {
    const { note, ask, nk, index, path } = w.inputs[i],
      amount = BigInt(note.amount);
    if (hex(ownerOf(ask, nk)) !== note.owner) return "ownership";
    const leaf = noteLeaf(note.asset, amount, noteBinding(s.chain, note.owner, note.salt));
    if (hex(noteNullifier(nk, s.chain, leaf)) !== s.nullifiers[i]) return "nullifier";
    if (amount > 0n) {
      if (note.asset === ZERO32 || hex(merkleRoot(leaf, index, path)) !== s.root) return "membership";
    } else if (note.asset !== ZERO32 || index !== 0 || path.some((p) => p !== ZERO32))
      return "invalid dummy input";
    leaves.push(hex(leaf));
    real.push(amount > 0n);
  }
  // 9, 10
  if (real[0] && real[1] && leaves[0] === leaves[1]) return "repeated input";
  if (s.nullifiers[0] === s.nullifiers[1]) return "duplicate note";
  // 11, 12
  for (let j = 0; j < 2; j++) {
    const out = w.outputs[j];
    if ((out.amount === "0") !== (out.asset === ZERO32)) return "invalid output";
    const leaf = noteLeaf(out.asset, BigInt(out.amount), noteBinding(s.chain, out.owner, out.salt));
    if (hex(leaf) !== s.outputs[j] || s.envelopes[j] === ZERO32) return "output binding";
  }
  if (s.outputs[0] === s.outputs[1]) return "duplicate output";
  // 13-17
  const anyReal = real[0] || real[1];
  if (!isIssuance && !anyReal) return "empty spend";
  if (isIssuance) {
    if (anyReal) return "issuance inputs";
    if (s.fee_amount !== "0") return "issuance fee";
    if (w.issuance_supply === "0" || s.issuance_asset !== hex(assetId(s.chain, w.issuance_secret)))
      return "issuance identity";
    if (s.issuance_cap !== hex(issuanceCap(s.issuance_asset, BigInt(w.issuance_supply), w.issuance_salt)))
      return "issuance cap binding";
  }
  // 18-20
  if (isExchange) {
    if (
      t.amount_a === "0" ||
      t.amount_b === "0" ||
      t.asset_a === ZERO32 ||
      t.asset_b === ZERO32 ||
      t.asset_a === t.asset_b ||
      t.counter_outputs.includes(ZERO32)
    )
      return "exchange terms";
    const mine = s.outputs,
      theirs = t.counter_outputs,
      binding = hex(
        exchangeBinding({
          chain: s.chain,
          domain: s.domain,
          kind: s.kind,
          assetA: t.asset_a,
          amountA: BigInt(t.amount_a),
          assetB: t.asset_b,
          amountB: BigInt(t.amount_b),
          expires: BigInt(s.expires),
          outputsRole0: s.role === 0 ? mine : theirs,
          outputsRole1: s.role === 0 ? theirs : mine,
          nonce: t.nonce,
        }),
      );
    if (s.exchange_binding === ZERO32 || s.exchange_binding !== binding) return "exchange binding";
    if (
      s.kind === KIND.EXCHANGE_PUBLIC &&
      (s.swap_asset_a !== t.asset_a ||
        s.swap_amount_a !== t.amount_a ||
        s.swap_asset_b !== t.asset_b ||
        s.swap_amount_b !== t.amount_b)
    )
      return "swap disclosure binding";
  }
  // 21, 22
  if (
    isPool &&
    (s.market_ref === ZERO32 || s.value_asset === ZERO32 || s.value_amount === "0" || s.min_out === "0")
  )
    return "market terms";
  if (isLaunch && (s.market_ref === ZERO32 || (s.value_amount === "0") !== (s.value_asset === ZERO32)))
    return "market terms";
  if (
    isPool &&
    (s.recipient_binding !== hex(noteBinding(s.chain, w.recipient_owner, w.recipient_salt)) ||
      s.market_envelope === ZERO32)
  )
    return "recipient binding";
  // 23: exact conservation for every non-zero asset.
  const balance = new Map(),
    move = (asset, amount, sign) => {
      if (asset !== ZERO32) balance.set(asset, (balance.get(asset) ?? 0n) + sign * BigInt(amount));
    };
  for (const input of w.inputs) move(input.note.asset, input.note.amount, 1n);
  for (const out of w.outputs) move(out.asset, out.amount, -1n);
  if (isIssuance) move(s.issuance_asset, w.issuance_supply, 1n);
  if (isExchange) {
    const a = [t.asset_a, t.amount_a],
      b = [t.asset_b, t.amount_b];
    move(...(s.role === 0 ? a : b), -1n); // give
    move(...(s.role === 0 ? b : a), 1n); // take
  }
  move(s.fee_asset, s.fee_amount, -1n);
  if (isPool || isLaunch) move(s.value_asset, s.value_amount, -1n);
  for (const net of balance.values()) if (net !== 0n) return "asset conservation";
  return null;
}
