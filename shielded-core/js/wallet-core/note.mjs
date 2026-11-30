// v5 wallet texts and plaintexts: pure functions; randomness is injected.
//   - note plaintext "LNP5" inside an envelope (valued note, dummy, pool-output hint),
//   - strict note acceptance helpers,
//   - receiving card, payment request, exchange intent and messages (copy-paste texts),
//   - a genesis allocation entry built from a receiving card (launch tooling).
// Nothing here carries ask, nk or a KEM secret. Error messages never include note openings.
import {
  ZERO32, MAX_AMOUNT, TREE_DEPTH, KIND, parseAmount, ownerOf, noteBinding, noteLeaf, noteNullifier,
  exchangeBinding, addressCheck, isCanonicalDigest, randomDigest, NATIVE_ASSET_ID,
} from "../v5-codec.mjs";
import { sealEnvelope, envelopeBytesOf, ENVELOPE_BYTES } from "./envelope.mjs";
import { utf8, fromUtf8, bytesToHex, hexToBytes, le16, le64, readLe16, readLe64, concat, b64urlEncode, b64urlDecode, isHex, base64ToBytes, bytesToBase64 } from "./bytes.mjs";
import { sha256 } from "./crypto.mjs";

export { ENVELOPE_BYTES };
export const PLAINTEXT_MAGIC = utf8("LNP5");
export const PT_NOTE = 0, PT_DUMMY = 1, PT_POOL = 2, MEMO_MAX = 256;
export const CARD_TYPE = "Lathen/receiving-card/v5", CARD_PREFIX = "lathen-card-v5.";
export const REQUEST_TYPE = "Lathen/payment-request/v5", REQUEST_PREFIX = "lathen-payment-request-v5.";
export const INTENT_TYPE = "Lathen/exchange-intent/v5", MESSAGE_TYPE = "Lathen/exchange-message/v5", MESSAGE_PREFIX = "lathen-exchange-v5.";
export const MAX_TEXT_CHARS = 2 * 1024 * 1024, MAX_HALF_PROOF_CHARS = 1024 * 1024;
export const NOTE_REJECTIONS = Object.freeze({
  format: "not a valid v5 note plaintext",
  amount: "amount is not a positive amount in range",
  asset: "zero or non-canonical asset",
  owner: "owner does not belong to this wallet",
  commitment: "does not match the public commitment",
  slot: "pool-output hint outside the pool-output slot",
});
const NOTE_BYTES = 111, POOL_BYTES = 150;
/** A uniform canonical Digest from the injected CSPRNG (codec rejection sampler). */
const freshDigest = (random) =>
  randomDigest((a) => {
    new Uint8Array(a.buffer, a.byteOffset, a.byteLength).set(random(a.byteLength));
    return a;
  });

// ---- plaintexts --------------------------------------------------------------------------
export function encodeNotePlaintext(note, memo = new Uint8Array(0)) {
  if (!(memo instanceof Uint8Array) || memo.length > MEMO_MAX) throw Error("Invalid note memo");
  return concat(PLAINTEXT_MAGIC, Uint8Array.of(PT_NOTE), hexToBytes(note.asset), le64(parseAmount(BigInt(note.amount))), hexToBytes(note.owner), hexToBytes(note.salt), le16(memo.length), memo);
}
export const encodeDummyPlaintext = () => concat(PLAINTEXT_MAGIC, Uint8Array.of(PT_DUMMY));
/** Slot-2 plaintext: the opening of the recipient binding plus what was traded. */
export function encodePoolHint({ poolId, side, outputAsset, owner, salt, amountIn, minOut }) {
  return concat(PLAINTEXT_MAGIC, Uint8Array.of(PT_POOL), hexToBytes(poolId), Uint8Array.of(side === "buy" ? 0 : 1), hexToBytes(outputAsset), hexToBytes(owner), hexToBytes(salt), le64(parseAmount(BigInt(amountIn))), le64(parseAmount(BigInt(minOut))));
}
/** A payment reference inside the (always equally long, encrypted) note; anything else is ignored. */
const referenceOf = (bytes) => {
  let t = "";
  for (const b of bytes) t += String.fromCharCode(b);
  return /^ref:[A-Za-z0-9._-]{1,64}$/.test(t) ? t.slice(4) : "";
};
/** Strict parser: {dummy}, {note}, {pool} or {reason}. */
export function parsePlaintext(data) {
  if (!(data instanceof Uint8Array) || data.length < 5) return { reason: "format" };
  for (let i = 0; i < 4; i++) if (data[i] !== PLAINTEXT_MAGIC[i]) return { reason: "format" };
  const type = data[4], h = (o) => bytesToHex(data.subarray(o, o + 32));
  if (type === PT_DUMMY) return data.length === 5 ? { dummy: true } : { reason: "format" };
  if (type === PT_NOTE) {
    if (data.length < NOTE_BYTES) return { reason: "format" };
    const memo = readLe16(data, 109);
    if (memo > MEMO_MAX || data.length !== NOTE_BYTES + memo) return { reason: "format" };
    const amount = readLe64(data, 37), asset = h(5), owner = h(45), salt = h(77);
    if (amount === 0n || amount > MAX_AMOUNT) return { reason: "amount" };
    if (asset === ZERO32 || !isCanonicalDigest(asset)) return { reason: "asset" };
    if (!isCanonicalDigest(owner) || !isCanonicalDigest(salt)) return { reason: "format" };
    const reference = memo ? referenceOf(data.subarray(NOTE_BYTES)) : "";
    return { note: { asset, amount: amount.toString(10), owner, salt, ...(reference ? { reference } : {}) } };
  }
  if (type === PT_POOL) {
    if (data.length !== POOL_BYTES || data[37] > 1) return { reason: "format" };
    const amountIn = readLe64(data, 134), minOut = readLe64(data, 142);
    if (amountIn > MAX_AMOUNT || minOut > MAX_AMOUNT) return { reason: "amount" };
    const pool = { poolId: h(5), side: data[37] === 0 ? "buy" : "sell", outputAsset: h(38), owner: h(70), salt: h(102), amountIn: amountIn.toString(10), minOut: minOut.toString(10) };
    if (![pool.outputAsset, pool.owner, pool.salt].every(isCanonicalDigest)) return { reason: "format" };
    return { pool };
  }
  return { reason: "format" };
}

// ---- notes -------------------------------------------------------------------------------
export const commitmentOf = (chainId, note) => noteLeaf(noteBinding(chainId, note.owner, note.salt), note.asset, BigInt(note.amount));
/** Canonical dummy input: throwaway keys, zero asset/amount/index/path; its nullifier is published. */
export function dummyInput(chainId, random) {
  const ask = freshDigest(random), nk = freshDigest(random),
    note = { asset: ZERO32, amount: "0", owner: ownerOf(ask, nk), salt: freshDigest(random) };
  return {
    witness: { note, ask, nk, index: 0, path: Array.from({ length: TREE_DEPTH }, () => ZERO32) },
    nullifier: noteNullifier(nk, commitmentOf(chainId, note), chainId),
  };
}
/** A sealed output {note, commitment, envelope}; amount 0 is the zero-asset padding note. */
export function makeOutput(chainId, { asset, amount, owner, kemPublic, reference = "" }, random) {
  if (reference && !/^[A-Za-z0-9._-]{1,64}$/.test(reference)) throw Error("This payment reference is not valid");
  const zero = BigInt(amount) === 0n,
    note = { asset: zero ? ZERO32 : asset, amount: BigInt(amount).toString(10), owner, salt: freshDigest(random) };
  return { note, commitment: commitmentOf(chainId, note), envelope: sealEnvelope(zero ? encodeDummyPlaintext() : encodeNotePlaintext(note, reference ? utf8("ref:" + reference) : undefined), kemPublic, chainId, random) };
}
export const freshSalt = freshDigest;

// ---- texts -------------------------------------------------------------------------------
const exactKeys = (v, keys) => v !== null && typeof v === "object" && !Array.isArray(v) && Object.keys(v).sort().join(",") === [...keys].sort().join(",");
const encodeText = (prefix, value) => prefix + b64urlEncode(utf8(JSON.stringify(value)));
function decodeText(text, prefix, what) {
  if (typeof text !== "string" || text.length > MAX_TEXT_CHARS) throw Error(`${what} is missing or too large`);
  const t = text.trim();
  if (!t.startsWith(prefix)) throw Error(`This is not a ${what.toLowerCase()}`);
  try {
    return JSON.parse(fromUtf8(b64urlDecode(t.slice(prefix.length))));
  } catch {
    throw Error(`${what} is damaged`);
  }
}
function positive(value, what) {
  let a;
  try {
    a = parseAmount(value);
  } catch {
    throw Error(`${what} must be a canonical decimal string`);
  }
  if (a <= 0n) throw Error(`${what} must be positive`);
  return a;
}
const digestOk = (v) => isHex(v) && isCanonicalDigest(v);

// Receiving card: what a payer needs. Public.
const CARD_KEYS = ["type", "chainId", "genesisHash", "name", "owner", "kemPublic", "check"];
export function makeCard({ chainId, genesisHash, name, owner, kemPublic }) {
  const kem = typeof kemPublic === "string" ? kemPublic : bytesToBase64(kemPublic);
  return { type: CARD_TYPE, chainId, genesisHash, name: String(name || "").slice(0, 64), owner, kemPublic: kem, check: addressCheck(chainId, 0, owner, base64ToBytes(kem)) };
}
export function validateCard(card, { chainId } = {}) {
  if (!exactKeys(card, CARD_KEYS) || card.type !== CARD_TYPE) throw Error("Receiving card has unexpected or missing fields");
  if (!digestOk(card.chainId) || !isHex(card.genesisHash, 64) || !digestOk(card.owner) || typeof card.name !== "string" || card.name.length > 64) throw Error("Receiving card has a malformed field");
  let kem;
  try {
    kem = base64ToBytes(card.kemPublic);
  } catch {
    throw Error("Receiving card has a malformed key");
  }
  if (kem.length !== 1568) throw Error("Receiving card has a malformed key");
  if (addressCheck(card.chainId, 0, card.owner, kem) !== card.check) throw Error("Receiving card check does not match");
  if (chainId && card.chainId !== chainId) throw Error("This receiving card is for another chain");
  return card;
}
export const encodeCard = (card) => encodeText(CARD_PREFIX, validateCard(card));
export const decodeCard = (text, opts) => validateCard(decodeText(text, CARD_PREFIX, "Receiving card"), opts);

/**
 * Public receiving data for a genesis allocation (treasury): owner and KEM public key only.
 * Both are chain-independent, so they can be exported before the chain id is chosen.
 */
export const RECEIVING_KEY_TYPE = "Lathen/receiving-key/v5";
export function validateReceivingKey(r) {
  if (!exactKeys(r, ["type", "owner", "kemPublic", "fingerprint"]) || r.type !== RECEIVING_KEY_TYPE || !digestOk(r.owner)) throw Error("Malformed receiving key");
  const kem = base64ToBytes(r.kemPublic);
  if (kem.length !== 1568 || receivingFingerprint(r.owner, kem) !== r.fingerprint) throw Error("Receiving key fingerprint does not match");
  return r;
}
export const receivingFingerprint = (owner, kemPublic) => bytesToHex(sha256(concat(utf8("Lathen/v5/receiving-key"), hexToBytes(owner), kemPublic))).slice(0, 32);
export const makeReceivingKey = (owner, kemPublic) => ({ type: RECEIVING_KEY_TYPE, owner, kemPublic: bytesToBase64(kemPublic), fingerprint: receivingFingerprint(owner, kemPublic) });
/** One genesis allocation entry {amount, binding, envelope} paying `amount` XLH base units. */
export function genesisAllocationEntry(recipient, chainId, amount, random) {
  validateReceivingKey(recipient);
  const out = makeOutput(chainId, { asset: NATIVE_ASSET_ID, amount: positive(String(amount), "Allocation amount"), owner: recipient.owner, kemPublic: recipient.kemPublic }, random);
  return { amount: out.note.amount, binding: noteBinding(chainId, out.note.owner, out.note.salt), envelope: out.envelope };
}

// Payment request: the recipient fixes the note and its envelope; the payer recomputes.
const REQUEST_KEYS = ["type", "chainId", "genesisHash", "asset", "amount", "owner", "salt", "commitment", "envelope", "requestId", "validUntilHeight"];
export function validatePaymentRequest(r) {
  if (!exactKeys(r, REQUEST_KEYS) || r.type !== REQUEST_TYPE) throw Error("Payment request has unexpected or missing fields");
  if (!digestOk(r.chainId) || !isHex(r.genesisHash, 64) || !digestOk(r.asset) || !digestOk(r.owner) || !digestOk(r.salt) || !isHex(r.commitment) || !isHex(r.requestId, 16) || r.asset === ZERO32)
    throw Error("Payment request has a malformed field");
  positive(r.amount, "Payment request amount");
  if (!Number.isSafeInteger(r.validUntilHeight) || r.validUntilHeight < 1) throw Error("Payment request has an invalid validity height");
  if (!envelopeBytesOf(r.envelope, r.chainId)) throw Error("Payment request carries a malformed envelope");
  if (commitmentOf(r.chainId, r) !== r.commitment) throw Error("Payment request commitment does not match its note");
  return r;
}
export const encodePaymentRequest = (r) => encodeText(REQUEST_PREFIX, validatePaymentRequest(r));
export const decodePaymentRequest = (text) => validatePaymentRequest(decodeText(text, REQUEST_PREFIX, "Payment request"));

// Exchange intent and messages.
const INTENT_KEYS = ["type", "chainId", "genesisHash", "statementVersion", "circuitId", "kind", "assetA", "amountA", "assetB", "amountB", "initiatorRole", "expires", "nonce", "outputsRole0", "outputsRole1"];
export const TERM_FIELDS = Object.freeze(INTENT_KEYS.filter((k) => !k.startsWith("outputs")));
const pairOk = (p) => Array.isArray(p) && p.length === 2 && p.every((c) => digestOk(c) && c !== ZERO32) && p[0] !== p[1];
export function validateIntent(i, { complete }) {
  if (!exactKeys(i, INTENT_KEYS) || i.type !== INTENT_TYPE) throw Error("Exchange intent has unexpected or missing fields");
  if (!digestOk(i.chainId) || !isHex(i.genesisHash, 64) || i.statementVersion !== 5 || !isHex(i.circuitId) || !["private", "public"].includes(i.kind) ||
    !digestOk(i.assetA) || !digestOk(i.assetB) || i.assetA === ZERO32 || i.assetB === ZERO32 || i.assetA === i.assetB ||
    ![0, 1].includes(i.initiatorRole) || !Number.isSafeInteger(i.expires) || i.expires < 1 || !digestOk(i.nonce) || i.nonce === ZERO32)
    throw Error("Exchange intent has a malformed field");
  positive(i.amountA, "Exchange amount");
  positive(i.amountB, "Exchange amount");
  const mine = i[`outputsRole${i.initiatorRole}`], theirs = i[`outputsRole${1 - i.initiatorRole}`];
  if (!pairOk(mine)) throw Error("Exchange intent lacks the initiator's output commitments");
  if (complete ? !pairOk(theirs) : theirs !== null) throw Error("Exchange intent has unexpected output commitments");
  if (complete && mine.some((c) => theirs.includes(c))) throw Error("Exchange output commitments must be distinct");
  return i;
}
export const intentKind = (i) => (i.kind === "public" ? KIND.EXCHANGE_PUBLIC : KIND.EXCHANGE_PRIVATE);
export const intentBinding = (i, domain) =>
  exchangeBinding({ chain: i.chainId, domain, kind: intentKind(i), assetA: i.assetA, amountA: BigInt(i.amountA), assetB: i.assetB, amountB: BigInt(i.amountB), expires: BigInt(i.expires), outputsRole0: i.outputsRole0, outputsRole1: i.outputsRole1, nonce: i.nonce });
export const exchangeId = (nonce) => bytesToHex(sha256(concat(utf8("Lathen/wallet/exchange-id/v5"), hexToBytes(nonce)))).slice(0, 32);
export function legs(i, role) {
  const a = { asset: i.assetA, amount: BigInt(i.amountA) }, b = { asset: i.assetB, amount: BigInt(i.amountB) };
  return role === 0 ? { give: a, take: b } : { give: b, take: a };
}
const halfOk = (h, chainId) =>
  exactKeys(h, ["proof", "journal", "envelopes"]) && typeof h.proof === "string" && h.proof.length > 0 && h.proof.length <= MAX_HALF_PROOF_CHARS &&
  isHex(h.journal, 668) && Array.isArray(h.envelopes) && h.envelopes.length === 2 && h.envelopes.every((e) => envelopeBytesOf(e, chainId) !== null);
export function validateMessage(m) {
  if (!m || typeof m !== "object" || Array.isArray(m) || m.type !== MESSAGE_TYPE) throw Error("Unsupported exchange message");
  if (m.step === "PROPOSE") {
    if (!exactKeys(m, ["type", "step", "intent"])) throw Error("Exchange message has unexpected or missing fields");
    validateIntent(m.intent, { complete: false });
  } else if (m.step === "ACCEPT") {
    if (!exactKeys(m, ["type", "step", "intent", "half"])) throw Error("Exchange message has unexpected or missing fields");
    validateIntent(m.intent, { complete: true });
    if (!halfOk(m.half, m.intent.chainId)) throw Error("Exchange message carries a malformed half");
  } else throw Error("Unknown exchange message step");
  return m;
}
export const encodeMessage = (step, intent, half) => encodeText(MESSAGE_PREFIX, validateMessage({ type: MESSAGE_TYPE, step, intent, ...(half ? { half: { proof: half.proof, journal: half.journal, envelopes: [...half.envelopes] } } : {}) }));
export const decodeMessage = (text) => validateMessage(decodeText(text, MESSAGE_PREFIX, "Exchange message"));

/**
 * The sealing hook of the ledger's genesis tooling (js/v5-native-allocation.mjs sealNote):
 * ({ chainId, note: { asset, amount, owner, salt }, kemPublic, envelopeBytes }) -> base64
 * envelope with this wallet's LNP5 plaintext, so a wallet recognises its genesis notes.
 */
export function sealGenesisNote({ chainId, note, kemPublic, envelopeBytes = ENVELOPE_BYTES }, random) {
  if (envelopeBytes !== ENVELOPE_BYTES) throw Error(`This wallet seals ${ENVELOPE_BYTES}-byte envelopes only`);
  return sealEnvelope(encodeNotePlaintext(note), kemPublic, chainId, random);
}
