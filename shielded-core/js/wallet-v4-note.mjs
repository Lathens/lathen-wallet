// Statement v4 wallet helpers: pure functions, no I/O, no network.
//
//   - the note plaintext carried inside an ML-KEM-1024 envelope ("LNP4"),
//   - strict acceptance of a decrypted note (its commitment must recompute),
//   - dummy inputs, own/recipient outputs,
//   - payment requests and the copy-paste messages of the two-party exchange.
//
// Nothing in a card, request, intent or message is a spending key, a nullifier key or a KEM
// secret. Error messages never include note openings or message contents.
import { randomBytes, randomInt, createHash } from "node:crypto";
import { sealNote, openNote, ENVELOPE_BYTES } from "../../privacy-research/src/note-envelope.mjs";
import {
  KIND,
  ZERO32,
  MAX_AMOUNT,
  TREE_DEPTH,
  parseAmount,
  ownerOf,
  noteBinding,
  noteLeaf,
  noteNullifier,
  exchangeBinding,
} from "./v4-codec.mjs";

export { ENVELOPE_BYTES };
export const PLAINTEXT_MAGIC_V4 = Buffer.from("LNP4"),
  PT_NOTE = 0,
  PT_DUMMY = 1,
  PT_POOL = 2,
  MEMO_MAX = 256,
  INTENT_TYPE_V4 = "Lathen/exchange-intent/v4",
  MESSAGE_TYPE_V4 = "Lathen/exchange-message/v4",
  MESSAGE_PREFIX_V4 = "lathen-exchange-v4.",
  REQUEST_TYPE_V4 = "Lathen/payment-request/v4",
  REQUEST_PREFIX_V4 = "lathen-payment-request-v4.",
  MAX_MESSAGE_CHARS = 6 * 1024 * 1024,
  MAX_HALF_PROOF_CHARS = 2 * 1024 * 1024;
export const NOTE_REJECTIONS_V4 = Object.freeze({
  format: "not a valid v4 note plaintext",
  amount: "amount is not a positive amount in range",
  asset: "zero asset",
  owner: "owner does not belong to this wallet",
  commitment: "does not match the public commitment",
  slot: "pool-output hint outside the pool-output slot",
});

const hex = (b) => Buffer.from(b).toString("hex");
const isHex = (value, n = 32) => typeof value === "string" && value.length === 2 * n && /^[0-9a-f]*$/.test(value);
const exactKeys = (value, keys) =>
  value !== null &&
  typeof value === "object" &&
  !Array.isArray(value) &&
  Object.keys(value).sort().join(",") === [...keys].sort().join(",");
const NOTE_BYTES = 111,
  POOL_BYTES = 150;

// ---- plaintexts -----------------------------------------------------------------------------
/** LNP4 plaintext of a valued note { asset, amount, owner, salt } (hex, bigint/decimal). */
export function encodeNotePlaintext(note, memo = Buffer.alloc(0)) {
  if (!(memo instanceof Uint8Array) || memo.length > MEMO_MAX) throw Error("Invalid note memo");
  const out = Buffer.alloc(NOTE_BYTES + memo.length);
  PLAINTEXT_MAGIC_V4.copy(out, 0);
  out[4] = PT_NOTE;
  Buffer.from(note.asset, "hex").copy(out, 5);
  out.writeBigUInt64LE(parseAmount(typeof note.amount === "bigint" ? note.amount : String(note.amount)), 37);
  Buffer.from(note.owner, "hex").copy(out, 45);
  Buffer.from(note.salt, "hex").copy(out, 77);
  out.writeUInt16LE(memo.length, 109);
  Buffer.from(memo).copy(out, NOTE_BYTES);
  return out;
}
/** Plaintext of zero-value padding: says nothing; exists so every envelope is a real ciphertext. */
export const encodeDummyPlaintext = () => Buffer.concat([PLAINTEXT_MAGIC_V4, Buffer.from([PT_DUMMY])]);
/**
 * Plaintext of the pool-output envelope (slot 2). The ledger creates that note, so the
 * wallet cannot know its amount when it proves; it records what it DOES know: the opening
 * of the recipient binding and what was traded. Amount and asset of the note come from the
 * public settlement and are accepted only if the commitment recomputes.
 */
export function encodePoolHint({ poolId, side, outputAsset, owner, salt, amountIn, minOut }) {
  const out = Buffer.alloc(POOL_BYTES);
  PLAINTEXT_MAGIC_V4.copy(out, 0);
  out[4] = PT_POOL;
  Buffer.from(poolId, "hex").copy(out, 5);
  out[37] = side === "buy" ? 0 : 1;
  Buffer.from(outputAsset, "hex").copy(out, 38);
  Buffer.from(owner, "hex").copy(out, 70);
  Buffer.from(salt, "hex").copy(out, 102);
  out.writeBigUInt64LE(parseAmount(amountIn), 134);
  out.writeBigUInt64LE(parseAmount(minOut), 142);
  return out;
}
/** Strict LNP4 parser: {dummy: true}, {note}, {pool} or {reason}. Trailing bytes are refused. */
export function parsePlaintextV4(plaintext) {
  const data = Buffer.from(plaintext);
  if (data.length < 5 || !data.subarray(0, 4).equals(PLAINTEXT_MAGIC_V4)) return { reason: "format" };
  const type = data[4];
  if (type === PT_DUMMY) return data.length === 5 ? { dummy: true } : { reason: "format" };
  if (type === PT_NOTE) {
    if (data.length < NOTE_BYTES) return { reason: "format" };
    const memo = data.readUInt16LE(109);
    if (memo > MEMO_MAX || data.length !== NOTE_BYTES + memo) return { reason: "format" };
    const amount = data.readBigUInt64LE(37),
      asset = hex(data.subarray(5, 37));
    if (amount === 0n || amount > MAX_AMOUNT) return { reason: "amount" };
    if (asset === ZERO32) return { reason: "asset" };
    return {
      note: { asset, amount: amount.toString(10), owner: hex(data.subarray(45, 77)), salt: hex(data.subarray(77, 109)) },
    };
  }
  if (type === PT_POOL) {
    if (data.length !== POOL_BYTES || data[37] > 1) return { reason: "format" };
    const amountIn = data.readBigUInt64LE(134),
      minOut = data.readBigUInt64LE(142);
    if (amountIn > MAX_AMOUNT || minOut > MAX_AMOUNT) return { reason: "amount" };
    return {
      pool: {
        poolId: hex(data.subarray(5, 37)),
        side: data[37] === 0 ? "buy" : "sell",
        outputAsset: hex(data.subarray(38, 70)),
        owner: hex(data.subarray(70, 102)),
        salt: hex(data.subarray(102, 134)),
        amountIn: amountIn.toString(10),
        minOut: minOut.toString(10),
      },
    };
  }
  return { reason: "format" };
}

// ---- envelopes ------------------------------------------------------------------------------
export const sealEnvelope = (plaintext, kemPublicBase64, chainId) =>
  sealNote(plaintext, Uint8Array.from(Buffer.from(kemPublicBase64, "base64")), chainId).toString("base64");
/** Canonical base64 of exactly ENVELOPE_BYTES starting "LNR1" ‖ chain, or null. */
export function envelopeBytesOf(text, chainId) {
  if (typeof text !== "string" || text.length > 2 * ENVELOPE_BYTES) return null;
  const data = Buffer.from(text, "base64");
  if (data.length !== ENVELOPE_BYTES || data.toString("base64") !== text) return null;
  if (data.toString("latin1", 0, 4) !== "LNR1" || hex(data.subarray(4, 36)) !== chainId) return null;
  return data;
}
/** Trial decryption. Returns the plaintext bytes or null (not addressed to this key, or damaged). */
export function tryOpenEnvelope(text, kemSecret, chainId) {
  const data = envelopeBytesOf(text, chainId);
  return data ? openNote(data, kemSecret, chainId) : null;
}

// ---- notes ----------------------------------------------------------------------------------
export const commitmentOf = (chainId, note) =>
  hex(noteLeaf(note.asset, BigInt(note.amount), noteBinding(chainId, note.owner, note.salt)));
/** Canonical dummy input (FORMAT.md 3.4): fresh throwaway keys, zero asset/amount/index/path. */
export function dummyInputV4(chainId) {
  const ask = hex(randomBytes(32)),
    nk = hex(randomBytes(32)),
    note = { asset: ZERO32, amount: "0", owner: hex(ownerOf(ask, nk)), salt: hex(randomBytes(32)) };
  return {
    witness: { note, ask, nk, index: 0, path: Array.from({ length: TREE_DEPTH }, () => ZERO32) },
    nullifier: hex(noteNullifier(nk, chainId, commitmentOf(chainId, note))),
  };
}
/** A sealed output: { note, commitment, envelope }. amount 0 is the zero-asset padding note. */
export function makeOutput(chainId, { asset, amount, owner, kemPublic }) {
  const zero = BigInt(amount) === 0n,
    note = {
      asset: zero ? ZERO32 : asset,
      amount: BigInt(amount).toString(10),
      owner,
      salt: hex(randomBytes(32)), // fresh per note, always (FORMAT.md 8.11)
    };
  return {
    note,
    commitment: commitmentOf(chainId, note),
    envelope: sealEnvelope(zero ? encodeDummyPlaintext() : encodeNotePlaintext(note), kemPublic, chainId),
  };
}
/** Uniformly random order of a two-element list, from the OS CSPRNG. */
export const shuffled = (pair) => (randomInt(2) === 1 ? [pair[1], pair[0]] : [...pair]);

// ---- text transport -------------------------------------------------------------------------
const encodeText = (prefix, value) => prefix + Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
function decodeText(text, prefix, what) {
  if (typeof text !== "string" || text.length > MAX_MESSAGE_CHARS) throw Error(`${what} is missing or too large`);
  const trimmed = text.trim();
  if (!trimmed.startsWith(prefix)) throw Error(`This is not a ${what.toLowerCase()}`);
  const body = trimmed.slice(prefix.length);
  if (!/^[A-Za-z0-9_-]+$/.test(body)) throw Error(`${what} is damaged`);
  try {
    return JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    throw Error(`${what} is damaged`);
  }
}
function positiveAmount(value, what) {
  let amount;
  try {
    if (typeof value !== "string") throw Error();
    amount = parseAmount(value);
  } catch {
    throw Error(`${what} must be a canonical decimal string`);
  }
  if (amount <= 0n) throw Error(`${what} must be positive`);
  return amount;
}

// ---- payment requests (recipient-supplied output template) -------------------------------------
const REQUEST_KEYS = [
  "type",
  "chainId",
  "genesisHash",
  "asset",
  "amount",
  "owner",
  "salt",
  "commitment",
  "envelope",
  "requestId",
  "validUntilHeight",
];
export function validatePaymentRequestV4(request) {
  if (!exactKeys(request, REQUEST_KEYS) || request.type !== REQUEST_TYPE_V4)
    throw Error("Payment request has unexpected or missing fields");
  if (
    !isHex(request.chainId) ||
    !isHex(request.genesisHash, 64) ||
    !isHex(request.asset) ||
    !isHex(request.owner) ||
    !isHex(request.salt) ||
    !isHex(request.commitment) ||
    !isHex(request.requestId, 16) ||
    request.asset === ZERO32
  )
    throw Error("Payment request has a malformed field");
  positiveAmount(request.amount, "Payment request amount");
  if (!Number.isSafeInteger(request.validUntilHeight) || request.validUntilHeight < 1)
    throw Error("Payment request has an invalid validity height");
  if (!envelopeBytesOf(request.envelope, request.chainId)) throw Error("Payment request carries a malformed envelope");
  // The payer recomputes the commitment; the supplied value is redundant and must agree.
  if (commitmentOf(request.chainId, request) !== request.commitment)
    throw Error("Payment request commitment does not match its note");
  return request;
}
export const encodePaymentRequestV4 = (request) => encodeText(REQUEST_PREFIX_V4, validatePaymentRequestV4(request));
export const decodePaymentRequestV4 = (text) =>
  validatePaymentRequestV4(decodeText(text, REQUEST_PREFIX_V4, "Payment request"));

// ---- exchange intent and messages -----------------------------------------------------------
const INTENT_KEYS = [
  "type",
  "chainId",
  "genesisHash",
  "statementVersion",
  "proofImageId",
  "kind",
  "assetA",
  "amountA",
  "assetB",
  "amountB",
  "initiatorRole",
  "expires",
  "nonce",
  "outputsRole0",
  "outputsRole1",
];
/** The fields both parties must agree on; a reply may never change them. */
export const TERM_FIELDS_V4 = Object.freeze([
  "type",
  "chainId",
  "genesisHash",
  "statementVersion",
  "proofImageId",
  "kind",
  "assetA",
  "amountA",
  "assetB",
  "amountB",
  "initiatorRole",
  "expires",
  "nonce",
]);
const pairOk = (pair) => Array.isArray(pair) && pair.length === 2 && pair.every((c) => isHex(c) && c !== ZERO32) && pair[0] !== pair[1];
export function validateIntentV4(intent, { complete }) {
  if (!exactKeys(intent, INTENT_KEYS) || intent.type !== INTENT_TYPE_V4) throw Error("Exchange intent has unexpected or missing fields");
  if (
    !isHex(intent.chainId) ||
    !isHex(intent.genesisHash, 64) ||
    intent.statementVersion !== 4 ||
    !isHex(intent.proofImageId) ||
    !["private", "public"].includes(intent.kind) ||
    !isHex(intent.assetA) ||
    !isHex(intent.assetB) ||
    intent.assetA === ZERO32 ||
    intent.assetB === ZERO32 ||
    intent.assetA === intent.assetB ||
    ![0, 1].includes(intent.initiatorRole) ||
    !Number.isSafeInteger(intent.expires) ||
    intent.expires < 1 ||
    !isHex(intent.nonce) ||
    intent.nonce === ZERO32
  )
    throw Error("Exchange intent has a malformed field");
  positiveAmount(intent.amountA, "Exchange amount");
  positiveAmount(intent.amountB, "Exchange amount");
  const mine = intent[`outputsRole${intent.initiatorRole}`],
    theirs = intent[`outputsRole${1 - intent.initiatorRole}`];
  if (!pairOk(mine)) throw Error("Exchange intent lacks the initiator's output commitments");
  if (complete ? !pairOk(theirs) : theirs !== null) throw Error("Exchange intent has unexpected output commitments");
  if (complete && mine.some((c) => theirs.includes(c))) throw Error("Exchange output commitments must be distinct");
  return intent;
}
export const intentKindV4 = (intent) => (intent.kind === "public" ? KIND.EXCHANGE_PUBLIC : KIND.EXCHANGE_PRIVATE);
export const intentBindingV4 = (intent, domain) =>
  hex(
    exchangeBinding({
      chain: intent.chainId,
      domain,
      kind: intentKindV4(intent),
      assetA: intent.assetA,
      amountA: BigInt(intent.amountA),
      assetB: intent.assetB,
      amountB: BigInt(intent.amountB),
      expires: BigInt(intent.expires),
      outputsRole0: intent.outputsRole0,
      outputsRole1: intent.outputsRole1,
      nonce: intent.nonce,
    }),
  );
/** A short public identifier of one agreement, derived from its nonce. */
export const exchangeIdV4 = (nonce) =>
  createHash("sha256").update("Lathen/wallet/exchange-id/v4").update(Buffer.from(nonce, "hex")).digest("hex").slice(0, 32);
/** What `role` gives and takes under an intent. */
export function legsV4(intent, role) {
  const a = { asset: intent.assetA, amount: BigInt(intent.amountA) },
    b = { asset: intent.assetB, amount: BigInt(intent.amountB) };
  return role === 0 ? { give: a, take: b } : { give: b, take: a };
}
function validHalf(half, chainId) {
  return (
    exactKeys(half, ["proof", "journal", "envelopes"]) &&
    typeof half.proof === "string" &&
    half.proof.length > 0 &&
    half.proof.length <= MAX_HALF_PROOF_CHARS &&
    isHex(half.journal, 668) &&
    Array.isArray(half.envelopes) &&
    half.envelopes.length === 2 &&
    half.envelopes.every((e) => envelopeBytesOf(e, chainId) !== null)
  );
}
/**
 * A message one wallet hands to the other. PROPOSE carries an intent with the initiator's
 * two output commitments. ACCEPT and HALF carry the complete intent and one proven half:
 * a receipt, its journal and two ciphertexts, all of which become public on settlement.
 */
export function validateMessageV4(message) {
  if (!message || typeof message !== "object" || Array.isArray(message)) throw Error("Exchange message is malformed");
  if (message.type !== MESSAGE_TYPE_V4) throw Error("Unsupported exchange message type");
  if (message.step === "PROPOSE") {
    if (!exactKeys(message, ["type", "step", "intent"])) throw Error("Exchange message has unexpected or missing fields");
    validateIntentV4(message.intent, { complete: false });
  } else if (message.step === "ACCEPT" || message.step === "HALF") {
    if (!exactKeys(message, ["type", "step", "intent", "half"])) throw Error("Exchange message has unexpected or missing fields");
    validateIntentV4(message.intent, { complete: true });
    if (!validHalf(message.half, message.intent.chainId)) throw Error("Exchange message carries a malformed half");
  } else throw Error("Unknown exchange message step");
  return message;
}
export function encodeMessageV4(step, intent, half) {
  const message = {
    type: MESSAGE_TYPE_V4,
    step,
    intent,
    ...(half ? { half: { proof: half.proof, journal: half.journal, envelopes: [...half.envelopes] } } : {}),
  };
  return encodeText(MESSAGE_PREFIX_V4, validateMessageV4(message));
}
export const decodeMessageV4 = (text) => validateMessageV4(decodeText(text, MESSAGE_PREFIX_V4, "Exchange message"));
