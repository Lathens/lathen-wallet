// Statement v4 codec and hash helpers (JavaScript side).
//
// Implements shielded-core/staging/v4/vectors/FORMAT.md (first freeze):
// section 2 (hashing), 3 (notes, keys, nullifiers), 4 (journal, "LSV4", 668
// bytes), 5 (witness, "LWV4", 3584 bytes) and the JSON forms of section 9.
// The Rust relation is the authority on bytes; tests/v4-vectors.test.mjs
// checks this file against the relation's published vectors when present.
//
// v4 is for a FRESH chain: there is no legacy tag, preimage or statement
// version in this file.
//
// Nothing here verifies a proof. Decoding a journal says nothing about whether
// a receipt for it exists.
//
// JS object forms (the only forms this module produces):
//   - every 32-byte value is a 64-character lowercase hex string,
//   - every u64 is a canonical decimal STRING,
//   - version / kind / role / index are JS numbers.
// Inputs may give 32-byte values as hex or as a Uint8Array / array of bytes;
// a u64 is accepted only as a canonical decimal string or a bigint, never as
// a JS number.
import { createHash } from "node:crypto";
import { DEPTH, EMPTY_LEAF, rootFromPath } from "./v4-tree.mjs";

export const V4_VERSION = 4;
export const JOURNAL_MAGIC = "LSV4";
export const WITNESS_MAGIC = "LWV4";
export const JOURNAL_BYTES = 668;
export const WITNESS_BYTES = 3584;
export const INPUT_BYTES = 1196;
export const TREE_DEPTH = DEPTH;
export const MAX_AMOUNT = (1n << 63n) - 1n; // 9223372036854775807
export const U64_MAX = (1n << 64n) - 1n;
export const KIND = Object.freeze({
  SPEND: 0,
  ISSUANCE: 1,
  EXCHANGE_PRIVATE: 2,
  EXCHANGE_PUBLIC: 3,
  POOL_BUY: 4,
  POOL_SELL: 5,
  LAUNCH: 6,
});
export const KIND_NAMES = Object.freeze([
  "SPEND",
  "ISSUANCE",
  "EXCHANGE_PRIVATE",
  "EXCHANGE_PUBLIC",
  "POOL_BUY",
  "POOL_SELL",
  "LAUNCH",
]);
export const ZERO32 = "00".repeat(32);
export const TAGS = Object.freeze({
  // In-proof (FORMAT.md 2.2)
  owner: "Lathen/v4/owner",
  noteBind: "Lathen/v4/note-bind",
  noteLeaf: "Lathen/v4/note-leaf",
  nullifier: "Lathen/v4/nullifier",
  asset: "Lathen/v4/asset",
  assetCap: "Lathen/v4/asset-cap",
  exchangeBind: "Lathen/v4/exchange-bind",
  treeNode: "Lathen/v4/tree-node", // used only as the IV block, never as a TH tag
  // Outside the proof (FORMAT.md 2.5)
  emptyLeaf: "Lathen/v4/empty-leaf",
  statementDomain: "Lathen/v4/statement-domain",
  envelope: "Lathen/v4/envelope",
  transaction: "Lathen/v4/transaction",
  address: "Lathen/v4/address",
});

export class V4CodecError extends Error {
  constructor(message) {
    super(message);
    this.name = "V4CodecError";
  }
}
const fail = (message) => {
  throw new V4CodecError(message);
};

// ---------------------------------------------------------------------------
// Scalars
// ---------------------------------------------------------------------------
const AMOUNT_TEXT = /^(0|[1-9][0-9]{0,18})$/;
const U64_TEXT = /^(0|[1-9][0-9]{0,19})$/;

/**
 * Strict amount parser (FORMAT.md section 9): a string matching
 * ^(0|[1-9][0-9]{0,18})$ with value <= MAX_AMOUNT. A bigint in range is
 * accepted for in-memory use. JSON numbers, booleans, hex, signs, exponents,
 * whitespace and leading zeros are rejected before any conversion.
 */
export function parseAmount(value, label = "amount") {
  if (typeof value === "bigint") {
    if (value < 0n || value > MAX_AMOUNT) fail(`${label} out of range`);
    return value;
  }
  if (typeof value !== "string" || !AMOUNT_TEXT.test(value))
    fail(`${label} must be a canonical decimal string`);
  const parsed = BigInt(value);
  if (parsed > MAX_AMOUNT) fail(`${label} out of range`);
  return parsed;
}
export const formatAmount = (value, label) =>
  parseAmount(value, label).toString(10);
/** Full-range u64: what the WIRE can carry (the relation then range-checks). */
export function parseU64(value, label = "u64") {
  if (typeof value === "bigint") {
    if (value < 0n || value > U64_MAX) fail(`${label} out of range`);
    return value;
  }
  if (typeof value !== "string" || !U64_TEXT.test(value))
    fail(`${label} must be a canonical decimal string`);
  const parsed = BigInt(value);
  if (parsed > U64_MAX) fail(`${label} out of range`);
  return parsed;
}
/** n bytes from lowercase hex or an array / Uint8Array of byte values. */
export function fixed(value, label = "value", n = 32) {
  if (typeof value === "string") {
    if (value.length === n * 2 && /^[0-9a-f]*$/.test(value))
      return Buffer.from(value, "hex");
  } else if (value instanceof Uint8Array) {
    if (value.length === n) return Buffer.from(value);
  } else if (Array.isArray(value)) {
    if (value.length === n) {
      const out = Buffer.alloc(n);
      for (let i = 0; i < n; i++) {
        const v = value[i];
        if (!Number.isInteger(v) || v < 0 || v > 255)
          fail(`${label} must be ${n} bytes`);
        out[i] = v;
      }
      return out;
    }
  }
  return fail(`${label} must be ${n} bytes`);
}
const hex32 = (value, label) => fixed(value, label).toString("hex");
function small(value, max, label) {
  if (!Number.isInteger(value) || value < 0 || value > max)
    fail(`${label} out of range`);
  return value;
}
function list(value, n, label) {
  if (!Array.isArray(value) || value.length !== n)
    fail(`${label} must have exactly ${n} entries`);
  return value;
}
function exactKeys(value, keys, label) {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).sort().join(",") !== [...keys].sort().join(",")
  )
    fail(`${label} has unexpected fields`);
}
const le64 = (value) => {
  const out = Buffer.alloc(8);
  out.writeBigUInt64LE(value);
  return out;
};
const le32 = (value) => {
  const out = Buffer.alloc(4);
  out.writeUInt32LE(value);
  return out;
};
function input(data, length, label) {
  if (typeof data === "string") {
    if (!/^([0-9a-f]{2})*$/.test(data)) fail(`${label} must be lowercase hex`);
    data = Buffer.from(data, "hex");
  }
  if (!(data instanceof Uint8Array)) fail(`${label} must be bytes`);
  if (length !== undefined && data.length !== length)
    fail(`${label} must be ${length} bytes`);
  return Buffer.isBuffer(data)
    ? data
    : Buffer.from(data.buffer, data.byteOffset, data.length);
}

// ---------------------------------------------------------------------------
// Hashing (FORMAT.md section 2)
// ---------------------------------------------------------------------------
/** TH(tag, data) = SHA-256( u8(len(tag)) ‖ ascii(tag) ‖ data ). */
export function taggedHash(tag, ...data) {
  if (typeof tag !== "string" || !/^[\x21-\x7e]{1,255}$/.test(tag))
    fail("invalid hash tag");
  const h = createHash("sha256")
    .update(Buffer.from([tag.length]))
    .update(tag, "latin1");
  for (const part of data) h.update(part);
  return h.digest();
}
export { EMPTY_LEAF };

/** owner = TH(owner, ask ‖ nk). */
export const ownerOf = (ask, nk) =>
  taggedHash(TAGS.owner, fixed(ask, "ask"), fixed(nk, "nk"));
/** binding = TH(note-bind, chain ‖ owner ‖ salt): hides the owner; chain-bound. */
export const noteBinding = (chain, owner, salt) =>
  taggedHash(
    TAGS.noteBind,
    fixed(chain, "chain"),
    fixed(owner, "owner"),
    fixed(salt, "salt"),
  );
/**
 * leaf = TH(note-leaf, asset ‖ u64(amount) ‖ binding): the note commitment,
 * which IS the tree leaf. Also the formula the LEDGER uses to create a
 * pool-output note from a published `recipient_binding`.
 */
export const noteLeaf = (asset, amount, binding) =>
  taggedHash(
    TAGS.noteLeaf,
    fixed(asset, "asset"),
    le64(parseAmount(amount, "amount")),
    fixed(binding, "binding"),
  );
/** Commitment of a note { asset, amount, owner, salt } on `chain`. */
export const noteCommitment = (chain, note) =>
  noteLeaf(note.asset, note.amount, noteBinding(chain, note.owner, note.salt));
/** nullifier = TH(nullifier, nk ‖ chain ‖ leaf). */
export const noteNullifier = (nk, chain, leaf) =>
  taggedHash(
    TAGS.nullifier,
    fixed(nk, "nk"),
    fixed(chain, "chain"),
    fixed(leaf, "leaf"),
  );
/** Plain asset id = TH(asset, chain ‖ issuance_secret). */
export const assetId = (chain, issuanceSecret) =>
  taggedHash(
    TAGS.asset,
    fixed(chain, "chain"),
    fixed(issuanceSecret, "issuance secret"),
  );
/** Issuance cap = TH(asset-cap, asset ‖ u64(supply) ‖ salt). */
export const issuanceCap = (asset, supply, salt) =>
  taggedHash(
    TAGS.assetCap,
    fixed(asset, "asset"),
    le64(parseAmount(supply, "supply")),
    fixed(salt, "salt"),
  );
/**
 * Exchange binding (340-byte preimage). `kind` is hashed as u32 LE.
 * `outputsRole0` / `outputsRole1` are each half's two output commitments in
 * journal order. `role` is not hashed.
 */
export function exchangeBinding({
  chain,
  domain,
  kind,
  assetA,
  amountA,
  assetB,
  amountB,
  expires,
  outputsRole0,
  outputsRole1,
  nonce,
}) {
  return taggedHash(
    TAGS.exchangeBind,
    fixed(chain, "chain"),
    fixed(domain, "domain"),
    le32(small(kind, 6, "kind")),
    fixed(assetA, "assetA"),
    le64(parseU64(amountA, "amountA")),
    fixed(assetB, "assetB"),
    le64(parseU64(amountB, "amountB")),
    le64(parseU64(expires, "expires")),
    ...list(outputsRole0, 2, "outputsRole0").map((x) => fixed(x, "output")),
    ...list(outputsRole1, 2, "outputsRole1").map((x) => fixed(x, "output")),
    fixed(nonce, "nonce"),
  );
}
/** `domain` journal field: TH(statement-domain, chain ‖ genesis_hash(64)). */
export const statementDomain = (chain, genesisHash) =>
  taggedHash(
    TAGS.statementDomain,
    fixed(chain, "chain"),
    fixed(genesisHash, "genesis hash", 64),
  );
/** Envelope bytes from a Buffer or its canonical base64 text. */
export function envelopeBytes(envelope, length) {
  let data = envelope;
  if (typeof envelope === "string") {
    data = Buffer.from(envelope, "base64");
    if (data.toString("base64") !== envelope) fail("non-canonical envelope");
  }
  if (!(data instanceof Uint8Array) || data.length === 0)
    fail("envelope must be bytes");
  if (length !== undefined && data.length !== length)
    fail(`envelope must be exactly ${length} bytes`);
  return data;
}
/**
 * TH(envelope, chain ‖ u8(slot) ‖ envelope bytes). Slot 0, 1 for
 * `outputs[0]`, `outputs[1]`; slot 2 for the pool-output envelope.
 */
export const envelopeHash = (chain, slot, envelope, length) =>
  taggedHash(
    TAGS.envelope,
    fixed(chain, "chain"),
    Buffer.from([small(slot, 2, "envelope slot")]),
    envelopeBytes(envelope, length),
  );
/** Transaction id over one or two 668-byte journals (role 0 first). */
export function transactionId(journals) {
  if (!Array.isArray(journals) || journals.length < 1 || journals.length > 2)
    fail("one or two journals required");
  return taggedHash(
    TAGS.transaction,
    ...journals.map((j) => input(j, JOURNAL_BYTES, "journal")),
  );
}
/** TH(address, chain ‖ u32(index) ‖ owner ‖ kem_public); wallets truncate it as they choose. */
export function addressCheck(chain, index, owner, kemPublic) {
  if (!(kemPublic instanceof Uint8Array) || kemPublic.length === 0)
    fail("KEM public key must be bytes");
  return taggedHash(
    TAGS.address,
    fixed(chain, "chain"),
    le32(small(index, 0xffffffff, "address index")),
    fixed(owner, "owner"),
    kemPublic,
  );
}
/** Root from a leaf, a u32 position and 32 siblings (leaf level first). */
export function merkleRoot(leaf, index, path) {
  small(index, 0xffffffff, "index");
  list(path, DEPTH, "path");
  return rootFromPath(
    fixed(leaf, "leaf"),
    index,
    path.map((p) => fixed(p, "path sibling")),
  );
}

// ---------------------------------------------------------------------------
// Statement (journal), FORMAT.md section 4
// ---------------------------------------------------------------------------
// [name, offset, type]; "h" = 32-byte hash, "q" = u64. Arrays are expanded.
const J = Object.freeze({
  magic: 0,
  version: 4,
  kind: 8,
  role: 9,
  reserved: 10,
  expires: 12,
  chain: 20,
  domain: 52,
  root: 84,
  nullifiers: 116,
  outputs: 180,
  envelopes: 244,
  fee_asset: 308,
  fee_amount: 340,
  issuance_asset: 348,
  issuance_cap: 380,
  exchange_binding: 412,
  swap_asset_a: 444,
  swap_amount_a: 476,
  swap_asset_b: 484,
  swap_amount_b: 516,
  market_ref: 524,
  value_asset: 556,
  value_amount: 588,
  min_out: 596,
  recipient_binding: 604,
  market_envelope: 636,
});
export const JOURNAL_OFFSETS = J;
/** Statement object fields, in journal order (FORMAT.md section 9). */
export const STATEMENT_KEYS = Object.freeze([
  "version",
  "kind",
  "role",
  "expires",
  "chain",
  "domain",
  "root",
  "nullifiers",
  "outputs",
  "envelopes",
  "fee_asset",
  "fee_amount",
  "issuance_asset",
  "issuance_cap",
  "exchange_binding",
  "swap_asset_a",
  "swap_amount_a",
  "swap_asset_b",
  "swap_amount_b",
  "market_ref",
  "value_asset",
  "value_amount",
  "min_out",
  "recipient_binding",
  "market_envelope",
]);
const STATEMENT_HASHES = [
  "chain",
  "domain",
  "root",
  "fee_asset",
  "issuance_asset",
  "issuance_cap",
  "exchange_binding",
  "swap_asset_a",
  "swap_asset_b",
  "market_ref",
  "value_asset",
  "recipient_binding",
  "market_envelope",
];
const STATEMENT_U64 = [
  "expires",
  "fee_amount",
  "swap_amount_a",
  "swap_amount_b",
  "value_amount",
  "min_out",
];

/**
 * Normalises a statement object: exact field set, hex for every hash,
 * canonical decimal strings for every u64 (full u64 range: what the wire can
 * carry), numbers for version / kind / role. Does NOT apply the per-kind
 * canonical rules (see assertCanonicalStatement).
 */
export function normalizeStatement(s) {
  exactKeys(s, STATEMENT_KEYS, "statement");
  const out = {
    version: small(s.version, 0xffffffff, "version"),
    kind: small(s.kind, 255, "kind"),
    role: small(s.role, 255, "role"),
  };
  for (const key of STATEMENT_KEYS) {
    if (key in out) continue;
    if (STATEMENT_HASHES.includes(key)) out[key] = hex32(s[key], key);
    else if (STATEMENT_U64.includes(key))
      out[key] = parseU64(s[key], key).toString(10);
    else out[key] = list(s[key], 2, key).map((x) => hex32(x, key));
  }
  // Journal order, whatever order the input had.
  return Object.fromEntries(STATEMENT_KEYS.map((k) => [k, out[k]]));
}
/**
 * The journal decoder's refusals (FORMAT.md section 4), on a normalised
 * statement, with the decoder's own reasons. Does not check version, chain,
 * domain, root, expiry, fee or market admissibility: those are ledger rules.
 */
export function assertCanonicalStatement(s) {
  if (s.kind > 6) fail("noncanonical kind");
  if (s.role > 1) fail("noncanonical role");
  const exchange = s.kind === KIND.EXCHANGE_PRIVATE || s.kind === KIND.EXCHANGE_PUBLIC,
    pool = s.kind === KIND.POOL_BUY || s.kind === KIND.POOL_SELL,
    market = pool || s.kind === KIND.LAUNCH;
  if (
    (s.role !== 0 && !exchange) ||
    (s.kind !== KIND.ISSUANCE &&
      (s.issuance_asset !== ZERO32 || s.issuance_cap !== ZERO32)) ||
    (!exchange && s.exchange_binding !== ZERO32) ||
    (s.kind !== KIND.EXCHANGE_PUBLIC &&
      (s.swap_asset_a !== ZERO32 ||
        s.swap_amount_a !== "0" ||
        s.swap_asset_b !== ZERO32 ||
        s.swap_amount_b !== "0")) ||
    (!market &&
      (s.market_ref !== ZERO32 ||
        s.value_asset !== ZERO32 ||
        s.value_amount !== "0")) ||
    (!pool &&
      (s.min_out !== "0" ||
        s.recipient_binding !== ZERO32 ||
        s.market_envelope !== ZERO32))
  )
    fail("noncanonical statement");
  return s;
}
/**
 * The 668 journal bytes of a statement. With `canonical: false` the per-kind
 * rules are skipped (used only to build negative test material).
 */
export function encodeJournal(statement, { canonical = true } = {}) {
  const s = normalizeStatement(statement);
  if (canonical) assertCanonicalStatement(s);
  const out = Buffer.alloc(JOURNAL_BYTES);
  out.write(JOURNAL_MAGIC, 0, "latin1");
  out.writeUInt32LE(s.version, J.version);
  out[J.kind] = s.kind;
  out[J.role] = s.role;
  for (const key of STATEMENT_HASHES) Buffer.from(s[key], "hex").copy(out, J[key]);
  for (const key of STATEMENT_U64) out.writeBigUInt64LE(BigInt(s[key]), J[key]);
  for (const key of ["nullifiers", "outputs", "envelopes"])
    for (let i = 0; i < 2; i++)
      Buffer.from(s[key][i], "hex").copy(out, J[key] + 32 * i);
  return out;
}
function decodeStatementAt(data, base, canonical) {
  const at = (o) => base + o,
    h = (o) => data.toString("hex", at(o), at(o) + 32),
    q = (o) => data.readBigUInt64LE(at(o)).toString(10);
  if (data.toString("latin1", at(0), at(4)) !== JOURNAL_MAGIC)
    fail("statement wire domain");
  const s = {
    version: data.readUInt32LE(at(J.version)),
    kind: data[at(J.kind)],
    role: data[at(J.role)],
    expires: q(J.expires),
    chain: h(J.chain),
    domain: h(J.domain),
    root: h(J.root),
    nullifiers: [h(J.nullifiers), h(J.nullifiers + 32)],
    outputs: [h(J.outputs), h(J.outputs + 32)],
    envelopes: [h(J.envelopes), h(J.envelopes + 32)],
    fee_asset: h(J.fee_asset),
    fee_amount: q(J.fee_amount),
    issuance_asset: h(J.issuance_asset),
    issuance_cap: h(J.issuance_cap),
    exchange_binding: h(J.exchange_binding),
    swap_asset_a: h(J.swap_asset_a),
    swap_amount_a: q(J.swap_amount_a),
    swap_asset_b: h(J.swap_asset_b),
    swap_amount_b: q(J.swap_amount_b),
    market_ref: h(J.market_ref),
    value_asset: h(J.value_asset),
    value_amount: q(J.value_amount),
    min_out: q(J.min_out),
    recipient_binding: h(J.recipient_binding),
    market_envelope: h(J.market_envelope),
  };
  if (!canonical) return s;
  if (s.kind > 6) fail("noncanonical kind");
  if (s.role > 1) fail("noncanonical role");
  if (data[at(J.reserved)] !== 0 || data[at(J.reserved) + 1] !== 0)
    fail("noncanonical statement");
  return assertCanonicalStatement(s);
}
/**
 * Decodes 668 journal bytes (Buffer or lowercase hex). Refusals, in order:
 * `truncated wire`, `trailing wire bytes`, `statement wire domain`,
 * `noncanonical kind`, `noncanonical role`, `noncanonical statement`.
 */
export function decodeJournal(data, { canonical = true } = {}) {
  data = input(data, undefined, "journal");
  if (data.length < JOURNAL_BYTES) fail("truncated wire");
  if (data.length > JOURNAL_BYTES) fail("trailing wire bytes");
  return decodeStatementAt(data, 0, canonical);
}

// ---------------------------------------------------------------------------
// Witness, FORMAT.md section 5
// ---------------------------------------------------------------------------
const WO = Object.freeze({
  statement: 4,
  inputs: 672,
  outputs: 3064,
  issuance_secret: 3272,
  issuance_supply: 3304,
  issuance_salt: 3312,
  terms: 3344,
  recipient_owner: 3520,
  recipient_salt: 3552,
});
export const WITNESS_OFFSETS = WO;
const WITNESS_KEYS = [
  "public",
  "inputs",
  "outputs",
  "issuance_secret",
  "issuance_supply",
  "issuance_salt",
  "terms",
  "recipient_owner",
  "recipient_salt",
];
const NOTE_KEYS = ["asset", "amount", "owner", "salt"];
const INPUT_KEYS = ["note", "ask", "nk", "index", "path"];
const TERMS_KEYS = [
  "asset_a",
  "amount_a",
  "asset_b",
  "amount_b",
  "counter_outputs",
  "nonce",
];
function normalizeNote(n, label) {
  exactKeys(n, NOTE_KEYS, label);
  return {
    asset: hex32(n.asset, `${label}.asset`),
    amount: parseU64(n.amount, `${label}.amount`).toString(10),
    owner: hex32(n.owner, `${label}.owner`),
    salt: hex32(n.salt, `${label}.salt`),
  };
}
/** Normalises the structured witness of FORMAT.md section 9. */
export function normalizeWitness(w) {
  exactKeys(w, WITNESS_KEYS, "witness");
  exactKeys(w.terms, TERMS_KEYS, "terms");
  return {
    public: normalizeStatement(w.public),
    inputs: list(w.inputs, 2, "inputs").map((i, k) => {
      exactKeys(i, INPUT_KEYS, `inputs[${k}]`);
      return {
        note: normalizeNote(i.note, `inputs[${k}].note`),
        ask: hex32(i.ask, "ask"),
        nk: hex32(i.nk, "nk"),
        index: small(i.index, 0xffffffff, "index"),
        path: list(i.path, DEPTH, "path").map((p) => hex32(p, "path sibling")),
      };
    }),
    outputs: list(w.outputs, 2, "outputs").map((o, k) =>
      normalizeNote(o, `outputs[${k}]`),
    ),
    issuance_secret: hex32(w.issuance_secret, "issuance_secret"),
    issuance_supply: parseU64(w.issuance_supply, "issuance_supply").toString(10),
    issuance_salt: hex32(w.issuance_salt, "issuance_salt"),
    terms: {
      asset_a: hex32(w.terms.asset_a, "terms.asset_a"),
      amount_a: parseU64(w.terms.amount_a, "terms.amount_a").toString(10),
      asset_b: hex32(w.terms.asset_b, "terms.asset_b"),
      amount_b: parseU64(w.terms.amount_b, "terms.amount_b").toString(10),
      counter_outputs: list(w.terms.counter_outputs, 2, "counter_outputs").map(
        (x) => hex32(x, "counter output"),
      ),
      nonce: hex32(w.terms.nonce, "terms.nonce"),
    },
    recipient_owner: hex32(w.recipient_owner, "recipient_owner"),
    recipient_salt: hex32(w.recipient_salt, "recipient_salt"),
  };
}
/** Check 4 of FORMAT.md 6.2: private fields that must be zero for this kind. */
export function assertCanonicalWitness(w) {
  const kind = w.public.kind,
    exchange = kind === KIND.EXCHANGE_PRIVATE || kind === KIND.EXCHANGE_PUBLIC,
    pool = kind === KIND.POOL_BUY || kind === KIND.POOL_SELL,
    t = w.terms;
  if (
    (kind !== KIND.ISSUANCE &&
      (w.issuance_secret !== ZERO32 ||
        w.issuance_supply !== "0" ||
        w.issuance_salt !== ZERO32)) ||
    (!exchange &&
      (t.asset_a !== ZERO32 ||
        t.amount_a !== "0" ||
        t.asset_b !== ZERO32 ||
        t.amount_b !== "0" ||
        t.counter_outputs[0] !== ZERO32 ||
        t.counter_outputs[1] !== ZERO32 ||
        t.nonce !== ZERO32)) ||
    (!pool && (w.recipient_owner !== ZERO32 || w.recipient_salt !== ZERO32))
  )
    fail("noncanonical witness");
  return w;
}
function writeNote(out, offset, note) {
  Buffer.from(note.asset, "hex").copy(out, offset);
  out.writeBigUInt64LE(BigInt(note.amount), offset + 32);
  Buffer.from(note.owner, "hex").copy(out, offset + 40);
  Buffer.from(note.salt, "hex").copy(out, offset + 72);
}
/** The 3584 witness bytes. The statement is embedded byte-identically at 4..672. */
export function encodeWitness(witness, { canonical = true } = {}) {
  const w = normalizeWitness(witness);
  if (canonical) assertCanonicalWitness(w);
  const out = Buffer.alloc(WITNESS_BYTES);
  out.write(WITNESS_MAGIC, 0, "latin1");
  encodeJournal(w.public, { canonical }).copy(out, WO.statement);
  w.inputs.forEach((i, k) => {
    const base = WO.inputs + INPUT_BYTES * k;
    writeNote(out, base, i.note);
    Buffer.from(i.ask, "hex").copy(out, base + 104);
    Buffer.from(i.nk, "hex").copy(out, base + 136);
    out.writeUInt32LE(i.index, base + 168);
    i.path.forEach((p, l) => Buffer.from(p, "hex").copy(out, base + 172 + 32 * l));
  });
  w.outputs.forEach((o, k) => writeNote(out, WO.outputs + 104 * k, o));
  Buffer.from(w.issuance_secret, "hex").copy(out, WO.issuance_secret);
  out.writeBigUInt64LE(BigInt(w.issuance_supply), WO.issuance_supply);
  Buffer.from(w.issuance_salt, "hex").copy(out, WO.issuance_salt);
  const t = WO.terms;
  Buffer.from(w.terms.asset_a, "hex").copy(out, t);
  out.writeBigUInt64LE(BigInt(w.terms.amount_a), t + 32);
  Buffer.from(w.terms.asset_b, "hex").copy(out, t + 40);
  out.writeBigUInt64LE(BigInt(w.terms.amount_b), t + 72);
  Buffer.from(w.terms.counter_outputs[0], "hex").copy(out, t + 80);
  Buffer.from(w.terms.counter_outputs[1], "hex").copy(out, t + 112);
  Buffer.from(w.terms.nonce, "hex").copy(out, t + 144);
  Buffer.from(w.recipient_owner, "hex").copy(out, WO.recipient_owner);
  Buffer.from(w.recipient_salt, "hex").copy(out, WO.recipient_salt);
  return out;
}
/**
 * Decodes 3584 witness bytes. Refusals, in the order of FORMAT.md 6.2 checks
 * 0-4: `truncated wire` / `trailing wire bytes`, `witness wire domain`,
 * `statement wire domain`, `noncanonical kind`, `noncanonical role`,
 * `noncanonical statement`, `noncanonical witness`.
 */
export function decodeWitness(data, { canonical = true } = {}) {
  data = input(data, undefined, "witness");
  if (data.length < WITNESS_BYTES) fail("truncated wire");
  if (data.length > WITNESS_BYTES) fail("trailing wire bytes");
  if (data.toString("latin1", 0, 4) !== WITNESS_MAGIC) fail("witness wire domain");
  const h = (o) => data.toString("hex", o, o + 32),
    q = (o) => data.readBigUInt64LE(o).toString(10),
    note = (o) => ({ asset: h(o), amount: q(o + 32), owner: h(o + 40), salt: h(o + 72) }),
    t = WO.terms;
  const w = {
    public: decodeStatementAt(data, WO.statement, canonical),
    inputs: [0, 1].map((k) => {
      const base = WO.inputs + INPUT_BYTES * k;
      return {
        note: note(base),
        ask: h(base + 104),
        nk: h(base + 136),
        index: data.readUInt32LE(base + 168),
        path: Array.from({ length: DEPTH }, (_, l) => h(base + 172 + 32 * l)),
      };
    }),
    outputs: [0, 1].map((k) => note(WO.outputs + 104 * k)),
    issuance_secret: h(WO.issuance_secret),
    issuance_supply: q(WO.issuance_supply),
    issuance_salt: h(WO.issuance_salt),
    terms: {
      asset_a: h(t),
      amount_a: q(t + 32),
      asset_b: h(t + 40),
      amount_b: q(t + 72),
      counter_outputs: [h(t + 80), h(t + 112)],
      nonce: h(t + 144),
    },
    recipient_owner: h(WO.recipient_owner),
    recipient_salt: h(WO.recipient_salt),
  };
  return canonical ? assertCanonicalWitness(w) : w;
}

// ---------------------------------------------------------------------------
// Strict JSON forms of the proof host (FORMAT.md section 9)
// ---------------------------------------------------------------------------
const HEX32 = /^[0-9a-f]{64}$/;
const strictHex = (v, label) => {
  if (typeof v !== "string" || !HEX32.test(v)) fail(`${label} must be 64 lowercase hex characters`);
};
const strictAmount = (v, label) => {
  if (typeof v !== "string") fail(`${label} must be a decimal string`);
  parseAmount(v, label);
};
/** A statement exactly as the host prints it: hex strings, amount strings <= MAX_AMOUNT. */
export function assertStatementForm(s) {
  exactKeys(s, STATEMENT_KEYS, "statement");
  small(s.version, 0xffffffff, "version");
  small(s.kind, 6, "kind");
  small(s.role, 1, "role");
  for (const key of STATEMENT_HASHES) strictHex(s[key], key);
  for (const key of STATEMENT_U64) strictAmount(s[key], key);
  for (const key of ["nullifiers", "outputs", "envelopes"])
    list(s[key], 2, key).forEach((x) => strictHex(x, key));
  return s;
}

// ---------------------------------------------------------------------------
// Unauthenticated receipt-tail hint (diagnostics / optional pre-check only)
// ---------------------------------------------------------------------------
/**
 * A v4 proof is expected to be base64(bincode(Receipt)) as in v2/v3, ending
 * with the u64-LE journal length (668), the journal and 32 metadata bytes.
 * Reads that tail WITHOUT verifying anything; returns the 668 bytes or null.
 * Never a reason to accept anything.
 */
export function journalTailV4(proof) {
  if (typeof proof !== "string" || proof.length % 4 !== 0) return null;
  const text = proof.slice(-952);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) return null;
  const tail = Buffer.from(text, "base64"),
    start = tail.length - 32 - JOURNAL_BYTES;
  if (start < 8 || tail.readBigUInt64LE(start - 8) !== BigInt(JOURNAL_BYTES))
    return null;
  return Buffer.from(tail.subarray(start, start + JOURNAL_BYTES));
}
