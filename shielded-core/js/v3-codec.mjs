// Statement v3 codec and hash helpers (JavaScript side).
//
// Implements docs/protocol/phase2-wallet-exchange.md sections 3.3 (journal,
// "LSV3", 522 bytes), 3.4 (witness, "LWV3", 1774 bytes), 3.5 (hashes and
// domain-separation tags) and 3.6 (amount rules). The Rust relation is the
// authority on bytes; tests/v3-vectors.test.mjs checks this file against the
// relation's published vectors whenever they are present.
//
// Nothing here verifies a proof. Decoding a journal says nothing about whether
// a receipt for it exists.
//
// JS object forms (the only forms this module produces):
//   - every 32-byte value is a 64-character lowercase hex string,
//   - every u64 (amounts, supply, fee, expires) is a canonical decimal STRING,
//   - version / kind / role / index are JS numbers.
// Inputs may give 32-byte values as hex or as an array / Uint8Array of 32
// byte values (the form the v1/v2 proof host prints); a u64 is accepted only
// as a canonical decimal string or a bigint, never as a JS number.
import { createHash } from "node:crypto";
import { DEPTH } from "./primitives.mjs";

export const V3_VERSION = 3;
export const JOURNAL_MAGIC = "LSV3";
export const WITNESS_MAGIC = "LWV3";
export const JOURNAL_BYTES = 522;
export const WITNESS_BYTES = 982 + 2 * (140 + 32 * DEPTH); // 1774 at DEPTH = 8
export const ENVELOPE_BYTES_V3 = 3680;
export const MAX_AMOUNT = (1n << 63n) - 1n; // 9223372036854775807
export const U64_MAX = (1n << 64n) - 1n;
export const KIND = Object.freeze({
  SPEND: 0,
  ISSUANCE: 1,
  EXCHANGE_PRIVATE: 2,
  EXCHANGE_PUBLIC: 3,
});
export const ZERO32 = "00".repeat(32);
export const TAGS = Object.freeze({
  exchangeBinding: "Lathen/exchange-binding/v3",
  statementDomain: "Lathen/statement-domain/v3",
  envelope: "Lathen/envelope/v3",
  transaction: "Lathen/transaction/v3",
  address: "Lathen/address/v3",
});

export class V3CodecError extends Error {
  constructor(message) {
    super(message);
    this.name = "V3CodecError";
  }
}
const fail = (message) => {
  throw new V3CodecError(message);
};

// ---------------------------------------------------------------------------
// Scalars
// ---------------------------------------------------------------------------
const AMOUNT_TEXT = /^(0|[1-9][0-9]{0,18})$/;
const U64_TEXT = /^(0|[1-9][0-9]{0,19})$/;

/**
 * Strict amount parser (spec 3.6): a JS string matching ^(0|[1-9][0-9]{0,18})$
 * and at most MAX_AMOUNT. A bigint in range is accepted for in-memory use.
 * Numbers, booleans, hex, signs, exponents, whitespace and leading zeros are
 * rejected before any conversion.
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
/** Canonical decimal string of an amount (bigint or canonical string in). */
export const formatAmount = (value, label) =>
  parseAmount(value, label).toString(10);
/** Full-range u64 (used for `expires` only): decimal string or bigint. */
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
/** 32 (or n) bytes from lowercase hex or an array / Uint8Array of byte values. */
export function fixed(value, label = "value", n = 32) {
  if (typeof value === "string") {
    if (value.length === n * 2 && /^[0-9a-f]*$/.test(value))
      return Buffer.from(value, "hex");
  } else if (value instanceof Uint8Array || Array.isArray(value)) {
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
function pair(value, label) {
  if (!Array.isArray(value) || value.length !== 2)
    fail(`${label} must have exactly two entries`);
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

class Reader {
  constructor(data) {
    this.data = data;
    this.offset = 0;
  }
  take(n) {
    if (this.offset + n > this.data.length) fail("truncated");
    const out = this.data.subarray(this.offset, this.offset + n);
    this.offset += n;
    return out;
  }
  hex() {
    return this.take(32).toString("hex");
  }
  u8() {
    return this.take(1)[0];
  }
  u32() {
    return this.take(4).readUInt32LE(0);
  }
  u64() {
    return this.take(8).readBigUInt64LE(0);
  }
}
function input(data, length, label) {
  if (!(data instanceof Uint8Array)) fail(`${label} must be bytes`);
  // Exact length: truncation and trailing bytes are both rejected.
  if (data.length !== length) fail(`${label} must be exactly ${length} bytes`);
  return Buffer.from(data.buffer, data.byteOffset, data.length);
}

// ---------------------------------------------------------------------------
// Journal (public statement), spec 3.3
// ---------------------------------------------------------------------------
export const STATEMENT_KEYS = Object.freeze([
  "version",
  "chain",
  "domain",
  "root",
  "nullifiers",
  "outputs",
  "envelopes",
  "expires",
  "kind",
  "role",
  "fee_asset",
  "fee_amount",
  "issuance_asset",
  "issuance_cap",
  "exchange_binding",
  "swap_asset_a",
  "swap_amount_a",
  "swap_asset_b",
  "swap_amount_b",
]);

/**
 * Strict, canonical JS form of a v3 statement. Checks structure and the value
 * ranges the 522-byte layout can carry (exact key set, 32-byte values, u64
 * strings, kind 0-3, role 0-1). Does NOT apply the per-kind rules; see
 * assertCanonicalStatement.
 */
export function normalizeStatement(s) {
  exactKeys(s, STATEMENT_KEYS, "statement");
  if (s.version !== V3_VERSION) fail("statement version must be 3");
  const list = (value, label) =>
    pair(value, label).map((x, i) => hex32(x, `${label}[${i}]`));
  return {
    version: V3_VERSION,
    chain: hex32(s.chain, "chain"),
    domain: hex32(s.domain, "domain"),
    root: hex32(s.root, "root"),
    nullifiers: list(s.nullifiers, "nullifiers"),
    outputs: list(s.outputs, "outputs"),
    envelopes: list(s.envelopes, "envelopes"),
    expires: parseU64(s.expires, "expires").toString(10),
    kind: small(s.kind, 3, "kind"),
    role: small(s.role, 1, "role"),
    fee_asset: hex32(s.fee_asset, "fee_asset"),
    fee_amount: formatAmount(s.fee_amount, "fee_amount"),
    issuance_asset: hex32(s.issuance_asset, "issuance_asset"),
    issuance_cap: hex32(s.issuance_cap, "issuance_cap"),
    exchange_binding: hex32(s.exchange_binding, "exchange_binding"),
    swap_asset_a: hex32(s.swap_asset_a, "swap_asset_a"),
    swap_amount_a: formatAmount(s.swap_amount_a, "swap_amount_a"),
    swap_asset_b: hex32(s.swap_asset_b, "swap_asset_b"),
    swap_amount_b: formatAmount(s.swap_amount_b, "swap_amount_b"),
  };
}

/**
 * The header and zero rules the guest enforces on every journal it commits
 * (spec 3.3 "fields that do not apply to the kind must be all-zero", 3.9
 * steps 1-4 as far as they are visible in the public statement). A journal
 * that fails this can never have come from an honest v3 guest, so consumers
 * reject it instead of interpreting it. `s` must be normalised.
 */
export function assertCanonicalStatement(s) {
  assertStatementForm(s);
  const zero = (name) => s[name] === ZERO32,
    none = (name) => s[name] === "0";
  if (zero("chain") || zero("domain") || s.expires === "0")
    fail("statement domain fields must be non-zero");
  if (s.kind < KIND.EXCHANGE_PRIVATE && s.role !== 0)
    fail("role must be 0 unless the statement is an exchange half");
  if (none("fee_amount") !== zero("fee_asset")) fail("inconsistent fee fields");
  if (s.nullifiers[0] === s.nullifiers[1]) fail("duplicate nullifier");
  if (s.outputs[0] === s.outputs[1]) fail("duplicate output");
  if (s.envelopes.some((e) => e === ZERO32)) fail("zero envelope hash");
  const issuance = !zero("issuance_asset") || !zero("issuance_cap"),
    binding = !zero("exchange_binding"),
    swap =
      !zero("swap_asset_a") ||
      !none("swap_amount_a") ||
      !zero("swap_asset_b") ||
      !none("swap_amount_b");
  if (s.kind !== KIND.ISSUANCE && issuance)
    fail("issuance fields must be zero for this kind");
  if (s.kind < KIND.EXCHANGE_PRIVATE && binding)
    fail("exchange binding must be zero for this kind");
  if (s.kind >= KIND.EXCHANGE_PRIVATE && !binding)
    fail("exchange binding must be non-zero");
  if (s.kind !== KIND.EXCHANGE_PUBLIC && swap)
    fail("swap fields must be zero for this kind");
  if (s.kind === KIND.ISSUANCE && !none("fee_amount"))
    fail("issuance carries no fee");
  if (
    s.kind === KIND.EXCHANGE_PUBLIC &&
    (zero("swap_asset_a") ||
      zero("swap_asset_b") ||
      s.swap_asset_a === s.swap_asset_b ||
      none("swap_amount_a") ||
      none("swap_amount_b"))
  )
    fail("invalid public swap fields");
  return s;
}

/**
 * Checking level shared by encodeJournal / decodeJournal (`canonical` option):
 *   true (default)  every rule an honest journal satisfies (assertCanonicalStatement)
 *   "form"          only the relation wire decoder's rule (assertStatementForm)
 *   false           layout only (magic, version, kind and role range, amount range)
 */
function applyLevel(s, level) {
  if (level === true) assertCanonicalStatement(s);
  else if (level === "form") assertStatementForm(s);
  else if (level !== false) fail("invalid canonical level");
  return s;
}
/** 522 journal bytes from a statement (any accepted input form). */
export function encodeJournal(statement, { canonical = true } = {}) {
  const s = normalizeStatement(statement);
  applyLevel(s, canonical);
  const h = (x) => Buffer.from(x, "hex");
  const out = Buffer.concat([
    Buffer.from(JOURNAL_MAGIC, "latin1"),
    le32(s.version),
    h(s.chain),
    h(s.domain),
    h(s.root),
    ...s.nullifiers.map(h),
    ...s.outputs.map(h),
    ...s.envelopes.map(h),
    le64(BigInt(s.expires)),
    Buffer.from([s.kind, s.role]),
    h(s.fee_asset),
    le64(BigInt(s.fee_amount)),
    h(s.issuance_asset),
    h(s.issuance_cap),
    h(s.exchange_binding),
    h(s.swap_asset_a),
    le64(BigInt(s.swap_amount_a)),
    h(s.swap_asset_b),
    le64(BigInt(s.swap_amount_b)),
  ]);
  if (out.length !== JOURNAL_BYTES) fail("internal: journal length");
  return out;
}

function readStatement(r) {
  if (r.take(4).toString("latin1") !== JOURNAL_MAGIC) fail("bad journal magic");
  if (r.u32() !== V3_VERSION) fail("statement version must be 3");
  const amount = (label) => {
    const value = r.u64();
    if (value > MAX_AMOUNT) fail(`${label} out of range`);
    return value.toString(10);
  };
  const s = {
    version: V3_VERSION,
    chain: r.hex(),
    domain: r.hex(),
    root: r.hex(),
    nullifiers: [r.hex(), r.hex()],
    outputs: [r.hex(), r.hex()],
    envelopes: [r.hex(), r.hex()],
    expires: r.u64().toString(10),
    kind: r.u8(),
    role: r.u8(),
  };
  if (s.kind > 3) fail("kind out of range");
  if (s.role > 1) fail("role out of range");
  s.fee_asset = r.hex();
  s.fee_amount = amount("fee_amount");
  s.issuance_asset = r.hex();
  s.issuance_cap = r.hex();
  s.exchange_binding = r.hex();
  s.swap_asset_a = r.hex();
  s.swap_amount_a = amount("swap_amount_a");
  s.swap_asset_b = r.hex();
  s.swap_amount_b = amount("swap_amount_b");
  return s;
}
/**
 * Statement from exactly 522 journal bytes. Rejects any other length, a wrong
 * magic or version, kind > 3, role > 1, an amount above MAX_AMOUNT and (unless
 * `canonical: false`) any violation of the per-kind zero rules.
 */
export function decodeJournal(data, { canonical = true } = {}) {
  const r = new Reader(input(data, JOURNAL_BYTES, "journal"));
  const s = readStatement(r);
  if (r.offset !== JOURNAL_BYTES) fail("internal: journal length");
  applyLevel(s, canonical);
  return s;
}

// ---------------------------------------------------------------------------
// Witness (private), spec 3.4. Produced by wallets only; never sent to a node.
// ---------------------------------------------------------------------------
const NOTE_KEYS = ["asset", "amount", "owner", "salt"];
function normalizeNote(note, label) {
  exactKeys(note, NOTE_KEYS, label);
  return {
    asset: hex32(note.asset, `${label}.asset`),
    amount: formatAmount(note.amount, `${label}.amount`),
    owner: hex32(note.owner, `${label}.owner`),
    salt: hex32(note.salt, `${label}.salt`),
  };
}
export function normalizeWitness(w) {
  exactKeys(
    w,
    [
      "public",
      "inputs",
      "outputs",
      "issuance_secret",
      "issuance_supply",
      "issuance_salt",
      "terms",
    ],
    "witness",
  );
  const inputs = pair(w.inputs, "inputs").map((x, i) => {
    exactKeys(x, ["note", "secret", "index", "path"], `inputs[${i}]`);
    if (!Array.isArray(x.path) || x.path.length !== DEPTH)
      fail(`inputs[${i}].path must have ${DEPTH} entries`);
    return {
      note: normalizeNote(x.note, `inputs[${i}].note`),
      secret: hex32(x.secret, `inputs[${i}].secret`),
      index: small(x.index, 0xffffffff, `inputs[${i}].index`),
      path: x.path.map((p, level) => hex32(p, `inputs[${i}].path[${level}]`)),
    };
  });
  exactKeys(
    w.terms,
    ["asset_a", "amount_a", "asset_b", "amount_b", "counter_outputs", "nonce"],
    "terms",
  );
  return {
    public: normalizeStatement(w.public),
    inputs,
    outputs: pair(w.outputs, "outputs").map((n, i) =>
      normalizeNote(n, `outputs[${i}]`),
    ),
    issuance_secret: hex32(w.issuance_secret, "issuance_secret"),
    issuance_supply: formatAmount(w.issuance_supply, "issuance_supply"),
    issuance_salt: hex32(w.issuance_salt, "issuance_salt"),
    terms: {
      asset_a: hex32(w.terms.asset_a, "terms.asset_a"),
      amount_a: formatAmount(w.terms.amount_a, "terms.amount_a"),
      asset_b: hex32(w.terms.asset_b, "terms.asset_b"),
      amount_b: formatAmount(w.terms.amount_b, "terms.amount_b"),
      counter_outputs: pair(w.terms.counter_outputs, "terms.counter_outputs").map(
        (x, i) => hex32(x, `terms.counter_outputs[${i}]`),
      ),
      nonce: hex32(w.terms.nonce, "terms.nonce"),
    },
  };
}
/**
 * 1774 witness bytes. The embedded statement is written without the per-kind
 * canonical check: whether a witness is VALID is the relation's decision
 * (js/v3-relation.mjs mirrors it); this function only fixes the bytes.
 */
export function encodeWitness(witness) {
  const w = normalizeWitness(witness),
    h = (x) => Buffer.from(x, "hex");
  const note = (n) => [h(n.asset), le64(BigInt(n.amount)), h(n.owner), h(n.salt)];
  const out = Buffer.concat([
    Buffer.from(WITNESS_MAGIC, "latin1"),
    encodeJournal(w.public, { canonical: false }),
    ...w.inputs.flatMap((x) => [
      ...note(x.note),
      h(x.secret),
      le32(x.index),
      ...x.path.map(h),
    ]),
    ...w.outputs.flatMap(note),
    h(w.issuance_secret),
    le64(BigInt(w.issuance_supply)),
    h(w.issuance_salt),
    h(w.terms.asset_a),
    le64(BigInt(w.terms.amount_a)),
    h(w.terms.asset_b),
    le64(BigInt(w.terms.amount_b)),
    ...w.terms.counter_outputs.map(h),
    h(w.terms.nonce),
  ]);
  if (out.length !== WITNESS_BYTES) fail("internal: witness length");
  return out;
}
export function decodeWitness(data) {
  const r = new Reader(input(data, WITNESS_BYTES, "witness"));
  if (r.take(4).toString("latin1") !== WITNESS_MAGIC) fail("bad witness magic");
  const amount = (label) => {
    const value = r.u64();
    if (value > MAX_AMOUNT) fail(`${label} out of range`);
    return value.toString(10);
  };
  const note = (label) => ({
    asset: r.hex(),
    amount: amount(`${label}.amount`),
    owner: r.hex(),
    salt: r.hex(),
  });
  const w = { public: readStatement(r), inputs: [], outputs: [] };
  for (let i = 0; i < 2; i++)
    w.inputs.push({
      note: note(`inputs[${i}].note`),
      secret: r.hex(),
      index: r.u32(),
      path: Array.from({ length: DEPTH }, () => r.hex()),
    });
  for (let i = 0; i < 2; i++) w.outputs.push(note(`outputs[${i}]`));
  w.issuance_secret = r.hex();
  w.issuance_supply = amount("issuance_supply");
  w.issuance_salt = r.hex();
  w.terms = {
    asset_a: r.hex(),
    amount_a: amount("terms.amount_a"),
    asset_b: r.hex(),
    amount_b: amount("terms.amount_b"),
    counter_outputs: [r.hex(), r.hex()],
    nonce: r.hex(),
  };
  if (r.offset !== WITNESS_BYTES) fail("internal: witness length");
  return assertWitnessForm(w);
}
/**
 * Canonical FORM of a statement, exactly the relation's wire-decoder rule
 * (`check_form_statement`): role 0 unless an exchange half, and zero in every
 * field that does not apply to the kind. `s` must be normalised.
 */
export function assertStatementForm(s) {
  const exchange = s.kind >= KIND.EXCHANGE_PRIVATE;
  if (!exchange && s.role !== 0) fail("noncanonical statement");
  if (
    s.kind !== KIND.ISSUANCE &&
    (s.issuance_asset !== ZERO32 || s.issuance_cap !== ZERO32)
  )
    fail("noncanonical statement");
  if (!exchange && s.exchange_binding !== ZERO32) fail("noncanonical statement");
  if (
    s.kind !== KIND.EXCHANGE_PUBLIC &&
    (s.swap_asset_a !== ZERO32 ||
      s.swap_amount_a !== "0" ||
      s.swap_asset_b !== ZERO32 ||
      s.swap_amount_b !== "0")
  )
    fail("noncanonical statement");
  return s;
}
/**
 * Canonical FORM of a witness (`check_form_witness`): the statement's form,
 * issuance witness fields zero unless kind 1, terms zero unless an exchange.
 * `w` must be normalised. Says nothing about whether the witness is valid.
 */
export function assertWitnessForm(w) {
  assertStatementForm(w.public);
  const kind = w.public.kind,
    t = w.terms;
  if (
    kind !== KIND.ISSUANCE &&
    (w.issuance_secret !== ZERO32 ||
      w.issuance_supply !== "0" ||
      w.issuance_salt !== ZERO32)
  )
    fail("noncanonical witness");
  if (
    kind < KIND.EXCHANGE_PRIVATE &&
    (t.asset_a !== ZERO32 ||
      t.amount_a !== "0" ||
      t.asset_b !== ZERO32 ||
      t.amount_b !== "0" ||
      t.counter_outputs.some((c) => c !== ZERO32) ||
      t.nonce !== ZERO32)
  )
    fail("noncanonical witness");
  return w;
}

// ---------------------------------------------------------------------------
// Hashes, spec 3.5
// ---------------------------------------------------------------------------
const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const part of parts) h.update(part);
  return h.digest();
};
/**
 * Framed tagged hash: SHA-256( u8(len(tag)) ‖ tag ‖ data ). The tag is ASCII,
 * 1-63 bytes, and never 76 bytes long ('L', the first byte of every legacy
 * preimage), so framed and legacy domains cannot coincide.
 */
export function taggedHash(tag, ...data) {
  if (typeof tag !== "string" || !/^[\x21-\x7e]{1,63}$/.test(tag))
    fail("invalid hash tag");
  return sha256(Buffer.from([tag.length]), Buffer.from(tag, "latin1"), ...data);
}
/** `domain` journal field: TH(statement-domain, chain ‖ genesis_hash(64)). */
export function statementDomain(chainId, genesisHash) {
  return taggedHash(
    TAGS.statementDomain,
    fixed(chainId, "chain"),
    fixed(genesisHash, "genesis hash", 64),
  );
}
/**
 * One-time exchange binding (340-byte preimage). `outputsRole0` /
 * `outputsRole1` are each party's two output commitments in journal order.
 * Only kinds 2 and 3 carry a binding in their journal; the guest computes the
 * hash for every kind (constant execution shape), so any kind 0-3 is accepted
 * here.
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
  small(kind, 3, "kind");
  return taggedHash(
    TAGS.exchangeBinding,
    fixed(chain, "chain"),
    fixed(domain, "domain"),
    Buffer.from([kind]),
    fixed(assetA, "assetA"),
    le64(parseAmount(amountA, "amountA")),
    fixed(assetB, "assetB"),
    le64(parseAmount(amountB, "amountB")),
    le64(parseU64(expires, "expires")),
    ...pair(outputsRole0, "outputsRole0").map((x) => fixed(x, "output")),
    ...pair(outputsRole1, "outputsRole1").map((x) => fixed(x, "output")),
    fixed(nonce, "nonce"),
  );
}
/** Envelope bytes from a Buffer or its canonical base64 text. */
export function envelopeBytes(envelope) {
  let data = envelope;
  if (typeof envelope === "string") {
    data = Buffer.from(envelope, "base64");
    if (data.toString("base64") !== envelope) fail("non-canonical envelope");
  }
  if (!(data instanceof Uint8Array) || data.length !== ENVELOPE_BYTES_V3)
    fail("envelope must be exactly 3680 bytes");
  return data;
}
/** Tagged envelope hash binding chain and output index (0 or 1 within its proof). */
export function envelopeHashV3(chain, outputIndex, envelope) {
  return taggedHash(
    TAGS.envelope,
    fixed(chain, "chain"),
    Buffer.from([small(outputIndex, 1, "output index")]),
    envelopeBytes(envelope),
  );
}
/** Transaction id over one or two 522-byte journals (never over receipt bytes). */
export function transactionId(journals) {
  if (!Array.isArray(journals) || journals.length < 1 || journals.length > 2)
    fail("one or two journals required");
  return taggedHash(
    TAGS.transaction,
    ...journals.map((j) => input(j, JOURNAL_BYTES, "journal")),
  );
}
/** Four-byte address check value (spec 6.5). */
export function addressCheck(chain, index, owner, kemPublic) {
  if (!(kemPublic instanceof Uint8Array) || kemPublic.length !== 1568)
    fail("ML-KEM-1024 public key must be 1568 bytes");
  return taggedHash(
    TAGS.address,
    fixed(chain, "chain"),
    le32(small(index, 0xffffffff, "address index")),
    fixed(owner, "owner"),
    kemPublic,
  ).subarray(0, 4);
}

// Legacy hashes (spec 2.2), unchanged byte for byte, with strict amounts.
export const ownerOf = (secret) =>
  sha256("Lathen/owner/v1", fixed(secret, "secret"));
export const noteCommitment = (chain, note) =>
  sha256(
    "Lathen/note/v1",
    fixed(chain, "chain"),
    fixed(note.asset, "asset"),
    le64(parseAmount(note.amount, "amount")),
    fixed(note.owner, "owner"),
    fixed(note.salt, "salt"),
  );
export const noteNullifier = (chain, secret, commitment) =>
  sha256(
    "Lathen/nullifier/v1",
    fixed(chain, "chain"),
    fixed(secret, "secret"),
    fixed(commitment, "commitment"),
  );
export const treeParent = (left, right) =>
  sha256("Lathen/tree/v1", fixed(left, "left"), fixed(right, "right"));
export const assetId = (chain, issuanceSecret) =>
  sha256("Lathen/asset/v1", fixed(chain, "chain"), fixed(issuanceSecret, "secret"));
export const issuanceCap = (chain, asset, supply, salt) =>
  sha256(
    "Lathen/issuance-cap/v2",
    fixed(chain, "chain"),
    fixed(asset, "asset"),
    le64(parseAmount(supply, "supply")),
    fixed(salt, "salt"),
  );
/** Root reached from a leaf commitment along a leaf-to-root sibling path. */
export function merkleRoot(leaf, index, path) {
  let node = fixed(leaf, "leaf");
  if (!Array.isArray(path) || path.length !== DEPTH) fail("invalid path");
  path.forEach((sibling, level) => {
    node =
      ((index >>> level) & 1) === 0
        ? treeParent(node, sibling)
        : treeParent(sibling, node);
  });
  return node;
}

// ---------------------------------------------------------------------------
// Unauthenticated receipt-tail hint (admission pre-check only)
// ---------------------------------------------------------------------------
/**
 * A v3 proof is expected to be base64(bincode(Receipt)) like v2, so it ends
 * with the u64-LE journal length (522), the journal and 32 metadata bytes.
 * Reads that tail WITHOUT verifying anything; returns a normalised statement
 * or null. Only ever used to refuse a submission early.
 */
export function journalHintV3(proof) {
  if (typeof proof !== "string" || proof.length % 4 !== 0) return null;
  const text = proof.slice(-752);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) return null;
  const tail = Buffer.from(text, "base64"),
    start = tail.length - 32 - JOURNAL_BYTES;
  if (start < 8 || tail.readBigUInt64LE(start - 8) !== BigInt(JOURNAL_BYTES))
    return null;
  try {
    return decodeJournal(tail.subarray(start, start + JOURNAL_BYTES), {
      canonical: false,
    });
  } catch {
    return null;
  }
}
