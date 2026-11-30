// Lathen BFT v1 ("lathen-bft/1"): data formats, hashes, signing preimages,
// validator sets, commit certificates, equivocation evidence and validator-set
// updates.
//
// Consensus message types and their checks.
// See docs/chain/consensus-implementation.md.
//
// Everything in this file is pure: no I/O, no clock, no randomness (the
// default ML-DSA-87 signer uses the library's hedged signing).
//
// Signature schemes are injected as a `crypto` object so the simulation
// harness can run thousands of seeded runs with a fast stand-in:
//   crypto = { name, sign(context, bytes, secretKey) -> Uint8Array,
//              verify(context, bytes, signature, publicKey) -> boolean,
//              publicKeyBytes }
// The ONLY scheme a real chain may use is `mlDsa87Crypto` (the default).
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { canonical } from "./primitives.mjs";
import { taggedHash } from "./v4-codec.mjs";

export const CONSENSUS_PROTOCOL = "lathen-bft/1";
export const MAX_VALIDATORS = 16;
export const MAX_POWER = 1_000_000;
export const ML_DSA87_PUBLIC_KEY_BYTES = 2592;
export const ML_DSA87_SIGNATURE_BYTES = 4627;
export const SIGNING_PREIMAGE_BYTES = 178;
export const MAX_SIGNATURE_CHARS = 8192;
export const MAX_ROUND = 1_000_000;

export const CONSENSUS_TAGS = Object.freeze({
  validatorId: "Lathen/v4/validator-id",
  validatorSet: "Lathen/v4/validator-set",
  setUpdate: "Lathen/v4/validator-set-update",
  evidence: "Lathen/v4/consensus-evidence",
  order: "Lathen/v4/order",
});
/** ML-DSA context strings. Every purpose has its own; none is shared with the v1-v3 chain. */
export const CONSENSUS_CONTEXTS = Object.freeze({
  proposal: "Lathen/v4/consensus/proposal",
  prevote: "Lathen/v4/consensus/prevote",
  precommit: "Lathen/v4/consensus/precommit",
  setUpdate: "Lathen/v4/consensus/validator-set-update",
  setJoin: "Lathen/v4/consensus/validator-set-join",
});
export const STEP_TYPES = Object.freeze({ proposal: 0, prevote: 1, precommit: 2 });
export const DEFAULT_CONSENSUS_PARAMS = Object.freeze({
  // Round r uses base + r * delta. Placeholders chosen for ~0.3 s proof
  // verification and 8 transactions per block; NOT derived from a deployment.
  timeoutProposeMs: 4_000,
  timeoutProposeDeltaMs: 1_000,
  timeoutPrevoteMs: 1_000,
  timeoutPrevoteDeltaMs: 500,
  timeoutPrecommitMs: 1_000,
  timeoutPrecommitDeltaMs: 500,
  // A set update included at height H takes effect at a stated height >= H + setUpdateDelay.
  setUpdateDelay: 2,
  // Evidence is accepted for equivocation at heights in [H - evidenceMaxAge, H].
  evidenceMaxAge: 10_000,
  maxEvidencePerBlock: 4,
});
const PARAM_BOUNDS = {
  timeoutProposeMs: [10, 600_000],
  timeoutProposeDeltaMs: [0, 60_000],
  timeoutPrevoteMs: [10, 600_000],
  timeoutPrevoteDeltaMs: [0, 60_000],
  timeoutPrecommitMs: [10, 600_000],
  timeoutPrecommitDeltaMs: [0, 60_000],
  setUpdateDelay: [1, 100_000],
  evidenceMaxAge: [1, 10_000_000],
  maxEvidencePerBlock: [0, 16],
};

const HEX32 = /^[0-9a-f]{64}$/;
const HEX64 = /^[0-9a-f]{128}$/;
const hx = (value) => Buffer.from(value, "hex");
const fail = (message) => {
  throw new ConsensusError(message);
};
export class ConsensusError extends Error {
  constructor(message) {
    super(message);
    this.name = "ConsensusError";
  }
}
function exact(value, keys) {
  return (
    !!value &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).sort().join(",") === [...keys].sort().join(",")
  );
}
function b64(text, maxChars) {
  if (typeof text !== "string" || text.length === 0 || text.length > maxChars) return null;
  const bytes = Buffer.from(text, "base64");
  return bytes.toString("base64") === text ? bytes : null;
}

// ---------------------------------------------------------------------------
// Signature schemes
// ---------------------------------------------------------------------------
const encoder = new TextEncoder();
export const mlDsa87Crypto = Object.freeze({
  name: "ML-DSA-87",
  publicKeyBytes: ML_DSA87_PUBLIC_KEY_BYTES,
  sign: (context, bytes, secretKey) =>
    ml_dsa87.sign(bytes, secretKey, { context: encoder.encode(context) }),
  verify(context, bytes, signature, publicKey) {
    try {
      return ml_dsa87.verify(signature, bytes, publicKey, { context: encoder.encode(context) });
    } catch {
      return false;
    }
  },
  keygen: (seed) => (seed ? ml_dsa87.keygen(seed) : ml_dsa87.keygen()),
});

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------
export function validateConsensusParams(params) {
  if (!exact(params, Object.keys(PARAM_BOUNDS))) fail("unexpected consensus parameters");
  for (const [name, [min, max]] of Object.entries(PARAM_BOUNDS))
    if (!Number.isSafeInteger(params[name]) || params[name] < min || params[name] > max)
      fail(`consensus parameter ${name} out of range`);
  return params;
}
export const timeoutMs = (params, step, round) =>
  step === "propose"
    ? params.timeoutProposeMs + round * params.timeoutProposeDeltaMs
    : step === "prevote"
      ? params.timeoutPrevoteMs + round * params.timeoutPrevoteDeltaMs
      : params.timeoutPrecommitMs + round * params.timeoutPrecommitDeltaMs;

// ---------------------------------------------------------------------------
// Validator sets
// ---------------------------------------------------------------------------
export const validatorId = (consensusKeyBytes) =>
  taggedHash(CONSENSUS_TAGS.validatorId, consensusKeyBytes).toString("hex");

/**
 * Validates and normalises a list of `{ consensusKey, governanceKey, power }`
 * (base64 keys). Returns a frozen set:
 *   { validators: [{ id, consensusKey, governanceKey, power, consensusKeyBytes,
 *     governanceKeyBytes }], totalPower, entries (the canonical JSON form) }
 * Validators MUST already be sorted ascending by id (index = position).
 *
 * The same key may serve as consensus AND governance key only in a
 * single-validator set (solo development chain).
 */
export function makeValidatorSet(list, { publicKeyBytes = ML_DSA87_PUBLIC_KEY_BYTES } = {}) {
  if (!Array.isArray(list) || list.length < 1 || list.length > MAX_VALIDATORS)
    fail(`a validator set has 1..${MAX_VALIDATORS} validators`);
  const validators = [],
    seen = new Set();
  let totalPower = 0;
  for (const entry of list) {
    if (!exact(entry, ["consensusKey", "governanceKey", "power"])) fail("unexpected validator fields");
    const consensusKeyBytes = b64(entry.consensusKey, 2 * publicKeyBytes),
      governanceKeyBytes = b64(entry.governanceKey, 2 * publicKeyBytes);
    if (
      !consensusKeyBytes ||
      !governanceKeyBytes ||
      consensusKeyBytes.length !== publicKeyBytes ||
      governanceKeyBytes.length !== publicKeyBytes
    )
      fail("invalid validator key");
    if (!Number.isSafeInteger(entry.power) || entry.power < 1 || entry.power > MAX_POWER)
      fail("validator power out of range");
    if (entry.consensusKey === entry.governanceKey && list.length !== 1)
      fail("consensus and governance keys must differ in a multi-validator set");
    for (const key of new Set([entry.consensusKey, entry.governanceKey])) {
      if (seen.has(key)) fail("duplicate validator key");
      seen.add(key);
    }
    const id = validatorId(consensusKeyBytes);
    if (validators.length && !(validators.at(-1).id < id)) fail("validators must be sorted by id");
    totalPower += entry.power;
    validators.push(
      Object.freeze({
        id,
        consensusKey: entry.consensusKey,
        governanceKey: entry.governanceKey,
        power: entry.power,
        consensusKeyBytes,
        governanceKeyBytes,
      }),
    );
  }
  return Object.freeze({
    validators: Object.freeze(validators),
    totalPower,
    entries: Object.freeze(
      validators.map((v) =>
        Object.freeze({ consensusKey: v.consensusKey, governanceKey: v.governanceKey, power: v.power }),
      ),
    ),
  });
}
/** Sorts `{ consensusKey, governanceKey, power }` entries by validator id (helper for tools). */
export function sortValidatorEntries(list) {
  return [...list]
    .map((v) => ({ v, id: validatorId(Buffer.from(v.consensusKey, "base64")) }))
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    .map(({ v }) => ({ consensusKey: v.consensusKey, governanceKey: v.governanceKey, power: v.power }));
}
/** 32-byte hash (hex) of a validator set, bound to the chain id. */
export const validatorSetHash = (chainId, set) =>
  taggedHash(CONSENSUS_TAGS.validatorSet, hx(chainId), Buffer.from(canonical(set.entries), "utf8")).toString("hex");
/** Strictly more than two thirds of the total voting power. */
export const isQuorum = (power, total) => 3 * power > 2 * total;
/**
 * More than the tolerated faulty power f = floor((total - 1) / 3), i.e. "f + 1":
 * at least one honest validator is among them. Used for liveness rules only
 * (round skip, leaving the idle step), never to decide.
 */
export const isOneThird = (power, total) => power > Math.floor((total - 1) / 3);
/** Largest Byzantine power the set tolerates: the largest f with 3f < total. */
export const faultTolerance = (set) => Math.floor((set.totalPower - 1) / 3);
/** Round-robin by index; voting power does not affect proposer frequency (documented decision). */
export const proposerIndex = (set, height, round) => (height + round) % set.validators.length;

// ---------------------------------------------------------------------------
// Signing preimages
// ---------------------------------------------------------------------------
/**
 * Fixed-width 178-byte preimage of every consensus signature:
 *   type u8 (0 proposal, 1 prevote, 2 precommit) | chainId 32 | genesisHash 64 |
 *   setHash 32 | height u64 LE | round u32 LE | hasBlock u8 | blockId 32 |
 *   validRound i32 LE (-1 for votes and for a fresh proposal)
 * The ML-DSA context string repeats the type, so a signature for one step can
 * never verify for another, for another chain, genesis, set, height or round.
 */
export function signingPreimage(binding, type, { height, round, blockId = null, validRound = -1 }) {
  const step = STEP_TYPES[type];
  if (step === undefined) fail("unknown message type");
  if (!Number.isSafeInteger(height) || height < 1) fail("invalid height");
  if (!Number.isSafeInteger(round) || round < 0 || round > MAX_ROUND) fail("invalid round");
  if (blockId !== null && !HEX32.test(blockId)) fail("invalid block id");
  if (type === "proposal" ? blockId === null : validRound !== -1) fail("invalid message");
  if (!Number.isSafeInteger(validRound) || validRound < -1 || validRound >= round)
    if (validRound !== -1) fail("invalid valid round");
  const out = Buffer.alloc(SIGNING_PREIMAGE_BYTES);
  let at = 0;
  out.writeUInt8(step, at++);
  at += hx(binding.chainId).copy(out, at);
  at += hx(binding.genesisHash).copy(out, at);
  at += hx(binding.setHash).copy(out, at);
  out.writeBigUInt64LE(BigInt(height), at);
  at += 8;
  out.writeUInt32LE(round, at);
  at += 4;
  out.writeUInt8(blockId === null ? 0 : 1, at++);
  if (blockId !== null) hx(blockId).copy(out, at);
  at += 32;
  out.writeInt32LE(validRound, at);
  return out;
}
export function makeBinding(chainId, genesisHash, set) {
  if (!HEX32.test(chainId) || !HEX64.test(genesisHash)) fail("invalid chain binding");
  return Object.freeze({ chainId, genesisHash, setHash: validatorSetHash(chainId, set) });
}

// ---------------------------------------------------------------------------
// Signed messages
// ---------------------------------------------------------------------------
const VOTE_KEYS = ["type", "height", "round", "blockId", "validator", "signature"];
const PROPOSAL_KEYS = ["type", "height", "round", "validRound", "blockId", "validator", "signature"];

/** Shape check of a signed message (proposal without its block, or a vote). No signature check. */
export function isSignedMessageShape(message, n) {
  if (!message || typeof message !== "object") return false;
  const proposal = message.type === "proposal";
  if (!exact(message, proposal ? PROPOSAL_KEYS : VOTE_KEYS)) return false;
  return (
    (proposal || message.type === "prevote" || message.type === "precommit") &&
    Number.isSafeInteger(message.height) &&
    message.height >= 1 &&
    Number.isSafeInteger(message.round) &&
    message.round >= 0 &&
    message.round <= MAX_ROUND &&
    (proposal
      ? typeof message.blockId === "string" &&
        HEX32.test(message.blockId) &&
        Number.isSafeInteger(message.validRound) &&
        message.validRound >= -1 &&
        message.validRound < message.round
      : message.blockId === null || (typeof message.blockId === "string" && HEX32.test(message.blockId))) &&
    Number.isSafeInteger(message.validator) &&
    message.validator >= 0 &&
    message.validator < n &&
    typeof message.signature === "string" &&
    message.signature.length <= MAX_SIGNATURE_CHARS
  );
}
export function signMessage(crypto, binding, secretKey, fields) {
  const { type, height, round, blockId = null, validRound = -1, validator } = fields;
  const signature = Buffer.from(
    crypto.sign(CONSENSUS_CONTEXTS[type], signingPreimage(binding, type, { height, round, blockId, validRound }), secretKey),
  ).toString("base64");
  return type === "proposal"
    ? { type, height, round, validRound, blockId, validator, signature }
    : { type, height, round, blockId, validator, signature };
}
/** Verifies the signature of a shape-checked message under `set` (the set of message.height). */
export function verifyMessage(crypto, binding, set, message) {
  const signature = b64(message.signature, MAX_SIGNATURE_CHARS);
  if (!signature) return false;
  let preimage;
  try {
    preimage = signingPreimage(binding, message.type, {
      height: message.height,
      round: message.round,
      blockId: message.blockId,
      validRound: message.type === "proposal" ? message.validRound : -1,
    });
  } catch {
    return false;
  }
  return crypto.verify(
    CONSENSUS_CONTEXTS[message.type],
    preimage,
    signature,
    set.validators[message.validator].consensusKeyBytes,
  );
}

// ---------------------------------------------------------------------------
// Commit certificates
// ---------------------------------------------------------------------------
const CERTIFICATE_KEYS = ["height", "round", "blockId", "setHash", "signers", "signatures"];
/**
 * A commit certificate: precommit signatures by more than two thirds of the
 * voting power of the set in force at `height`, all over the SAME preimage
 * (height, round, blockId).
 *   { height, round, blockId, setHash, signers: [index ascending], signatures: [base64] }
 * A certificate for a block is not unique and is not part of any hash.
 */
export function buildCertificate(binding, height, round, blockId, precommits) {
  const sorted = [...precommits].sort((a, b) => a.validator - b.validator);
  return {
    height,
    round,
    blockId,
    setHash: binding.setHash,
    signers: sorted.map((v) => v.validator),
    signatures: sorted.map((v) => v.signature),
  };
}
/**
 * Throws ConsensusError unless `certificate` is a valid commit certificate
 * for (height, blockId) under `set`. EVERY listed signature must verify: one
 * bad signature rejects the certificate even if a quorum of others is good.
 */
export function verifyCertificate(crypto, binding, set, certificate, { height, blockId }) {
  if (!exact(certificate, CERTIFICATE_KEYS)) fail("malformed commit certificate");
  const c = certificate,
    n = set.validators.length;
  if (
    c.height !== height ||
    c.blockId !== blockId ||
    c.setHash !== binding.setHash ||
    !Number.isSafeInteger(c.round) ||
    c.round < 0 ||
    c.round > MAX_ROUND ||
    !Array.isArray(c.signers) ||
    !Array.isArray(c.signatures) ||
    c.signers.length !== c.signatures.length ||
    c.signers.length < 1 ||
    c.signers.length > n
  )
    fail("commit certificate does not match this block or validator set");
  let power = 0,
    last = -1;
  for (const index of c.signers) {
    if (!Number.isSafeInteger(index) || index <= last || index >= n) fail("invalid commit certificate signers");
    last = index;
    power += set.validators[index].power;
  }
  if (!isQuorum(power, set.totalPower)) fail("commit certificate has no quorum");
  const preimage = signingPreimage(binding, "precommit", { height, round: c.round, blockId });
  for (let i = 0; i < c.signers.length; i++) {
    const signature = b64(c.signatures[i], MAX_SIGNATURE_CHARS);
    if (
      !signature ||
      !crypto.verify(CONSENSUS_CONTEXTS.precommit, preimage, signature, set.validators[c.signers[i]].consensusKeyBytes)
    )
      fail("commit certificate signature failed");
  }
  return { round: c.round, power };
}

// ---------------------------------------------------------------------------
// Equivocation evidence
// ---------------------------------------------------------------------------
/**
 * Evidence that one validator signed two conflicting messages of the same
 * type for one (height, round):
 *   { type: "equivocation", a: <signed message>, b: <signed message> }
 * with a.signature < b.signature (canonical order). Proposals conflict when
 * blockId or validRound differ; votes when blockId differs.
 */
export function makeEvidence(a, b) {
  const [x, y] = a.signature < b.signature ? [a, b] : [b, a];
  return { type: "equivocation", a: { ...x }, b: { ...y } };
}
export const evidenceId = (evidence) =>
  taggedHash(CONSENSUS_TAGS.evidence, Buffer.from(canonical(evidence), "utf8")).toString("hex");
/** One offence per (validator, height, round, type): the key under which a ledger records it. */
export const evidenceKey = (evidence, set) =>
  `${set.validators[evidence.a.validator].id}:${evidence.a.height}:${evidence.a.round}:${evidence.a.type}`;
/** Throws unless `evidence` proves an equivocation under `set` (the set of evidence.a.height). */
export function verifyEvidence(crypto, binding, set, evidence) {
  if (!exact(evidence, ["type", "a", "b"]) || evidence.type !== "equivocation") fail("malformed evidence");
  const { a, b } = evidence,
    n = set.validators.length;
  if (!isSignedMessageShape(a, n) || !isSignedMessageShape(b, n)) fail("malformed evidence");
  if (
    a.type !== b.type ||
    a.height !== b.height ||
    a.round !== b.round ||
    a.validator !== b.validator ||
    !(a.signature < b.signature) ||
    (a.blockId === b.blockId && (a.type !== "proposal" || a.validRound === b.validRound))
  )
    fail("evidence does not show conflicting messages");
  if (!verifyMessage(crypto, binding, set, a) || !verifyMessage(crypto, binding, set, b))
    fail("evidence signature failed");
  return { validator: a.validator, id: set.validators[a.validator].id, height: a.height, round: a.round, kind: a.type };
}

// ---------------------------------------------------------------------------
// Validator-set updates
// ---------------------------------------------------------------------------
const UPDATE_PAYLOAD_KEYS = ["purpose", "chainId", "genesisHash", "previousSetHash", "validators", "effectiveHeight"];
export const setUpdateDigest = (payload) =>
  taggedHash(CONSENSUS_TAGS.setUpdate, Buffer.from(canonical(payload), "utf8"));
export function makeSetUpdatePayload({ chainId, genesisHash, previousSetHash, validators, effectiveHeight }) {
  return {
    purpose: CONSENSUS_TAGS.setUpdate,
    chainId,
    genesisHash,
    previousSetHash,
    validators: sortValidatorEntries(validators),
    effectiveHeight,
  };
}
/** Governance-key approval of a set update by validator `index` of the CURRENT set. */
export const approveSetUpdate = (crypto, payload, index, governanceSecretKey) => ({
  validator: index,
  signature: Buffer.from(crypto.sign(CONSENSUS_CONTEXTS.setUpdate, setUpdateDigest(payload), governanceSecretKey)).toString("base64"),
});
/** Proof of possession and consent of a NEW validator: both of its keys sign the payload. */
export const joinSetUpdate = (crypto, payload, consensusKey, consensusSecretKey, governanceSecretKey) => ({
  consensusKey,
  consensusSignature: Buffer.from(crypto.sign(CONSENSUS_CONTEXTS.setJoin, setUpdateDigest(payload), consensusSecretKey)).toString("base64"),
  governanceSignature: Buffer.from(crypto.sign(CONSENSUS_CONTEXTS.setJoin, setUpdateDigest(payload), governanceSecretKey)).toString("base64"),
});
/**
 * Validates a set update against the set in force (`current`) for inclusion
 * in the block at `height`. Returns the new set. Rules:
 *   - bound to chain, genesis and the hash of the current set;
 *   - effectiveHeight in [height + setUpdateDelay, height + 1_000_000];
 *   - at most ONE validator added, removed, replaced or changed per update;
 *   - approvals: valid governance signatures of current validators holding
 *     more than two thirds of the current voting power (every listed
 *     approval must verify);
 *   - a join (both new keys sign) for every validator whose consensus key is new.
 */
export function verifySetUpdate(crypto, { chainId, genesisHash }, current, update, { height, setUpdateDelay }) {
  if (!exact(update, ["payload", "approvals", "joins"])) fail("malformed validator-set update");
  const { payload, approvals, joins } = update;
  if (!exact(payload, UPDATE_PAYLOAD_KEYS)) fail("malformed validator-set update");
  if (
    payload.purpose !== CONSENSUS_TAGS.setUpdate ||
    payload.chainId !== chainId ||
    payload.genesisHash !== genesisHash ||
    payload.previousSetHash !== validatorSetHash(chainId, current)
  )
    fail("validator-set update is not bound to this chain and the current set");
  if (
    !Number.isSafeInteger(payload.effectiveHeight) ||
    payload.effectiveHeight < height + setUpdateDelay ||
    payload.effectiveHeight > height + 1_000_000
  )
    fail("validator-set update effective height out of range");
  const next = makeValidatorSet(payload.validators, { publicKeyBytes: crypto.publicKeyBytes });
  const before = new Map(current.validators.map((v) => [v.id, v])),
    after = new Map(next.validators.map((v) => [v.id, v]));
  let added = 0,
    removed = 0,
    modified = 0;
  for (const [id, v] of after) {
    const old = before.get(id);
    if (!old) added++;
    else if (old.governanceKey !== v.governanceKey || old.power !== v.power) modified++;
  }
  for (const id of before.keys()) if (!after.has(id)) removed++;
  if (added + removed + modified === 0) fail("validator-set update changes nothing");
  if (Math.max(added, removed) + modified > 1) fail("validator-set update changes more than one validator");
  const digest = setUpdateDigest(payload);
  if (!Array.isArray(approvals) || approvals.length < 1 || approvals.length > current.validators.length)
    fail("validator-set update approvals missing");
  let power = 0,
    last = -1;
  for (const approval of approvals) {
    if (
      !exact(approval, ["validator", "signature"]) ||
      !Number.isSafeInteger(approval.validator) ||
      approval.validator <= last ||
      approval.validator >= current.validators.length
    )
      fail("invalid validator-set update approval");
    last = approval.validator;
    const signature = b64(approval.signature, MAX_SIGNATURE_CHARS),
      validator = current.validators[approval.validator];
    if (!signature || !crypto.verify(CONSENSUS_CONTEXTS.setUpdate, digest, signature, validator.governanceKeyBytes))
      fail("validator-set update approval signature failed");
    power += validator.power;
  }
  if (!isQuorum(power, current.totalPower)) fail("validator-set update has no governance quorum");
  if (!Array.isArray(joins) || joins.length !== added) fail("validator-set update joins do not match the new validators");
  for (const join of joins) {
    if (!exact(join, ["consensusKey", "consensusSignature", "governanceSignature"])) fail("malformed validator-set join");
    const validator = next.validators.find((v) => v.consensusKey === join.consensusKey);
    if (!validator || before.has(validator.id)) fail("validator-set join is not for a new validator");
    const a = b64(join.consensusSignature, MAX_SIGNATURE_CHARS),
      b = b64(join.governanceSignature, MAX_SIGNATURE_CHARS);
    if (
      !a ||
      !b ||
      !crypto.verify(CONSENSUS_CONTEXTS.setJoin, digest, a, validator.consensusKeyBytes) ||
      !crypto.verify(CONSENSUS_CONTEXTS.setJoin, digest, b, validator.governanceKeyBytes)
    )
      fail("validator-set join signature failed");
  }
  return next;
}

// ---------------------------------------------------------------------------
// Validator-set tracker: which set certifies which height
// ---------------------------------------------------------------------------
/**
 * Follows the validator set through quorum-signed updates. Used identically
 * by the ledger, the wallet and the indexer follower, so all three verify a
 * certificate against the set in force at that block's height.
 *
 * `history` holds every set with the first height it certifies; a set update
 * accepted at height H with effectiveHeight E appends { from: E }. At most
 * one update can be pending (accepted, not yet in force).
 */
export class ValidatorSetTracker {
  constructor({ chainId, genesisHash, validators, crypto = mlDsa87Crypto, setUpdateDelay = DEFAULT_CONSENSUS_PARAMS.setUpdateDelay }) {
    this.chainId = chainId;
    this.genesisHash = genesisHash;
    this.crypto = crypto;
    this.setUpdateDelay = setUpdateDelay;
    this.history = [];
    this.#push(1, makeValidatorSet(validators, { publicKeyBytes: crypto.publicKeyBytes }));
  }
  #push(from, set) {
    this.history.push({ from, set, binding: makeBinding(this.chainId, this.genesisHash, set) });
  }
  /** { set, binding } in force at `height`. */
  at(height) {
    for (let i = this.history.length - 1; i >= 0; i--) if (this.history[i].from <= height) return this.history[i];
    throw new ConsensusError("no validator set for that height");
  }
  /** The accepted update that is not yet in force at `height`, or null. */
  pendingAt(height) {
    const last = this.history.at(-1);
    return last.from > height ? last : null;
  }
  /** Validates `update` for inclusion at `height`; returns the new set without recording it. */
  check(update, height) {
    if (this.pendingAt(height)) fail("a validator-set update is already pending");
    return verifySetUpdate(this.crypto, this, this.at(height).set, update, {
      height,
      setUpdateDelay: this.setUpdateDelay,
    });
  }
  /** Records a set update included in the block at `height`. */
  apply(update, height) {
    const next = this.check(update, height);
    this.#push(update.payload.effectiveHeight, next);
    return next;
  }
  verifyCertificate(certificate, { height, blockId }) {
    const { set, binding } = this.at(height);
    return verifyCertificate(this.crypto, binding, set, certificate, { height, blockId });
  }
  verifyEvidence(evidence) {
    const height = evidence?.a?.height;
    if (!Number.isSafeInteger(height) || height < 1) fail("malformed evidence");
    const { set, binding } = this.at(height);
    return { ...verifyEvidence(this.crypto, binding, set, evidence), key: evidenceKey(evidence, set) };
  }
  /** JSON form (for a wallet's saved state): every set with its first height. */
  toJSON() {
    return this.history.map(({ from, set }) => ({ from, validators: set.entries }));
  }
  /** Restores a tracker saved with toJSON(). The first entry must equal the genesis set. */
  static fromJSON(options, saved) {
    const tracker = new ValidatorSetTracker(options);
    if (
      !Array.isArray(saved) ||
      saved.length < 1 ||
      saved.length > 1_000_000 ||
      saved[0]?.from !== 1 ||
      canonical(saved[0].validators) !== canonical(tracker.history[0].set.entries)
    )
      fail("saved validator sets do not start at this genesis");
    for (const entry of saved.slice(1)) {
      if (!Number.isSafeInteger(entry?.from) || entry.from <= tracker.history.at(-1).from)
        fail("saved validator sets are out of order");
      tracker.#push(entry.from, makeValidatorSet(entry.validators, { publicKeyBytes: tracker.crypto.publicKeyBytes }));
    }
    return tracker;
  }
}

/** Deterministic in-block ordering key: TH(order, previous block commitment ‖ transaction id). */
export const orderKey = (previousCommitment, transactionIdHex) =>
  taggedHash(CONSENSUS_TAGS.order, hx(previousCommitment), hx(transactionIdHex)).toString("hex");
