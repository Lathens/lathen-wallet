// What the wallet needs to know about a v5 chain OUTSIDE the proof: the genesis document, the
// block header commitment, the commit certificate, the consensus root and the nullifier
// accumulator - in the formats of the v5 ledger (docs/protocol/v5-ledger-implementation.md:
// "the block format and header (version 4) and block-level tags Lathen/v4/... stay unchanged").
// Restated here without node:* so the web wallet can verify blocks itself. A test runs these
// functions against blocks produced by the ledger (js/v4-ledger.mjs with a v5 genesis).
//
// Scope: validator-set updates and equivocation evidence are not followed yet. A header that
// carries either is refused (the wallet stops and changes nothing); with neither, the
// consensus root is recomputed in full from the genesis validator set.
import { sha512, ml_dsa87, sha256 } from "./crypto.mjs";
import { taggedHash, statementDomain, noteLeaf, NATIVE_ASSET_ID, assertDigest, ZERO32, parseAmount } from "../v5-codec.mjs";
import { bytesToHex, hexToBytes, utf8, canonical, le32, le64, concat, base64ToBytes, isHex } from "./bytes.mjs";

export const GENESIS_FORMAT = "lathen-genesis/v5";
export const BLOCK_VERSION = 4;
export const LEDGER_TAGS = Object.freeze({
  block: "Lathen/v4/block",
  genesisTip: "Lathen/v4/genesis-tip",
  nullifierFold: "Lathen/v4/nullifier-fold",
  validatorId: "Lathen/v4/validator-id",
  validatorSet: "Lathen/v4/validator-set",
  consensusBody: "Lathen/v4/consensus-body",
  consensusState: "Lathen/v4/consensus-state",
  consensusRoot: "Lathen/v4/consensus-root",
  txBody: "Lathen/v4/tx-body",
  txRoot: "Lathen/v4/tx-root",
});
export const PRECOMMIT_CONTEXT = "Lathen/v4/consensus/precommit";
/**
 * consensusRoot of a block with no evidence and no set update, while the genesis set is in
 * force and nothing is pending: TH(consensus-root, TH(consensus-body, canonical({evidence: [],
 * setUpdate: null})) ‖ TH(consensus-state, setHash ‖ 0^32 ‖ u64(0) ‖ 0^32 ‖ u64(0))).
 */
export function quietConsensusRoot(setHash) {
  const zero = new Uint8Array(32);
  return th(LEDGER_TAGS.consensusRoot, taggedHash(LEDGER_TAGS.consensusBody, utf8(canonical({ evidence: [], setUpdate: null }))), taggedHash(LEDGER_TAGS.consensusState, hx(setHash), zero, le64(0), zero, le64(0)));
}
export const ML_DSA87_PUBLIC_KEY_BYTES = 2592;
const th = (tag, ...parts) => bytesToHex(taggedHash(tag, ...parts));
const hx = (h) => hexToBytes(h);

export class ChainError extends Error {}
const bad = (why) => {
  throw new ChainError(why);
};

/** 64-byte genesis hash (128 hex): SHA-512 of the canonical JSON of the document. */
export const genesisHash = (genesis) => bytesToHex(sha512(utf8(canonical(genesis))));
export const genesisDomain = (genesis) => statementDomain(genesis.chainId, genesisHash(genesis));
export const genesisTip = (chainId, gHash) => th(LEDGER_TAGS.genesisTip, hx(chainId), hx(gHash));
export const foldNullifier = (digestHex, nullifierHex) => th(LEDGER_TAGS.nullifierFold, hx(digestHex), hx(nullifierHex));
export const validatorId = (keyBytes) => th(LEDGER_TAGS.validatorId, keyBytes);

/** The fixed-width header commitment validators precommit to. */
export function blockCommitment(h) {
  return th(
    LEDGER_TAGS.block,
    le32(h.version),
    hx(h.chain),
    hx(h.genesis),
    le64(h.height),
    hx(h.previous),
    le64(h.time),
    hx(h.transactionsRoot),
    le32(h.transactionCount),
    hx(h.noteRoot),
    le64(h.noteCount),
    hx(h.nullifierDigest),
    le64(h.nullifierCount),
    hx(h.marketRoot),
    hx(h.registryRoot),
    hx(h.validatorSetHash),
    hx(h.consensusRoot),
  );
}

/** Validator set from the genesis document: sorted by id, powers, total. */
export function validatorSet(chainId, list) {
  if (!Array.isArray(list) || list.length < 1 || list.length > 16) bad("a validator set has 1..16 validators");
  let total = 0,
    last = "";
  const validators = list.map((v) => {
    if (!v || typeof v.consensusKey !== "string" || !Number.isSafeInteger(v.power) || v.power < 1 || v.power > 1_000_000) bad("invalid validator");
    const key = base64ToBytes(v.consensusKey);
    if (key.length !== ML_DSA87_PUBLIC_KEY_BYTES) bad("invalid validator key");
    const id = validatorId(key);
    if (!(id > last)) bad("validators must be sorted by id");
    last = id;
    total += v.power;
    return { id, key, power: v.power };
  });
  const entries = list.map((v) => ({ consensusKey: v.consensusKey, governanceKey: v.governanceKey, power: v.power }));
  return { validators, total, setHash: th(LEDGER_TAGS.validatorSet, hx(chainId), utf8(canonical(entries))) };
}

/** 178-byte precommit preimage (as js/consensus-types.mjs signingPreimage). */
export function precommitPreimage(chainId, gHash, setHash, height, round, blockId) {
  const out = new Uint8Array(178);
  let at = 0;
  out[at++] = 2; // precommit
  out.set(hx(chainId), at);
  at += 32;
  out.set(hx(gHash), at);
  at += 64;
  out.set(hx(setHash), at);
  at += 32;
  out.set(le64(height), at);
  at += 8;
  out.set(le32(round), at);
  at += 4;
  out[at++] = 1;
  out.set(hx(blockId), at);
  at += 32;
  out.set(le32(0xffffffff), at); // validRound -1
  return out;
}
const CERT_KEYS = ["blockId", "height", "round", "setHash", "signatures", "signers"].join(",");
/**
 * Throws unless `certificate` carries valid ML-DSA-87 precommits, by more than two thirds of the
 * set's voting power, for (height, blockId). Every listed signature must verify.
 */
export function verifyCertificate(set, chainId, gHash, certificate, { height, blockId }) {
  const c = certificate;
  if (!c || typeof c !== "object" || Object.keys(c).sort().join(",") !== CERT_KEYS) bad("malformed commit certificate");
  if (c.height !== height || c.blockId !== blockId || c.setHash !== set.setHash || !Number.isSafeInteger(c.round) || c.round < 0 || c.round > 1_000_000)
    bad("commit certificate does not match this block");
  if (!Array.isArray(c.signers) || !Array.isArray(c.signatures) || c.signers.length !== c.signatures.length || c.signers.length < 1 || c.signers.length > set.validators.length)
    bad("commit certificate does not match this block");
  let power = 0,
    last = -1;
  for (const i of c.signers) {
    if (!Number.isSafeInteger(i) || i <= last || i >= set.validators.length) bad("invalid certificate signers");
    last = i;
    power += set.validators[i].power;
  }
  if (!(3 * power > 2 * set.total)) bad("commit certificate has no quorum");
  const preimage = precommitPreimage(chainId, gHash, set.setHash, height, c.round, blockId),
    context = utf8(PRECOMMIT_CONTEXT);
  c.signers.forEach((index, k) => {
    let ok = false;
    try {
      const sig = typeof c.signatures[k] === "string" && c.signatures[k].length <= 8192 ? base64ToBytes(c.signatures[k]) : null;
      ok = !!sig && ml_dsa87.verify(sig, preimage, set.validators[index].key, { context });
    } catch {
      ok = false;
    }
    if (!ok) bad("commit certificate signature failed");
  });
  return power;
}

/** Shape checks of a v5 genesis the wallet depends on. Returns derived constants. */
export function readGenesis(genesis) {
  if (!genesis || genesis.format !== GENESIS_FORMAT || genesis.version !== 5) bad("not a v5 genesis document");
  assertDigest(genesis.chainId, "chain id");
  if (genesis.chainId === ZERO32) bad("zero chain id");
  if (!Number.isSafeInteger(genesis.rootWindow) || genesis.rootWindow < 1) bad("rootWindow");
  if (!Number.isSafeInteger(genesis.expiryMax) || genesis.expiryMax < 2) bad("expiryMax");
  if (genesis.envelopeBytes !== 3680) bad("this wallet supports the 3680-byte ML-KEM-1024 envelope only");
  const gHash = genesisHash(genesis);
  return {
    chainId: genesis.chainId,
    genesisHash: gHash,
    domain: statementDomain(genesis.chainId, gHash),
    tip: genesisTip(genesis.chainId, gHash),
    set: validatorSet(genesis.chainId, genesis.consensus?.validators),
    rootWindow: genesis.rootWindow,
    expiryMax: genesis.expiryMax,
    maxTransactions: genesis.limits?.maxTransactionsPerBlock ?? 8,
    market: genesis.market ?? { enabled: false },
    genesisTime: genesis.time?.genesisTime ?? 0,
  };
}
/** Genesis notes: leaf = H_3(binding ‖ NATIVE_ASSET_ID ‖ amt(amount)) for each allocation entry. */
export function genesisLeaves(genesis) {
  const list = genesis.native?.allocation ?? [];
  return list.map((n) => {
    if (!isHex(n.binding)) bad("genesis allocation binding");
    return { leaf: noteLeaf(n.binding, NATIVE_ASSET_ID, parseAmount(n.amount)), envelope: n.envelope };
  });
}
export const transactionsRootOf = (bodies) => th(LEDGER_TAGS.txRoot, le32(bodies.length), ...bodies.map(hx));
/** TEST DOUBLE use only (the fake node): the ledger hashes effects and proofs separately. */
export const txBodyHash = (container) => th(LEDGER_TAGS.txBody, utf8(canonical(container)));
export { sha256, concat };
