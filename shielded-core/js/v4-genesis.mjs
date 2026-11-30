// Statement v4 genesis document and creation tool.
//
// A v4 chain is a FRESH chain: new genesis, new validator key, no legacy
// history, no v1/v2/v3 statement and no upgrade schedule at launch. The
// genesis document is selected by `version: 4`; js/node-core.mjs routes such a
// state directory to js/v4-node.mjs, every other genesis keeps the existing
// code path untouched.
//
// Consensus (js/consensus-*.mjs, "lathen-bft/1"): the genesis names the
// initial validator set - 1..16 validators, each with a hot ML-DSA-87
// consensus key, a cold ML-DSA-87 governance key and a voting power - and the
// consensus parameters. ONE validator is a solo development chain and is NOT
// Byzantine fault tolerant (consensusSummaryV4 says so in words).
//
// This file never reads an existing key. Without --validators the creation
// tool WRITES one new key (a solo development chain) and refuses, by default,
// to write into an existing non-empty directory or into any path that has a
// `.runtime` component. With --validators it writes only genesis.json from the
// PUBLIC keys in the given file.
//
//   node js/v4-genesis.mjs --dir <new directory> --image-id <64 hex>
//        [--chain-id <64 hex>] [--owner-authorized]
import fs from "node:fs";
import path from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { canonical } from "./primitives.mjs";
import { ZERO32, MAX_AMOUNT, parseAmount, statementDomain } from "./v4-codec.mjs";
import { DEPTH } from "./v4-tree.mjs";
import {
  NATIVE_ASSET_ID,
  NATIVE_TICKER,
  NATIVE_NAME,
  NATIVE_DECIMALS,
  NATIVE_TOTAL_SUPPLY,
  validateNativeV4,
} from "./v4-native.mjs";
import {
  CONSENSUS_PROTOCOL,
  DEFAULT_CONSENSUS_PARAMS,
  makeValidatorSet,
  sortValidatorEntries,
  validateConsensusParams,
  faultTolerance,
} from "./consensus-types.mjs";

export const GENESIS_FORMAT_V4 = "lathen-genesis/v4";
export const VALIDATOR_PUBLIC_KEY_BYTES = 2592; // ML-DSA-87
export const GENESIS_DEFAULTS_V4 = Object.freeze({
  envelopeBytes: 3680,
  rootWindow: 64,
  expiryMax: 1000,
  maxTransactionsPerBlock: 8,
  maxProofChars: 2 * 1024 * 1024,
  maxBlockBytes: 40 * 1024 * 1024,
  maxIntentTtl: 64,
  futureDriftMs: 2_000,
  pastDriftMs: 120_000,
});
const GENESIS_KEYS = [
  "format",
  "version",
  "chainId",
  "statementVersion",
  "proofSuite",
  "blockSignatureSuite",
  "consensus",
  "noteEncryptionSuite",
  "envelopeBytes",
  "treeDepth",
  "rootWindow",
  "expiryMax",
  "limits",
  "fees",
  "market",
  "time",
  "upgrades",
  "notice",
];
const HEX32 = /^[0-9a-f]{64}$/;
let label = "v4";
const bad = (message) => {
  throw Error(`Unsupported ${label} genesis: ${message}`);
};
function keys(value, expected, label) {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).sort().join(",") !== [...expected].sort().join(",")
  )
    bad(`unexpected fields in ${label}`);
}
function int(value, min, max, label) {
  if (!Number.isSafeInteger(value) || value < min || value > max)
    bad(`${label} out of range`);
  return value;
}

/**
 * What distinguishes the genesis of one statement version from another. The v5 profile is in
 * js/v5-genesis.mjs; everything else (consensus, limits, market, time, upgrades, native-coin
 * allocation rules) is validated by the same code below.
 */
export const GENESIS_PROFILE_V4 = Object.freeze({
  label: "v4",
  format: GENESIS_FORMAT_V4,
  version: 4,
  proofSuite: "risc0-composite-3.1.0",
  proofKeys: ["proofImageId"],
  checkChainId: () => true, // beyond "32 non-zero bytes of hex"
  checkAsset: () => true,
  nativeAssetId: NATIVE_ASSET_ID,
  validateNative: validateNativeV4,
});
/** Strict validation of a v4 genesis document. Returns it unchanged. */
export function validateGenesisV4(genesis) {
  return validateGenesisWith(GENESIS_PROFILE_V4, genesis);
}
/** Strict validation against a statement-version profile (GENESIS_PROFILE_V4 / _V5). */
export function validateGenesisWith(profile, genesis) {
  const previous = label;
  label = profile.label;
  try {
    return validateGenesisBody(profile, genesis);
  } finally {
    label = previous;
  }
}
function validateGenesisBody(profile, genesis) {
  // `native` (the XLH genesis allocation, js/v4-native.mjs) is optional: a genesis without
  // it is a chain without a native coin (development and test chains made before it existed).
  const hasNative = !!genesis && typeof genesis === "object" && Object.hasOwn(genesis, "native");
  const expected = [...GENESIS_KEYS, ...profile.proofKeys, ...(profile.extraKeys ?? [])];
  keys(genesis, hasNative ? [...expected, "native"] : expected, "genesis");
  const g = genesis;
  if (g.format !== profile.format || g.version !== profile.version || g.statementVersion !== profile.version)
    bad("format or version");
  if (
    g.proofSuite !== profile.proofSuite ||
    g.blockSignatureSuite !== "ML-DSA-87" ||
    g.noteEncryptionSuite !== "ML-KEM-1024/HKDF-SHA512/AES-256-GCM"
  )
    bad("cryptographic suite");
  for (const name of ["chainId", ...profile.proofKeys])
    if (typeof g[name] !== "string" || !HEX32.test(g[name]) || g[name] === ZERO32)
      bad(`${name} must be 32 non-zero bytes of lowercase hex`);
  if (!profile.checkChainId(g.chainId)) bad("chainId must be a canonical digest");
  if (profile.checkExtra) profile.checkExtra(g, bad);
  // Consensus: the protocol, the initial validator set (sorted by validator
  // id; 1..16 validators with voting power) and the consensus parameters.
  keys(g.consensus, ["protocol", "validators", "params"], "consensus");
  if (g.consensus.protocol !== CONSENSUS_PROTOCOL) bad("consensus protocol");
  try {
    makeValidatorSet(g.consensus.validators);
    validateConsensusParams(g.consensus.params);
  } catch (error) {
    bad(`validator key or consensus parameters (${error.message})`);
  }
  if (g.treeDepth !== DEPTH) bad("tree depth must be 32");
  int(g.envelopeBytes, 64, 65536, "envelopeBytes");
  int(g.rootWindow, 1, 4096, "rootWindow");
  int(g.expiryMax, 1, 1_000_000, "expiryMax");
  keys(g.limits, ["maxTransactionsPerBlock", "maxProofChars", "maxBlockBytes"], "limits");
  int(g.limits.maxTransactionsPerBlock, 1, 1024, "maxTransactionsPerBlock");
  int(g.limits.maxProofChars, 1024, 64 * 1024 * 1024, "maxProofChars");
  int(g.limits.maxBlockBytes, 4096, 1024 * 1024 * 1024, "maxBlockBytes");
  // Fee policy: zero. A non-zero fee leg is refused by the ledger.
  keys(g.fees, ["policy"], "fees");
  if (g.fees.policy !== "zero") bad("fee policy must be zero");
  keys(g.market, ["enabled", "maxIntentTtl", "launchFee", "parameters"], "market");
  if (typeof g.market.enabled !== "boolean") bad("market.enabled");
  int(g.market.maxIntentTtl, 1, 1_000_000, "maxIntentTtl");
  keys(g.market.launchFee, ["asset", "amount"], "market.launchFee");
  if (
    typeof g.market.launchFee.asset !== "string" ||
    !HEX32.test(g.market.launchFee.asset) ||
    !profile.checkAsset(g.market.launchFee.asset)
  )
    bad("launch fee asset");
  let fee;
  try {
    if (typeof g.market.launchFee.amount !== "string") throw Error();
    fee = parseAmount(g.market.launchFee.amount);
  } catch {
    bad("launch fee amount must be a canonical decimal string");
  }
  if (fee > MAX_AMOUNT || (fee === 0n) !== (g.market.launchFee.asset === ZERO32))
    bad("launch fee asset is zero exactly when the amount is zero");
  // Hook for the market module: opaque, JSON-safe, bound by the genesis hash.
  if (
    !g.market.parameters ||
    typeof g.market.parameters !== "object" ||
    Array.isArray(g.market.parameters) ||
    canonical(JSON.parse(JSON.stringify(g.market.parameters))) !==
      canonical(g.market.parameters)
  )
    bad("market.parameters must be a JSON object");
  keys(g.time, ["unit", "genesisTime", "futureDriftMs", "pastDriftMs"], "time");
  if (g.time.unit !== "milliseconds") bad("time unit");
  int(g.time.genesisTime, 1, Number.MAX_SAFE_INTEGER - 1, "genesisTime");
  int(g.time.futureDriftMs, 0, 3_600_000, "futureDriftMs");
  int(g.time.pastDriftMs, 1_000, 86_400_000, "pastDriftMs");
  // Place for future signed upgrades. At launch the schedule is empty; the
  // only governance action this implementation understands is a validator-set
  // update signed by a quorum of governance keys. A non-empty schedule is
  // refused (fail closed).
  keys(g.upgrades, ["authority", "schedule"], "upgrades");
  if (
    g.upgrades.authority !== "governance-quorum" ||
    !Array.isArray(g.upgrades.schedule) ||
    g.upgrades.schedule.length !== 0
  )
    bad("upgrade schedule must be empty at launch");
  if (typeof g.notice !== "string" || g.notice.length > 500) bad("notice");
  if (hasNative) {
    profile.validateNative(g.native, { chainId: g.chainId, envelopeBytes: g.envelopeBytes });
    // XLH is the paying (quote) currency of every launch and pool: the market's quote-asset
    // policy must be the native asset and nothing else (owner decision 2026-11-28).
    if (g.market.enabled && g.market.parameters.quoteAsset !== profile.nativeAssetId)
      bad("with a native coin, market.parameters.quoteAsset must be the native asset id");
    if (g.market.launchFee.asset !== ZERO32 && g.market.launchFee.asset !== profile.nativeAssetId)
      bad("with a native coin, a launch fee can only be paid in the native asset");
  }
  return genesis;
}

/** The initial validator set of a (validated) genesis. */
export const genesisValidatorSetV4 = (genesis) => makeValidatorSet(genesis.consensus.validators);
/**
 * Honest label of what the initial set tolerates. A single validator is a
 * SOLO DEVELOPMENT chain: one key orders, censors or halts everything.
 */
export function consensusSummaryV4(genesis) {
  return consensusSummaryOfSetV4(genesis.consensus.protocol, genesisValidatorSetV4(genesis));
}
/**
 * The same statement for a validator set that is in force NOW. The set changes with
 * validator-set updates: what a chain tolerates is a property of its current set, not of
 * its genesis (a chain that started with four validators and is down to three tolerates none).
 */
export function consensusSummaryOfSetV4(protocol, set) {
  const n = set.validators.length,
    tolerated = faultTolerance(set);
  return {
    protocol,
    validators: n,
    totalPower: set.totalPower,
    toleratedFaultyPower: tolerated,
    byzantineFaultTolerant: tolerated >= 1,
    notice:
      n === 1
        ? "SOLO DEVELOPMENT CHAIN: one validator. NOT Byzantine fault tolerant; that key alone orders, censors or halts the chain."
        : tolerated < 1
          ? `${n} validators tolerate NO Byzantine fault (at least 4 equal validators are needed to tolerate one).`
          : `Tolerates Byzantine validators holding at most ${tolerated} of ${set.totalPower} voting power.`,
  };
}

/** 64-byte genesis digest (hex): SHA-512 of the canonical JSON document. */
export const genesisHashV4 = (genesis) =>
  createHash("sha512").update(Buffer.from(canonical(genesis))).digest("hex");
/** The `domain` every statement of this chain must carry (hex). */
export const genesisDomainV4 = (genesis) =>
  statementDomain(genesis.chainId, genesisHashV4(genesis)).toString("hex");

/**
 * Pure: builds (and validates) a v4 genesis document. Reads and writes
 * nothing. `proofImageId` is REQUIRED and is supplied by the caller (the
 * image of the reviewed v4 guest); it is never invented here.
 *
 * A chain id must never be reused across genesis documents (FORMAT.md 8.1):
 * the default is 32 fresh random bytes.
 */
export const buildGenesisV4 = (parameters = {}) => buildGenesisWith(GENESIS_PROFILE_V4, parameters);
/** buildGenesisV4 for a statement-version profile; the proof fields are named by profile.proofKeys / extraKeys. */
export function buildGenesisWith(profile, {
  // Solo development chain: ONE key, used as consensus and governance key.
  validatorPublicKey,
  // A real set: [{ consensusKey, governanceKey, power? }] (Uint8Array or base64 keys).
  validators,
  consensusParams = {},
  chainId = profile.defaultChainId ? profile.defaultChainId() : randomBytes(32).toString("hex"),
  genesisTime = Date.now(),
  envelopeBytes = GENESIS_DEFAULTS_V4.envelopeBytes,
  rootWindow = GENESIS_DEFAULTS_V4.rootWindow,
  expiryMax = GENESIS_DEFAULTS_V4.expiryMax,
  maxTransactionsPerBlock = GENESIS_DEFAULTS_V4.maxTransactionsPerBlock,
  maxProofChars = GENESIS_DEFAULTS_V4.maxProofChars,
  maxBlockBytes = GENESIS_DEFAULTS_V4.maxBlockBytes,
  marketEnabled = true,
  maxIntentTtl = GENESIS_DEFAULTS_V4.maxIntentTtl,
  launchFee = { asset: ZERO32, amount: "0" },
  marketParameters = {},
  futureDriftMs = GENESIS_DEFAULTS_V4.futureDriftMs,
  pastDriftMs = GENESIS_DEFAULTS_V4.pastDriftMs,
  notice = "Lathen chain.",
  // The XLH genesis allocation { allocation: [{ amount, binding, envelope }] }, made for THIS
  // chainId by js/v4-native-allocation.mjs. Omitted: a chain without a native coin.
  native,
  ...proof
} = {}) {
  const proofKeys = [...profile.proofKeys, ...(profile.extraKeys ?? [])];
  const b64 = (key) => (key instanceof Uint8Array ? Buffer.from(key).toString("base64") : key);
  if (validators !== undefined && validatorPublicKey !== undefined)
    throw Error(`Unsupported ${profile.label} genesis: give either validators or the single validatorPublicKey`);
  const entries = (validators ?? [{ consensusKey: validatorPublicKey, governanceKey: validatorPublicKey }]).map(
    (v) => ({
      consensusKey: b64(v?.consensusKey),
      governanceKey: b64(v?.governanceKey),
      power: v?.power ?? 1,
    }),
  );
  if (entries.some((v) => typeof v.consensusKey !== "string" || typeof v.governanceKey !== "string"))
    bad("validator key");
  return validateGenesisWith(profile, {
    format: profile.format,
    version: profile.version,
    chainId,
    statementVersion: profile.version,
    proofSuite: profile.proofSuite,
    ...Object.fromEntries(proofKeys.map((key) => [key, proof[key]])),
    blockSignatureSuite: "ML-DSA-87",
    consensus: {
      protocol: CONSENSUS_PROTOCOL,
      validators: sortValidatorEntries(entries),
      params: { ...DEFAULT_CONSENSUS_PARAMS, ...consensusParams },
    },
    noteEncryptionSuite: "ML-KEM-1024/HKDF-SHA512/AES-256-GCM",
    envelopeBytes,
    treeDepth: DEPTH,
    rootWindow,
    expiryMax,
    limits: { maxTransactionsPerBlock, maxProofChars, maxBlockBytes },
    fees: { policy: "zero" },
    market: {
      enabled: marketEnabled,
      maxIntentTtl,
      launchFee: { asset: launchFee.asset, amount: launchFee.amount },
      parameters: native && marketEnabled ? { ...marketParameters, quoteAsset: profile.nativeAssetId } : marketParameters,
    },
    time: { unit: "milliseconds", genesisTime, futureDriftMs, pastDriftMs },
    upgrades: { authority: "governance-quorum", schedule: [] },
    notice,
    ...(native
      ? {
          native: {
            asset: profile.nativeAssetId,
            ticker: NATIVE_TICKER,
            name: NATIVE_NAME,
            decimals: NATIVE_DECIMALS,
            totalSupply: NATIVE_TOTAL_SUPPLY.toString(10),
            allocation: native.allocation,
          },
        }
      : {}),
  });
}

// ---------------------------------------------------------------------------
// Creation tool
// ---------------------------------------------------------------------------
function hasRuntimeSegment(candidate) {
  return candidate
    .split(/[\\/]+/)
    // Windows ignores trailing dots and spaces in a path component.
    .some((segment) => segment.replace(/[. ]+$/, "").toLowerCase() === ".runtime");
}
/**
 * Resolves `target`; true when it, or the real location of its nearest
 * existing ancestor (links, junctions), has a `.runtime` component.
 */
export function pathTouchesRuntime(target) {
  const resolved = path.resolve(target);
  if (hasRuntimeSegment(resolved)) return true;
  let probe = resolved;
  while (!fs.existsSync(probe)) {
    const up = path.dirname(probe);
    if (up === probe) break;
    probe = up;
  }
  return fs.existsSync(probe) && hasRuntimeSegment(fs.realpathSync.native(probe));
}

/**
 * Creates a NEW v4 chain directory: `genesis.json` and a freshly generated
 * ML-DSA-87 validator key in `proposer/signing-key.json` (the layout
 * js/node-core.mjs reads).
 *
 * Refuses unless `ownerAuthorized === true`:
 *   - any path with a `.runtime` component (lexically or after resolving links),
 *   - an existing non-empty directory.
 * Refuses ALWAYS, whatever the flag: overwriting an existing genesis, key or
 * block journal (files are created exclusively; nothing is ever replaced).
 *
 * Returns public data only. The secret key is written to disk and is not
 * returned, logged or printed.
 */
export function createGenesisV4(options = {}) {
  return createGenesisWith(
    {
      build: buildGenesisV4,
      check: (parameters) => {
        if (typeof parameters.proofImageId !== "string") throw Error("The v4 proof image ID must be supplied");
      },
    },
    options,
  );
}
/** createGenesisV4 for any statement version: `build(parameters)` makes the document. */
export function createGenesisWith(
  { build, check, domainOf = genesisDomainV4 },
  {
    directory,
    ownerAuthorized = false,
    keySeed, // TEST-ONLY: 32 bytes for a deterministic throwaway key
    ...parameters
  } = {},
) {
  if (typeof directory !== "string" || !directory)
    throw Error("An explicit directory is required");
  check(parameters);
  const dir = path.resolve(directory);
  if (ownerAuthorized !== true) {
    if (pathTouchesRuntime(dir))
      throw Error(
        "Refusing to create a genesis inside a .runtime directory without the explicit owner flag",
      );
    if (fs.existsSync(dir)) {
      if (!fs.statSync(dir).isDirectory()) throw Error("Genesis path is not a directory");
      if (fs.readdirSync(dir).length !== 0)
        throw Error(
          "Refusing to create a genesis in a non-empty directory without the explicit owner flag",
        );
    }
  } else if (fs.existsSync(dir) && !fs.statSync(dir).isDirectory())
    throw Error("Genesis path is not a directory");
  const genesisFile = path.join(dir, "genesis.json"),
    keyFile = path.join(dir, "proposer", "signing-key.json");
  // Never replace anything, with or without the owner flag.
  for (const existing of [
    genesisFile,
    keyFile,
    path.join(dir, "upgrades.json"),
    path.join(dir, "proposer", "blocks.jsonl"),
    path.join(dir, "proposer", "blocks-v4.log"),
    path.join(dir, "follower", "blocks.jsonl"),
    path.join(dir, "follower", "blocks-v4.log"),
  ])
    if (fs.existsSync(existing))
      throw Error(`Refusing to overwrite existing chain state: ${path.basename(existing)} exists`);
  if (keySeed !== undefined && !(keySeed instanceof Uint8Array && keySeed.length === 32))
    throw Error("Key seed must be 32 bytes");
  // A multi-validator genesis is built from PUBLIC keys the validators made
  // themselves (hot consensus key on the validator, cold governance key
  // offline). No key is generated or written here in that case.
  if (parameters.validators !== undefined) {
    const genesis = build(parameters);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(genesisFile, JSON.stringify(genesis, null, 2) + "\n", { flag: "wx" });
    return {
      directory: dir,
      genesis,
      genesisHash: genesisHashV4(genesis),
      domain: domainOf(genesis),
      genesisFile,
      keyFile: null,
      consensus: consensusSummaryV4(genesis),
    };
  }
  // SOLO DEVELOPMENT chain: one freshly generated key in both roles.
  const keys = keySeed ? ml_dsa87.keygen(keySeed) : ml_dsa87.keygen();
  try {
    const genesis = build({ ...parameters, validatorPublicKey: keys.publicKey });
    fs.mkdirSync(path.join(dir, "proposer"), { recursive: true });
    fs.writeFileSync(keyFile, JSON.stringify([...keys.secretKey]), {
      flag: "wx",
      mode: 0o600,
    });
    fs.writeFileSync(genesisFile, JSON.stringify(genesis, null, 2) + "\n", { flag: "wx" });
    return {
      directory: dir,
      genesis,
      genesisHash: genesisHashV4(genesis),
      domain: domainOf(genesis),
      genesisFile,
      keyFile,
      consensus: consensusSummaryV4(genesis),
    };
  } finally {
    keys.secretKey.fill(0);
  }
}

function isEntryPoint() {
  if (!process.argv[1]) return false;
  try {
    const a = fs.realpathSync(process.argv[1]),
      b = fs.realpathSync(fileURLToPath(import.meta.url));
    return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
  } catch {
    return false;
  }
}
if (isEntryPoint()) {
  const args = process.argv.slice(2),
    options = {};
  try {
    for (let i = 0; i < args.length; i++) {
      if (args[i] === "--owner-authorized") options.ownerAuthorized = true;
      else if (args[i] === "--dir") options.directory = args[++i];
      else if (args[i] === "--image-id") options.proofImageId = args[++i];
      else if (args[i] === "--chain-id") options.chainId = args[++i];
      else if (args[i] === "--validators")
        // JSON file: [{ "consensusKey": base64, "governanceKey": base64, "power": 1 }, ...]
        options.validators = JSON.parse(fs.readFileSync(args[++i], "utf8"));
      else throw Error(`Unknown argument: ${args[i]}`);
    }
    const made = createGenesisV4(options);
    // Public values only.
    console.log(
      JSON.stringify(
        {
          directory: made.directory,
          chainId: made.genesis.chainId,
          genesisHash: made.genesisHash,
          domain: made.domain,
          proofImageId: made.genesis.proofImageId,
          consensus: made.consensus,
        },
        null,
        2,
      ),
    );
  } catch (error) {
    console.error(String(error?.message ?? error));
    console.error(
      "Usage: node js/v4-genesis.mjs --dir <new directory> --image-id <64 hex> [--chain-id <64 hex>] [--validators <public keys .json>] [--owner-authorized]",
    );
    process.exit(2);
  }
}
