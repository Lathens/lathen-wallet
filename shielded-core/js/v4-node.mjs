// Shielded node for a statement-v4 chain.
//
// TWO MODES, chosen by the `p2p` option (command line: --p2p-port):
//
//   1. SOLO / HTTP (no `p2p`): the original development layout. The
//      "proposer" seals blocks alone with the one validator key of a
//      single-validator genesis (NOT Byzantine fault tolerant) and pushes them
//      to one loopback "follower" over HTTP.
//
//   2. CONSENSUS (`p2p` given): the node joins the peer-to-peer network
//      (js/p2p.mjs) and runs Lathen BFT v1 (js/consensus-node.mjs). With a
//      validator key (--validator-key, or <state>/proposer/signing-key.json for
//      role "proposer") that is in the validator set, it proposes and votes;
//      its write-ahead log lives in <state>/<role>/signing-state and must be
//      initialised explicitly the first time (--init-signing-state). Without a
//      key it follows: it verifies every commit certificate and replays every
//      block. Either way it accepts transactions on POST /transactions, puts
//      them in its mempool and gossips them; the HTTP answer arrives when the
//      transaction is FINAL (in a certified block this node applied) or says
//      that it is still pending.
//      The P2P listener and the wallet-facing HTTP API are separate sockets,
//      both loopback by default; a public P2P bind needs allowNonLoopback.
//      See
//      docs/chain/consensus-implementation.md and docs/chain/p2p.md.
//
// STORAGE AND SYNC (docs/chain/node-integration.md): the node keeps its chain in
// the persistent store of js/store/ (<state>/<role>/store). A restart adopts
// the store's last checkpoint and verifies NO proof again (--reverify does the
// full replay, --audit rehashes the files). `--sync snapshot` (first start
// only) verifies the header and certificate chain from genesis, imports a
// state snapshot from peers that must reproduce a verified header, and then
// verifies every later block in full. `--prune <blocks>` drops proofs older
// than that many blocks; the node says so (`prunedBelow`) and still serves
// headers, wallet data and snapshots. The plain-language trust statement of
// the chosen modes is logged at start-up and served in /state.
//
// RECOVERY RULE FOR A VALIDATOR: if the store dropped an unfinished block
// record at open (`droppedTailBytes > 0`), the node writes
// <state>/<role>/RESYNC-REQUIRED.json and signs NOTHING NEW at or below
// max(recovered height + 1, highest height in its signing log) until its
// ledger has reached that height with certified blocks. It only re-sends
// votes that are already in its signing log. The file survives restarts.
//
// js/node-core.mjs `createNode` routes here when the state directory's
// genesis document has `version: 4`; every other genesis keeps the existing
// node untouched. Importing this module reads no file, opens no socket and
// starts no timer.
//
// Nothing here changes a consensus rule: admission is decided by LedgerV4.
// This file only bounds what an unauthenticated HTTP client can make the node
// do, with the same limits as the existing node (body size and deadlines,
// pending cap, connection cap, loopback host check, no browser origin, bounded
// pages, generic errors).
//
// Public API (all JSON; every list is paged and bounded):
//   GET  /state  /protocol  /upgrades
//   GET  /blocks?from=&limit=       full signed blocks (with proofs); 410 when pruned or below a snapshot start
//   GET  /headers?from=&limit=      signed headers only
//   GET  /effects?from=&limit=      per block: leaves, nullifiers, envelopes (no proofs); served by pruned nodes
//   GET  /compact?from=&limit=      the same as binary compact blocks (u32 length || block, repeated)
//   GET  /validators                the validator set in force next, with keys (for building a set update)
//   POST /validator-set-update      consensus mode: a quorum-signed set update to gossip and propose
//   GET  /tape?after=&limit=        public trades (exchange + pool), by sequence
//   GET  /transactions/<id>
//   GET  /assets?after=&limit=      issued plain assets
//   GET  /launches?after=&limit=    public launch records
//   GET  /pools  /pools/<poolId>  /market
//   POST /transactions              proposer only
//   POST /blocks                    a freshly proposed signed block (gossip)
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import net from "node:net";
import {
  NODE_DEFAULTS,
  NODE_LIMITS,
  acquireStateLock,
  isLoopbackAddress,
} from "./node-core.mjs";
import { LedgerV4, LedgerError, TAPE_NOTICE, isVerifierFailureV4, noVerifierV4, blockCommitmentV4 } from "./v4-ledger.mjs";
import { genesisHashV4 } from "./v4-genesis.mjs";
import { P2PError } from "./p2p-wire.mjs";
import { resolveV4Host, developmentModeRequested, V4_HOST_ENV } from "./prover-settings.mjs";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { validatorId } from "./consensus-types.mjs";

export const NODE_LIMITS_V4 = Object.freeze({
  ...NODE_LIMITS,
  // Blocks carry proofs: pages are small and also bounded in bytes.
  maxBlocksPerPage: 16,
  maxBlockPageBytes: 64 * 1024 * 1024,
  maxHeadersPerPage: 512,
  maxEffectsPerPage: 64,
  maxTradesPerPage: 512,
  maxRecordsPerPage: 256,
  syncBatch: 8,
  // Consensus mode: how long POST /transactions waits for finality before it
  // answers 202 "pending" (the transaction stays in the mempool).
  commitWaitMs: 60_000,
});

/**
 * Reads a validator consensus key file: either the historical JSON array of
 * secret-key bytes, or { secretKey: [...] | base64 }. Returns the key pair
 * (the public key is derived from the secret key).
 */
export function readValidatorKeyV4(file) {
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw Error("The validator key file cannot be read");
  }
  const raw = Array.isArray(parsed) ? parsed : parsed?.secretKey,
    secretKey = typeof raw === "string" ? new Uint8Array(Buffer.from(raw, "base64")) : Uint8Array.from(raw ?? []);
  if (secretKey.length !== 4896) throw Error("The validator key file does not hold an ML-DSA-87 secret key");
  const publicKey = ml_dsa87.getPublicKey(secretKey);
  return { secretKey, publicKey, consensusKey: Buffer.from(publicKey).toString("base64") };
}
/** P2P limits sized for this chain's transactions and blocks (the defaults are smaller than one v4 block). */
export function p2pLimitsV4(genesis, overrides = {}) {
  const tx = 2 * genesis.limits.maxProofChars + 256 * 1024,
    block = Math.min(genesis.limits.maxBlockBytes, 64 * 1024 * 1024) + 2 * 1024 * 1024;
  return {
    maxResponseBytes: block,
    ...overrides,
    topics: {
      tx: { maxBytes: tx },
      block: { maxBytes: block },
      // A proposal carries its whole block in v1 (no compact proposals yet).
      consensus: { maxBytes: block },
      ...(overrides.topics ?? {}),
    },
  };
}

export const RESYNC_FILE = "RESYNC-REQUIRED.json";
export const RESYNC_FORMAT = "lathen-resync-required/1";
/** null, or the durable record that this node must resync before it signs. Unreadable = fail closed. */
export function readResyncMarker(directory) {
  const file = path.join(directory, RESYNC_FILE);
  if (!fs.existsSync(file)) return null;
  try {
    const value = JSON.parse(fs.readFileSync(file, "utf8"));
    if (value?.format === RESYNC_FORMAT && Number.isSafeInteger(value.floor) && value.floor >= 0) return value;
  } catch {}
  // A marker that cannot be read still means "do not sign": the floor is unknown, so it is unbounded.
  return { format: RESYNC_FORMAT, floor: Number.MAX_SAFE_INTEGER, reason: "unreadable resync marker" };
}
function writeResyncMarker(directory, value) {
  const file = path.join(directory, RESYNC_FILE),
    temporary = `${file}.tmp`,
    fd = fs.openSync(temporary, "w");
  try {
    fs.writeSync(fd, JSON.stringify(value, null, 2) + "\n");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(temporary, file);
}

class HttpError extends Error {
  constructor(status, message, extra = null) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}
function port(value, label) {
  const text = String(value);
  if (!/^\d{1,5}$/.test(text) || Number(text) > 65535)
    throw Error(`Invalid ${label}: expected an integer 0-65535`);
  return Number(text);
}
/** One line, no control characters, bounded. Never includes a client address. */
function detail(error) {
  const extra =
    typeof error === "object" && error !== null && typeof error.detail === "string"
      ? ` | ${error.detail}`
      : "";
  return (String(error?.message ?? error) + extra).replace(/[\u0000-\u001f\u007f]+/g, " ").slice(0, 500);
}
/** One optional non-negative integer query parameter; anything else is a 400. */
function integer(searchParams, name, { min = 0, max = 999_999_999, fallback }) {
  const all = searchParams.getAll(name);
  if (all.length === 0) return fallback;
  if (all.length > 1 || !/^[0-9]{1,9}$/.test(all[0]))
    throw new HttpError(400, `Invalid ${name}: expected one non-negative integer`);
  const value = Number(all[0]);
  if (value < min || value > max) throw new HttpError(400, `Invalid ${name}: expected ${min}-${max}`);
  return value;
}

/**
 * The GENUINE verifier of a v4 node: the statement v4 proof host, through
 * js/proof-process.mjs (`proofProcess(command, input, { version: 4, imageId })`).
 * The command-line entry (js/server.mjs) asks for it with `productionVerifier: true`.
 *
 * Fails closed, before the ledger is opened and before anything listens:
 *   - RISC0_DEV_MODE present in the environment (fake receipts are never an option);
 *   - no host named in LATHEN_PROOF_V4_HOST;
 *   - the host cannot be run, or its `info` does not report exactly the genesis
 *     `proofImageId`, statement version 4, composite STARK receipts and
 *     devModeAllowed === false.
 * Every later `verify` names the genesis image again, so a host replaced while the
 * node runs is refused per proof by proofProcessV4 and by the ledger's verdict check.
 *
 * `proofProcess` and `env` are injectable for tests only.
 */
export async function productionVerifierV4(genesis, { proofProcess, env = process.env } = {}) {
  const imageId = genesis?.proofImageId;
  if (developmentModeRequested(env))
    throw Error("Refusing to start a statement v4 node: RISC0_DEV_MODE is set in the environment");
  let configured;
  try {
    configured = resolveV4Host({}, env);
  } catch {
    throw Error(`Refusing to start a statement v4 node: ${V4_HOST_ENV} is not a usable absolute path`);
  }
  if (!configured.host)
    throw Error(
      `Refusing to start a statement v4 node: no proof host is configured. Set ${V4_HOST_ENV} to the installed host (tooling/install-v4-host.sh installs .tools/lathen-proof-v4); without it every proof would be refused`,
    );
  proofProcess ??= (await import("./proof-process.mjs")).proofProcess;
  let info;
  try {
    info = await proofProcess("info", {}, { version: 4, imageId });
  } catch (error) {
    throw Error(
      `Refusing to start a statement v4 node: the proof host in ${V4_HOST_ENV} did not answer as a host for the genesis proof image ${imageId} (${String(error?.message ?? error).slice(0, 200)})`,
    );
  }
  if (
    !info ||
    typeof info !== "object" ||
    info.imageId !== imageId ||
    info.statementVersion !== 4 ||
    info.proof !== "composite-stark" ||
    info.devModeAllowed !== false
  )
    throw Error(
      `Refusing to start a statement v4 node: the proof host in ${V4_HOST_ENV} reports image ${
        typeof info?.imageId === "string" && /^[0-9a-f]{64}$/.test(info.imageId) ? info.imageId : "(none)"
      }, the genesis pins ${imageId} (statement v4, composite STARK, no development mode)`,
    );
  return (command, input, options) => proofProcess(command, input, options);
}

/**
 * Creates (but does not start) a v4 node. Options are those of
 * node-core.mjs `createNode`, plus:
 * @param options.market  the market module; default: dynamic import of
 *                        ./v4-market.mjs when the genesis enables markets
 * @param options.verifier  REQUIRED for anything to be accepted unless
 *                        `productionVerifier` is true: the default refuses every
 *                        proof (fail closed)
 * @param options.productionVerifier  true: use the genuine proof host
 *                        (productionVerifierV4). Refused together with an
 *                        injected `verifier`. js/server.mjs always passes it.
 */
// Routes a listed browser WALLET origin may use (see walletOrigins): the wallet-sync reads
// and transaction submission. Never /blocks (push), /validator-set-update, /peers.
const WALLET_READ = /^\/(state|protocol|supply|headers|effects|compact|tape|trades|assets|launches|market|pools(\/[0-9a-f]{64})?|transactions\/[0-9a-f]{64})$/;
const WALLET_POST = /^\/transactions$/;
// Public read routes a listed web origin may GET (see readOrigins). Not /peers, not any POST.
const PUBLIC_READ = /^\/(state|protocol|supply|upgrades|validators|blocks|headers|compact|effects|tape|trades|assets|launches|market|pools(\/[0-9a-f]{64})?|transactions\/[0-9a-f]{64})$/;

export async function createNodeV4({
  stateDir,
  role = "proposer",
  port: requestedPort,
  host = NODE_DEFAULTS.host,
  allowNonLoopback = false,
  peerUrl: peerOption = null,
  verifier,
  productionVerifier = false,
  proofProcess,
  v5Module, // TEST hook for the v5 verifier module loader
  env = process.env,
  market,
  ledgerOptions = {},
  limits: limitOverrides = {},
  log = (line) => console.error(line),
  fetchImpl = (...args) => fetch(...args),
  // ---- consensus mode (all optional; `p2p` switches it on) ----
  p2p: p2pOption = null, // { port = 0, host = "127.0.0.1", seeds = [], allowNonLoopback = false, limits, createP2P (tests) }
  validatorKeyFile = null, // default for role "proposer": <state>/proposer/signing-key.json
  initSigningState = false, // create the signing state; ONLY for a key that never signed on this chain
  sync = "full", // "full": verify every block since genesis. "snapshot": first start from a verified state snapshot.
  prune = null, // null = archive (keep every proof); N = drop proofs older than N blocks
  snapshotInterval = 1024, // keep a servable snapshot every this many blocks (0 = serve none)
  reverify = false, // verify every proof since genesis again at start (archive stores only)
  audit = false, // rehash every stored file and re-check every held certificate at start (no proofs)
  storage: storageOption = "store", // "store" (js/store/) or "log" (the reference in-memory back end)
  storeOptions = {}, // passed to openStore (tests: checkpointBlocks, proofSegmentBytes, hooks)
  snapshotOptions = {}, // passed to snapshotSyncV4 (tests: timeouts)
  consensusOptions = {},
  v4 = null, // the same options as parsed from the command line (js/node-core.mjs)
  // Exact web origins (e.g. the block explorer) whose pages may READ the public GET routes.
  // Every other Origin, and every non-GET request carrying an Origin, is refused as before.
  readOrigins = [],
  // Exact browser-WALLET origins (e.g. https://wallet.lathens.org) that may read the wallet-sync
  // routes and POST /transactions. Default none. A read origin never gains submission.
  walletOrigins = [],
} = {}) {
  if (v4?.readOrigins?.length) readOrigins = [...readOrigins, ...v4.readOrigins];
  if (v4?.walletOrigins?.length) walletOrigins = [...walletOrigins, ...v4.walletOrigins];
  for (const o of readOrigins)
    if (typeof o !== "string" || !/^https?:\/\/[a-z0-9.-]+(:[0-9]{1,5})?$/.test(o)) throw Error("readOrigins must be exact http(s) origins");
  for (const o of walletOrigins)
    if (typeof o !== "string" || !/^https?:\/\/[a-z0-9.-]+(:[0-9]{1,5})?$/.test(o)) throw Error("walletOrigins must be exact http(s) origins");
  if (v4) {
    if (v4.p2pPort !== undefined || v4.seeds?.length)
      p2pOption ??= { port: v4.p2pPort ?? 0, host, seeds: v4.seeds ?? [], allowNonLoopback };
    validatorKeyFile ??= v4.validatorKeyFile ?? null;
    initSigningState ||= v4.initSigningState === true;
    sync = v4.sync ?? sync;
    if (v4.prune !== undefined) prune = v4.prune;
    if (v4.snapshotInterval !== undefined) snapshotInterval = v4.snapshotInterval;
    reverify ||= v4.reverify === true;
    audit ||= v4.audit === true;
    if (v4.checkpoints?.length) ledgerOptions = { ...ledgerOptions, checkpoints: v4.checkpoints };
  }
  if (sync !== "full" && sync !== "snapshot") throw Error("--sync expects full or snapshot");
  const storage = ledgerOptions.storage ?? storageOption;
  if (storage !== "store" && storage !== "log") throw Error('Storage must be "store" or "log"');
  if (storage !== "store" && (sync === "snapshot" || prune !== null || reverify || audit))
    throw Error("--sync snapshot, --prune, --reverify and --audit need the persistent store");
  if (prune !== null && (!Number.isSafeInteger(prune) || prune < 1))
    throw Error("--prune expects the number of recent blocks whose proofs are kept (a positive integer)");
  if (!Number.isSafeInteger(snapshotInterval) || snapshotInterval < 0)
    throw Error("--snapshot-interval expects a non-negative integer (0 = serve no snapshots)");
  if (reverify && prune !== null) throw Error("--reverify needs every proof since genesis; it cannot be combined with --prune");
  const consensusMode = p2pOption !== null;
  if (sync === "snapshot" && !consensusMode)
    throw Error("--sync snapshot fetches the state from peers: give --p2p-port and at least one --seed");
  if (role !== "proposer" && role !== "follower") throw Error("Role must be proposer or follower");
  if (typeof stateDir !== "string" || !stateDir) throw Error("A state directory is required");
  if (!net.isIP(host)) throw Error("Bind address must be an IP address");
  if (!isLoopbackAddress(host) && allowNonLoopback !== true)
    throw Error("Refusing a non-loopback bind address without explicit opt-in");
  const follower = role === "follower",
    root = path.resolve(stateDir),
    limits = { ...NODE_LIMITS_V4, ...limitOverrides };
  if (requestedPort === undefined)
    requestedPort = follower ? NODE_DEFAULTS.followerPort : NODE_DEFAULTS.proposerPort;
  port(requestedPort, "port");
  for (const name of [
    "maxBlocksPerPage",
    "maxHeadersPerPage",
    "maxEffectsPerPage",
    "maxTradesPerPage",
    "maxRecordsPerPage",
    "syncBatch",
    "maxSyncRounds",
  ])
    if (!Number.isSafeInteger(limits[name]) || limits[name] < 1)
      throw Error(`Limit ${name} must be a positive integer`);
  const peer = () => (typeof peerOption === "function" ? peerOption() : peerOption) || null;

  const genesis = JSON.parse(fs.readFileSync(path.join(root, "genesis.json"), "utf8"));
  if (genesis?.version !== 4 && genesis?.version !== 5) throw Error("Not a statement v4 or v5 genesis");
  if (productionVerifier === true) {
    if (verifier !== undefined)
      throw Error("productionVerifier cannot be combined with an injected verifier");
    // Before the key is read, the directory is locked or the log is replayed.
    // v5: the shipped wasm verifier module inside Node (js/v5-verifier.mjs), no native host.
    verifier =
      genesis.version === 5
        ? await (await import("./v5-verifier.mjs")).loadVerifierV5(genesis, { env, ...(v5Module ? { importModule: v5Module } : {}) })
        : await productionVerifierV4(genesis, { proofProcess, env });
  } else verifier ??= noVerifierV4;
  if (market === undefined) {
    market = null;
    if (genesis.market?.enabled === true) {
      try {
        market = await import("./v4-market.mjs");
      } catch {
        throw Error("This genesis enables markets but js/v4-market.mjs is not available");
      }
    }
  }
  // Consensus mode: the validator key (if any) signs votes through the
  // consensus engine and its write-ahead log; the ledger itself never signs.
  let validatorKey = null;
  if (consensusMode) {
    const file = validatorKeyFile ?? (follower ? null : path.join(root, "proposer", "signing-key.json"));
    if (file && (validatorKeyFile || fs.existsSync(file))) validatorKey = readValidatorKeyV4(file);
  } else if (validatorKeyFile) throw Error("A validator key file is used in consensus mode only (give a P2P port)");
  const key =
    follower || consensusMode
      ? null
      : Uint8Array.from(
          JSON.parse(fs.readFileSync(path.join(root, "proposer", "signing-key.json"), "utf8")),
        );
  // Whoever signs or extends a log locks its directory: the solo proposer, and every consensus node.
  const lock = follower && !consensusMode ? null : acquireStateLock(path.join(root, role), { role });
  let gossipError = null,
    syncing = null,
    pending = 0,
    boundPort = null,
    timer = null;

  function note(label, error) {
    try {
      log(`[lathen-node-v4 ${role}] ${label}: ${detail(error)}`);
    } catch {}
  }
  const say = (line) => {
    try {
      log(`[lathen-node-v4 ${role}] ${line}`);
    } catch {}
  };

  // ---- what this node trusts, in plain language (logged and served in /state) ----
  const roleDir = path.join(root, role),
    storeModule = storage === "store" ? await import("./store/index.mjs") : null,
    trust =
      storage === "store"
        ? {
            sync: { mode: sync, statement: storeModule.SYNC_MODES[sync] },
            restart: {
              mode: reverify ? "reverify" : "trusted",
              statement: storeModule.RESTART_MODES[reverify ? "reverify" : "trusted"],
            },
            history: {
              mode: prune === null ? "archive" : "pruned",
              ...(prune === null ? {} : { keepBlocks: prune }),
              statement: storeModule.HISTORY_MODES[prune === null ? "archive" : "pruned"],
            },
          }
        : {
            sync: { mode: "full", statement: "Replays every block from genesis and verifies every proof. Trusts nobody." },
            restart: { mode: "reverify", statement: "Verifies every proof since genesis again at every start (in-memory reference back end)." },
            history: { mode: "archive", statement: "Keeps every block with its proofs." },
          };
  say(`sync mode "${trust.sync.mode}": ${trust.sync.statement}`);
  say(`restart mode "${trust.restart.mode}": ${trust.restart.statement}`);
  say(`history mode "${trust.history.mode}"${prune === null ? "" : ` (proofs of the last ${prune} blocks)`}: ${trust.history.statement}`);
  if (genesis.consensus?.validators?.length === 1)
    say("SOLO chain: one validator key orders, censors or halts everything. NOT Byzantine fault tolerant.");

  let ledger,
    p2p = null,
    p2pStarted = false,
    consensus = null,
    wal = null,
    bootstrap = null,
    resync = null,
    replaySigned = null;
  const chainId = genesis.chainId,
    genesisHash = genesisHashV4(genesis);
  const openLedger = () =>
    new LedgerV4(genesis, roleDir, {
      ...ledgerOptions,
      storage,
      ...(storage === "store"
        ? { store: { pruneProofsAfter: prune, snapshotInterval, ...storeOptions, ...(ledgerOptions.store ?? {}) } }
        : {}),
      secretKey: key,
      verifier,
      market,
    }).load();
  try {
    let p2pModule = null,
      p2pLimits = null;
    if (consensusMode) {
      const p2pHost = p2pOption.host ?? "127.0.0.1";
      if (!net.isIP(p2pHost)) throw Error("P2P bind address must be an IP address");
      if (!isLoopbackAddress(p2pHost) && p2pOption.allowNonLoopback !== true)
        throw Error("Refusing a non-loopback P2P bind address without explicit opt-in");
      port(p2pOption.port ?? 0, "P2P port");
      p2pModule = await import("./p2p.mjs");
      const { FileWal } = await import("./consensus-wal.mjs"),
        p2pDir = path.join(roleDir, "p2p"),
        identity = p2pOption.identity ?? p2pModule.loadOrCreateIdentity(p2pDir);
      p2pLimits = p2pLimitsV4(genesis, p2pOption.limits ?? {});
      if (validatorKey) {
        // Refuses to start without (or with a corrupt / foreign) signing state.
        wal = FileWal.open(
          path.join(roleDir, "signing-state"),
          { chainId, genesisHash, validator: validatorId(Buffer.from(validatorKey.publicKey)) },
          { init: initSigningState === true, maxRecordBytes: genesis.limits.maxBlockBytes + 1024 * 1024 },
        );
      }
      p2p = (p2pOption.createP2P ?? p2pModule.createP2P)({
        // The validator key also proves to peers which validator this node is
        // (its own context string; never a consensus message).
        identity: validatorKey
          ? { ...identity, validator: { publicKey: validatorKey.publicKey, secretKey: validatorKey.secretKey } }
          : identity,
        listen: { host: p2pHost, port: Number(p2pOption.port ?? 0) },
        seeds: p2pOption.seeds ?? [],
        chainId,
        genesisHash,
        limits: p2pLimits,
        storeDir: p2pDir,
        allowNonLoopback: p2pOption.allowNonLoopback === true,
        validatorIdOf: (publicKey) => validatorId(Buffer.from(publicKey)),
      });
      // ---- first start from a snapshot: needs peers before there is a ledger ----
      if (sync === "snapshot") {
        const storeDir = path.join(roleDir, "store");
        if (fs.existsSync(path.join(storeDir, "META.json")) || fs.existsSync(path.join(roleDir, "blocks-v4.log")))
          say("this node already holds a chain: --sync snapshot only applies to the first start; continuing from the stored state");
        else {
          const { snapshotSyncV4 } = await import("./store/sync-v4.mjs");
          await p2p.start();
          p2pStarted = true;
          bootstrap = await snapshotSyncV4({
            p2p,
            genesis,
            market,
            directory: storeDir,
            checkpoints: ledgerOptions.checkpoints ?? [],
            log: say,
            ...snapshotOptions,
          });
          say(
            `snapshot sync: verified ${bootstrap.headersVerified} headers and certificates from genesis, imported the state at height ${bootstrap.height} (${bootstrap.bytes} bytes) in ${bootstrap.ms} ms; every later block is verified in full`,
          );
        }
      }
    }
    ledger = await openLedger();
    if (ledger.store) {
      const r = ledger.recovery;
      say(
        `store opened at height ${ledger.height} (checkpoint ${r.checkpointHeight}, ${r.replayedBlocks} block(s) re-applied from the journal without proofs, ${r.droppedTailBytes} byte(s) of an unfinished record dropped)`,
      );
      if (audit) {
        const result = ledger.store.audit({
          verifyHeader(header) {
            if (blockCommitmentV4(header) !== header.commitment) return false;
            ledger.sets.verifyCertificate(header.certificate, { height: header.height, blockId: header.commitment });
            return true;
          },
        });
        say(`audit passed: ${result.blocks} block record(s), ${result.leaves} leaves and ${result.nullifiers} nullifiers rehashed; no proof was verified`);
      }
      if (reverify) {
        const { reverifyStoreV4 } = await import("./store/ledger-v4.mjs"),
          scratch = path.join(roleDir, "reverify-scratch");
        fs.rmSync(scratch, { recursive: true, force: true });
        try {
          const result = await reverifyStoreV4(ledger.store, { genesis, verifier, market, directory: scratch });
          say(`reverify passed: ${result.proofs} proof(s) in ${result.height} block(s) verified again; the stored state matches`);
        } finally {
          fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
        }
      }
    }
    // ---- the recovery rule (see the file header) ---------------------------------
    // Only a directory that belongs to a SIGNING key needs the rule: a validator (also when it
    // is started without its key this time: the signing-state folder is there), or the solo
    // proposer. A node that never signs simply re-fetches the block it lost.
    const signs = !!validatorKey || (!consensusMode && !follower) || fs.existsSync(path.join(roleDir, "signing-state"));
    resync = readResyncMarker(roleDir);
    if (ledger.mustResyncBeforeSigning && signs) {
      resync = {
        format: RESYNC_FORMAT,
        floor: Math.max(resync?.floor ?? 0, ledger.height + 1, wal?.highestHeight ?? 0),
        recoveredHeight: ledger.height,
        droppedTailBytes: ledger.recovery.droppedTailBytes,
        tornFile: ledger.recovery.tornFile ? path.basename(ledger.recovery.tornFile) : null,
        reason: "the store dropped an unfinished block record at open; this node may have signed for that block",
      };
      writeResyncMarker(roleDir, resync);
    }
    if (resync) {
      say(
        `RESYNC REQUIRED: ${resync.reason}. This node signs nothing new until its ledger has reached height ${resync.floor} with certified blocks`,
      );
      // Votes already in the signing log may be sent again (same bytes, never new ones).
      if (wal && ledger.height + 1 <= wal.highestHeight && fs.existsSync(path.join(wal.directory, `height-${ledger.height + 1}.wal`))) {
        try {
          const loaded = wal.load(ledger.height + 1);
          if (!loaded.mustNotSign)
            replaySigned = {
              height: ledger.height + 1,
              messages: loaded.records
                .filter((record) => record?.t === "signed" && record.height === ledger.height + 1 && record.message?.type !== "proposal")
                .map((record) => record.message),
            };
        } catch (error) {
          note("signing log could not be read for re-sending", error);
        }
      }
    }
    if (consensusMode) {
      const { createConsensusNode } = await import("./consensus-node.mjs"),
        { consensusAppV4 } = await import("./consensus-app-v4.mjs");
      if (ledger.store) {
        // Peer protocol of the storage layer: snapshots, headers and compact
        // wallet blocks. "blocks.range" stays with js/p2p-sync.mjs (certified
        // full blocks; a pruned range is answered with an error, never with
        // an empty or shifted list).
        const handlers = storeModule.storeHandlers(ledger.store);
        p2p.handle("snapshot.manifest", (params) => handlers["snapshot.manifest"](params ?? {}));
        p2p.handle("snapshot.chunk", (params) => handlers["snapshot.chunk"](params ?? {}));
        // A snapshot-started node does not hold everything below its snapshot. It answers
        // such a range with an error; it never returns a list that starts somewhere else.
        const notHeld = () => new P2PError("EPRUNED", "This node does not hold that range (it started from a snapshot); ask another node");
        const startOf = (params) => {
          const from = Number(params?.from);
          if (!Number.isSafeInteger(from) || from < 1) throw new P2PError("EBADREQUEST", "Invalid from");
          return from;
        };
        p2p.handle("compact.range", (params) => {
          const from = startOf(params);
          if (from <= ledger.height && from <= ledger.base) throw notHeld();
          return handlers["compact.range"]({ from, limit: Math.min(Number(params?.limit) || 64, 64) });
        });
        p2p.handle("headers.range", (params) => {
          const from = startOf(params),
            limit = Math.min(Number(params?.limit) || 64, 64),
            out = [];
          for (let h = from; h <= ledger.height && out.length < limit; h++) {
            const header = ledger.header(h);
            if (!header) throw notHeld();
            out.push(header);
          }
          return out;
        });
        p2p.handle("store.status", () => ledger.storageState());
      }
      consensus = createConsensusNode({
        app: consensusAppV4(ledger),
        p2p,
        signer: validatorKey ? { consensusKey: validatorKey.consensusKey, secretKey: validatorKey.secretKey } : null,
        wal,
        options: { syncLimits: { maxBatchBytes: p2pLimits.maxResponseBytes - 1024 * 1024 }, ...consensusOptions },
        resync: { floor: () => resync?.floor ?? 0, replay: () => replaySigned },
        log,
        onFatal: (error) => note("consensus stopped (fail-stop)", error),
      });
      consensus.onCommit(() => clearResyncIfDone());
    }
  } catch (error) {
    try {
      if (p2pStarted) await Promise.resolve(p2p.stop()).catch(() => {});
      wal?.close();
      ledger?.close();
    } catch {}
    lock?.release();
    throw error;
  }
  function clearResyncIfDone() {
    if (!resync || ledger.height < resync.floor) return;
    try {
      fs.rmSync(path.join(roleDir, RESYNC_FILE), { force: true });
    } catch (error) {
      return note("could not remove the resync marker", error);
    }
    say(`resync complete at height ${ledger.height}: the node may sign again from height ${ledger.height + 1}`);
    resync = null;
    replaySigned = null;
  }
  clearResyncIfDone();
  /**
   * SOLO sealing after a dropped tail: the one key may have certified the
   * block that was dropped, and a second, different block at that height
   * would be a conflicting finalized block. The proposer asks its follower:
   * blocks the follower holds are applied (they carry this key's certificate);
   * if the follower is not ahead, nobody received the dropped block.
   */
  async function soloResync() {
    if (!resync) return;
    const peerUrl = peer();
    if (!peerUrl) throw new HttpError(503, "This node dropped an unfinished block at restart and has no follower to confirm with; it does not seal blocks");
    let state;
    try {
      const r = await fetchImpl(`${peerUrl}/state`, { signal: AbortSignal.timeout(limits.peerTimeoutMs) });
      if (!r.ok) throw Error();
      state = await r.json();
    } catch {
      throw new HttpError(503, "This node dropped an unfinished block at restart and cannot reach its follower to confirm; it does not seal blocks");
    }
    if (state?.genesisHash !== genesisHash || !Number.isSafeInteger(state.height))
      throw new HttpError(503, "The follower does not answer for this chain; this node does not seal blocks");
    while (ledger.height < state.height) {
      const r = await fetchImpl(`${peerUrl}/blocks?from=${ledger.height + 1}&limit=${limits.syncBatch}`, {
          signal: AbortSignal.timeout(limits.peerTimeoutMs),
        }),
        blocks = r.ok ? await r.json() : null;
      if (!Array.isArray(blocks) || !blocks.length) throw new HttpError(503, "The follower did not return the blocks this node lost; it does not seal blocks");
      for (const block of blocks) await ledger.apply(block);
    }
    resync = { ...resync, floor: Math.min(resync.floor, ledger.height) };
    clearResyncIfDone();
  }
  /** What a client (or /state) may be told about an error. */
  function publicError(error, label) {
    if (error instanceof HttpError) return { status: error.status, message: error.message, extra: error.extra };
    if (error instanceof LedgerError) return { status: 400, message: error.message };
    if (isVerifierFailureV4(error)) {
      note(`${label}: verifier`, error);
      return { status: 400, message: "Proof verification failed" };
    }
    note(label, error);
    return { status: 400, message: "Request rejected" };
  }

  // ---- consensus mode: admit to the mempool, answer when it is final ---------
  async function submitToConsensus(transaction) {
    const { id } = await consensus.submitTransaction(transaction);
    const final = () => {
      const found = ledger.transactions.get(id);
      if (!found) return null;
      const header = ledger.header(found.height);
      return { height: found.height, commitment: header.commitment, replicated: true, final: true, id, index: found.index, time: header.time };
    };
    // Dropped from the mempool after a block (e.g. a pool intent refused for slippage): a
    // definite refusal with the ledger's reason, never an acknowledgement.
    const dropped = () => {
      const why = consensus.droppedReason?.(id);
      return why ? { refused: why } : null;
    };
    const outcome =
      final() ??
      dropped() ??
      (await new Promise((resolve) => {
        let timer = null;
        const done = (value) => {
          clearTimeout(timer);
          off();
          resolve(value);
        };
        const off = consensus.onCommit(() => {
          const result = final() ?? dropped();
          if (result) done(result);
        });
        timer = setTimeout(() => done({ id, final: false, pending: true }), limits.commitWaitMs);
        timer.unref?.();
      }));
    if (outcome.refused) throw new HttpError(409, "Refused when the next block was built: " + outcome.refused);
    return outcome;
  }

  // ---- proposer: submissions that arrive together share a block -----------
  const waiting = [];
  let draining = false;
  function submit(transaction) {
    if (consensus) return submitToConsensus(transaction);
    return new Promise((resolve, reject) => {
      waiting.push({ transaction, resolve, reject });
      if (!draining) {
        draining = true;
        setImmediate(drain);
      }
    });
  }
  async function drain() {
    try {
      while (waiting.length) {
        const batch = waiting.splice(0, genesis.limits.maxTransactionsPerBlock);
        try {
          const { block, results } = await ledger.exclusive(async () => {
            await soloResync();
            return ledger.proposeBlock(batch.map((b) => b.transaction));
          });
          if (block) await gossip(block);
          batch.forEach((b, i) => {
            const r = results[i];
            if (!r.ok) return b.reject(r.error);
            b.resolve({
              height: block.height,
              commitment: block.commitment,
              replicated: gossipError === null,
              id: r.id,
              index: r.index,
              time: block.time,
            });
          });
        } catch (error) {
          for (const b of batch) b.reject(error);
        }
      }
    } finally {
      draining = false;
    }
  }
  async function gossip(block) {
    const peerUrl = peer();
    try {
      if (!peerUrl) throw new HttpError(502, "No follower configured");
      const r = await fetchImpl(`${peerUrl}/blocks`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(block),
        signal: AbortSignal.timeout(limits.peerTimeoutMs),
      });
      if (!r.ok) throw new HttpError(502, "Follower rejected block");
      gossipError = null;
    } catch (e) {
      gossipError = e instanceof HttpError ? e.message : "Follower unreachable";
    }
  }

  // ---- follower catch-up ---------------------------------------------------
  async function boundedJson(response) {
    const declared = Number(response.headers.get("content-length"));
    if (declared > limits.maxSyncBytes) throw Error("Peer response too large");
    const chunks = [];
    let size = 0;
    for await (const chunk of response.body) {
      size += chunk.length;
      if (size > limits.maxSyncBytes) throw Error("Peer response too large");
      chunks.push(chunk);
    }
    return JSON.parse(Buffer.concat(chunks, size).toString("utf8"));
  }
  /**
   * Bounded pages, each overlapping the known tip by one block: the block
   * commitment binds its parent, so an equal tip means an equal history. A
   * peer that is shorter than or different from what this follower holds is a
   * history conflict. Every new block goes through ledger.apply().
   */
  function catchUp() {
    if (syncing) return syncing;
    const peerUrl = peer();
    if (consensus || !follower || !peerUrl) return Promise.resolve();
    return (syncing = runCatchUp(peerUrl));
  }
  async function runCatchUp(peerUrl) {
    try {
      for (let round = 0; ; round++) {
        if (round >= limits.maxSyncRounds) throw Error("Catch-up did not finish within the round limit");
        const known = ledger.height,
          from = Math.max(known, 1),
          response = await fetchImpl(`${peerUrl}/blocks?from=${from}&limit=${limits.syncBatch + 1}`, {
            signal: AbortSignal.timeout(limits.peerTimeoutMs),
          });
        if (!response.ok) throw new HttpError(502, "Proposer unavailable");
        const peerHeight = Number(response.headers.get("x-lathen-height")),
          blocks = await boundedJson(response);
        if (!Array.isArray(blocks) || blocks.length > limits.syncBatch + 1)
          throw new HttpError(502, "Proposer unavailable");
        blocks.forEach((block, i) => {
          if (
            !block ||
            typeof block !== "object" ||
            !Number.isSafeInteger(block.height) ||
            block.height < 1 ||
            (i > 0 && block.height !== blocks[i - 1].height + 1)
          )
            throw new HttpError(502, "Proposer unavailable");
        });
        if (blocks.length && blocks[0].height > from) throw new HttpError(502, "Proposer unavailable");
        const applied = await ledger.exclusive(async () => {
          let count = 0,
            overlap = known === 0;
          for (const block of blocks) {
            if (block.height <= ledger.height) {
              if (block.commitment !== ledger.header(block.height).commitment)
                throw new HttpError(409, "Proposer history conflict");
              if (block.height === known) overlap = true;
              continue;
            }
            if (!overlap) throw new HttpError(409, "Proposer history conflict");
            await ledger.apply(block);
            count++;
          }
          if (!overlap) throw new HttpError(409, "Proposer history conflict");
          return count;
        });
        if (applied === 0 || !(ledger.height < peerHeight)) break;
      }
      gossipError = null;
    } catch (error) {
      gossipError =
        error instanceof HttpError || error instanceof LedgerError
          ? error.message
          : "Catch-up from proposer failed";
      if (!(error instanceof HttpError || error instanceof LedgerError)) note("catch-up", error);
    } finally {
      syncing = null;
    }
  }

  // ---- HTTP ------------------------------------------------------------------
  function reply(res, code, data, headers = {}) {
    if (res.headersSent || res.destroyed) return;
    res.writeHead(code, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Lathen-Height": String(ledger.height),
      ...headers,
    });
    res.end(JSON.stringify(data));
  }
  function refuse(req, res, code, data, headers = {}) {
    if (req.complete) return reply(res, code, data, headers);
    reply(res, code, data, { Connection: "close", ...headers });
    req.removeAllListeners("data");
    req.on("error", () => {});
    req.resume();
    const linger = setTimeout(() => req.destroy(), limits.lingerMs);
    linger.unref();
    req.once("close", () => clearTimeout(linger));
  }
  /** Incremental byte counting with early abort, total and idle deadlines. */
  function readBody(req) {
    return new Promise((resolve, reject) => {
      let chunks = [],
        size = 0,
        idle = null;
      const total = setTimeout(
        () => finish(new HttpError(408, "Request body timed out")),
        limits.bodyTimeoutMs,
      );
      const arm = () => {
        clearTimeout(idle);
        idle = setTimeout(
          () => finish(new HttpError(408, "Request body timed out")),
          limits.bodyIdleTimeoutMs,
        );
      };
      function finish(error, value) {
        clearTimeout(total);
        clearTimeout(idle);
        req.off("data", onData);
        req.off("end", onEnd);
        req.off("error", onError);
        req.off("aborted", onAborted);
        chunks = null;
        error ? reject(error) : resolve(value);
      }
      function onData(chunk) {
        size += chunk.length;
        if (size > limits.maxBodyBytes) return finish(new HttpError(413, "Message too large"));
        chunks.push(chunk);
        arm();
      }
      const onEnd = () => finish(null, Buffer.concat(chunks, size)),
        onError = () => finish(new HttpError(400, "Request aborted")),
        onAborted = () => finish(new HttpError(400, "Request aborted"));
      arm();
      req.on("data", onData);
      req.on("end", onEnd);
      req.on("error", onError);
      req.on("aborted", onAborted);
    });
  }
  const allowedHosts = () => {
    const p = boundPort ?? requestedPort,
      list = [`127.0.0.1:${p}`, `localhost:${p}`];
    if (!isLoopbackAddress(host)) list.push(net.isIPv6(host) ? `[${host}]:${p}` : `${host}:${p}`);
    return list;
  };
  const range = (url, maxPage) => ({
    from: integer(url.searchParams, "from", { min: 1, fallback: 1 }),
    limit: integer(url.searchParams, "limit", { min: 1, max: maxPage, fallback: maxPage }),
  });
  const cursor = (url, maxPage) => ({
    after: integer(url.searchParams, "after", { fallback: 0 }),
    limit: integer(url.searchParams, "limit", { min: 1, max: maxPage, fallback: maxPage }),
  });
  const page = (list, { after, limit }) => {
    const items = list.slice(after, after + limit);
    return { items, more: after + items.length < list.length };
  };

  /** 410: this node does not hold what was asked for, and says exactly what it does hold. */
  function gone(what, from) {
    const st = ledger.storageState(),
      snapshot = st.base > 0;
    return new HttpError(
      410,
      what === "proofs"
        ? `This node does not hold full blocks (with proofs) below height ${Math.max(st.prunedBelow, st.base + 1)}: ${
            snapshot && from <= st.base ? `it started from a snapshot at block ${st.base}` : "it pruned old proofs"
          }. Ask an archive node`
        : `This node does not hold the history below block ${st.base + 1}: it started from a snapshot at block ${st.base}. Ask a node that was synchronised in full`,
      { unavailable: what, from, base: st.base, prunedBelow: st.prunedBelow, firstHeight: st.base + 1 },
    );
  }
  function signingState() {
    if (!consensus) return null;
    return {
      validatorKey: !!validatorKey,
      validatorId: validatorKey ? validatorId(Buffer.from(validatorKey.publicKey)) : null,
      inValidatorSet: validatorKey
        ? ledger.validatorSetAt(ledger.height + 1).set.validators.some((v) => v.consensusKey === validatorKey.consensusKey)
        : false,
      highestSignedHeight: wal ? wal.highestHeight : null,
      resyncRequired: resync ? { floor: resync.floor, reason: resync.reason } : null,
      voting: consensus.status().validator === true,
    };
  }
  function read(req, res, url) {
    const route = url.pathname;
    if (route === "/state")
      return reply(res, 200, {
        ...ledger.state(),
        role,
        gossipError,
        trust,
        sync: { mode: sync, ...(bootstrap ? { snapshot: bootstrap } : {}) },
        ...(resync ? { resyncRequired: { floor: resync.floor, reason: resync.reason } } : {}),
        ...(consensus
          ? {
              mode: "consensus",
              node: consensus.status(),
              p2p: { peers: p2p.peers().length, address: p2p.address ?? null, id: p2p.id ?? null },
              signing: signingState(),
              alarms: consensus.alarms().slice(-8),
            }
          : { mode: "solo" }),
      });
    if (route === "/protocol") return reply(res, 200, ledger.protocol());
    // Native coin: total supply, decimals, asset id, genesis notes. Constant at every height.
    if (route === "/supply") return reply(res, 200, ledger.supply());
    if (route === "/upgrades") return reply(res, 200, []);
    if (route === "/validators") {
      const next = ledger.validatorSetAt(ledger.height + 1);
      return reply(res, 200, {
        chainId: ledger.chainId,
        genesisHash: ledger.genesisHash,
        height: ledger.height,
        validatorSetHash: next.binding.setHash,
        validators: next.set.entries,
        setUpdateDelay: ledger.consensusParams.setUpdateDelay,
        pending: ledger.consensusState().pendingSetUpdate,
      });
    }
    if (route === "/peers") {
      if (!consensus) return reply(res, 200, { mode: "solo", peers: [] });
      return reply(res, 200, {
        mode: "consensus",
        address: p2p.address ?? null,
        id: p2p.id ?? null,
        peers: p2p.peers().map((x) => ({ id: x.id, direction: x.direction, height: x.height ?? null, validator: x.validatorKeyId ?? null })),
      });
    }
    if (route === "/blocks") {
      const r = range(url, limits.maxBlocksPerPage);
      if (ledger.store && r.from <= ledger.height && r.from <= ledger.base) throw gone("proofs", r.from);
      try {
        return reply(res, 200, ledger.blocks(r.from, r.limit, limits.maxBlockPageBytes));
      } catch (error) {
        if (error?.name === "PrunedError") throw gone("proofs", r.from);
        throw error;
      }
    }
    if (route === "/headers") {
      const r = range(url, limits.maxHeadersPerPage),
        out = [];
      for (let h = r.from; h <= ledger.height && out.length < r.limit; h++) {
        const header = ledger.header(h);
        // Only a snapshot-started node lacks old headers; it never answers with a shifted list.
        if (!header) throw gone("history", r.from);
        out.push(header);
      }
      return reply(res, 200, out);
    }
    if (route === "/compact") {
      if (!ledger.store) return reply(res, 404, { error: "Compact blocks need the persistent store" });
      const r = range(url, limits.maxEffectsPerPage);
      if (r.from <= ledger.height && r.from <= ledger.base) throw gone("history", r.from);
      const parts = [];
      for (const block of ledger.store.compactBlocks(r.from, r.limit, limits.maxBlockPageBytes)) {
        const length = Buffer.alloc(4);
        length.writeUInt32LE(block.length);
        parts.push(length, block);
      }
      res.writeHead(200, {
        "Content-Type": "application/octet-stream",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "X-Lathen-Height": String(ledger.height),
      });
      return res.end(Buffer.concat(parts));
    }
    if (route === "/effects" && ledger.store) {
      const r = range(url, limits.maxEffectsPerPage);
      if (r.from <= ledger.height && r.from <= ledger.base) throw gone("history", r.from);
      return reply(res, 200, ledger.effectsPage(r.from, r.limit, limits.maxBlockPageBytes));
    }
    if (route === "/effects") {
      const r = range(url, limits.maxEffectsPerPage),
        out = [];
      let bytes = 0;
      for (let h = r.from; h <= ledger.height && out.length < r.limit; h++) {
        const effects = ledger.effects(h),
          size = effects.transactions.reduce(
            (n, t) => n + t.envelopes.reduce((m, e) => m + e.length, 0),
            0,
          );
        if (out.length > 0 && bytes + size > limits.maxBlockPageBytes) break;
        out.push(effects);
        bytes += size;
      }
      return reply(res, 200, out);
    }
    if (route === "/tape" || route === "/trades") {
      // Unauthenticated self-reported trades; always bounded. `after` is the
      // sequence number of the last entry the client already has.
      const c = cursor(url, limits.maxTradesPerPage);
      // A snapshot-started node holds the tape from its snapshot on; it never serves a shifted page.
      if (ledger.store && c.after < ledger.store.tape.base) throw gone("history", 1);
      const { items, more } = page(ledger.tape, c);
      return reply(
        res,
        200,
        {
          authenticated: false,
          notice: TAPE_NOTICE,
          height: ledger.height,
          tipTime: ledger.tipTime(),
          more,
          trades: items,
        },
        { "X-Lathen-Tape": "unauthenticated-self-reported" },
      );
    }
    if (route.startsWith("/transactions/")) {
      const id = route.slice("/transactions/".length);
      if (!/^[0-9a-f]{64}$/.test(id)) throw new HttpError(400, "Invalid transaction id");
      const found = ledger.transactions.get(id);
      if (!found) return reply(res, 404, { error: "Unknown transaction" });
      const header = ledger.header(found.height);
      return reply(res, 200, {
        id,
        height: found.height,
        index: found.index,
        time: header.time,
        commitment: header.commitment,
        firstPosition: found.firstPosition,
        leaves: found.leaves,
      });
    }
    if (route === "/assets") {
      const { items, more } = page(ledger.issuedAssets(), cursor(url, limits.maxRecordsPerPage));
      return reply(res, 200, { more, assets: items });
    }
    if (route === "/launches") {
      const c = cursor(url, limits.maxRecordsPerPage);
      if (ledger.store && c.after < ledger.store.launchLog.base) throw gone("history", 1);
      const { items, more } = page(ledger.launches, c);
      return reply(res, 200, { more, launches: items });
    }
    if (route === "/market" || route === "/pools" || route.startsWith("/pools/")) {
      if (!ledger.marketApi) return reply(res, 404, { error: "Markets are not enabled" });
      const api = ledger.marketApi,
        marketRoot = ledger.marketRoot();
      if (route === "/market")
        return reply(res, 200, { marketRoot, state: api.serializeMarketState(ledger.market) });
      if (route === "/pools") {
        if (typeof api.listPools !== "function") throw new HttpError(404, "Not found");
        const { items, more } = page(api.listPools(ledger.market), cursor(url, limits.maxRecordsPerPage));
        return reply(res, 200, { marketRoot, more, pools: items });
      }
      const id = route.slice("/pools/".length);
      if (!/^[0-9a-f]{64}$/.test(id)) throw new HttpError(400, "Invalid pool id");
      if (typeof api.getPool !== "function") throw new HttpError(404, "Not found");
      const pool = api.getPool(ledger.market, id);
      if (!pool) return reply(res, 404, { error: "Unknown pool" });
      return reply(res, 200, { marketRoot, pool });
    }
    return reply(res, 404, { error: "Not found" });
  }

  async function handler(req, res) {
    let label = "request";
    try {
      if (!allowedHosts().includes(req.headers.host))
        return refuse(req, res, 403, { error: "Loopback host required" });
      const origin = req.headers.origin;
      if (origin && walletOrigins.includes(origin)) {
        // A listed browser wallet: wallet-sync reads and JSON POST /transactions. Exact origin,
        // never "*", never credentials; body size, pending cap and deadlines are unchanged.
        const pathname = new URL(req.url, "http://localhost").pathname,
          readable = WALLET_READ.test(pathname),
          postable = WALLET_POST.test(pathname);
        if (req.method === "OPTIONS") {
          const asked = String(req.headers["access-control-request-method"] || ""),
            headers = String(req.headers["access-control-request-headers"] || "")
              .toLowerCase()
              .split(",")
              .map((h) => h.trim())
              .filter(Boolean);
          if (!((asked === "GET" && readable) || (asked === "POST" && postable)) || headers.some((h) => h !== "content-type"))
            return refuse(req, res, 403, { error: "Not allowed from this web page" }, { Vary: "Origin" });
          const allow = {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Methods": postable ? "POST" : "GET",
            "Access-Control-Allow-Headers": "Content-Type",
            "Access-Control-Max-Age": "600",
            Vary: "Origin",
          };
          // Chrome private-network access: a public page calling a loopback development node.
          if (req.headers["access-control-request-private-network"] === "true" && isLoopbackAddress(host))
            allow["Access-Control-Allow-Private-Network"] = "true";
          res.writeHead(204, allow);
          return res.end();
        }
        if (!((req.method === "GET" && readable) || (req.method === "POST" && postable)))
          return refuse(req, res, 403, { error: "Not allowed from this web page" }, { Vary: "Origin" });
        res.setHeader("Access-Control-Allow-Origin", origin);
        res.setHeader("Vary", "Origin");
      } else if (origin) {
        // A listed page may read PUBLIC chain data (exact origin, never "*", no credentials).
        // Submission, block push, validator-set updates and peer details stay refused.
        const readRoute = PUBLIC_READ.test(new URL(req.url, "http://localhost").pathname);
        if (readOrigins.includes(origin) && readRoute && req.method === "OPTIONS") {
          const asked = String(req.headers["access-control-request-method"] || "");
          if (asked !== "GET") return refuse(req, res, 403, { error: "Only GET is allowed from a web page" }, { Vary: "Origin" });
          res.writeHead(204, { "Access-Control-Allow-Origin": origin, "Access-Control-Allow-Methods": "GET", "Access-Control-Max-Age": "600", Vary: "Origin" });
          return res.end();
        }
        if (req.method === "GET" && readRoute && readOrigins.includes(origin)) {
          res.setHeader("Access-Control-Allow-Origin", origin);
          res.setHeader("Vary", "Origin");
        } else
          return refuse(req, res, 403, {
            error: "Direct browser submission is disabled; use the local wallet gateway",
          });
      }
      const url = new URL(req.url, "http://localhost"),
        route = url.pathname;
      if (req.method === "GET") return read(req, res, url);
      if (req.method !== "POST" || !["/transactions", "/blocks", "/validator-set-update"].includes(route))
        return refuse(req, res, 404, { error: "Not found" });
      label = `POST ${route}`;
      if (!req.headers["content-type"]?.startsWith("application/json"))
        return refuse(req, res, 415, { error: "JSON required" });
      // Everything that can be decided without the body is decided first.
      // Consensus mode: blocks arrive over the P2P network only, through the consensus queue.
      if (route === "/blocks" && consensus)
        return refuse(req, res, 404, { error: "Blocks are exchanged over the peer-to-peer network in consensus mode" });
      if (route === "/transactions" && follower && !consensus)
        return refuse(req, res, 400, { error: "Submit transactions to the proposer" });
      if (route === "/validator-set-update" && !consensus)
        return refuse(req, res, 400, { error: "Validator-set updates are proposed in consensus mode (start the node with --p2p-port)" });
      if (Number(req.headers["content-length"]) > limits.maxBodyBytes)
        return refuse(req, res, 413, { error: "Message too large" });
      if (pending >= limits.maxPending)
        return refuse(req, res, 429, { error: "Node busy; retry later" }, { "Retry-After": "1" });
      pending++;
      let result;
      try {
        const raw = await readBody(req);
        let input;
        try {
          input = JSON.parse(raw.toString("utf8"));
        } catch {
          throw new HttpError(400, "Malformed JSON");
        }
        if (route === "/transactions") {
          // Cheap refusals (shape, sizes, every public rule on the claimed
          // journals) before the request waits or reaches the verifier.
          ledger.prevalidate(input);
          result = await submit(input);
        } else if (route === "/validator-set-update") {
          // Checked in full by the ledger (governance quorum, joins, one change, delay)
          // before it is gossiped; it takes effect only through a certified block.
          try {
            consensus.submitSetUpdate(input);
          } catch (error) {
            throw new HttpError(400, error instanceof LedgerError ? error.message : "Invalid validator-set update");
          }
          result = { accepted: true, effectiveHeight: input?.payload?.effectiveHeight ?? null, height: ledger.height };
        } else {
          result = await ledger.exclusive(async () => {
            // A pushed block is a freshly proposed one: it must also be
            // recent by this node's clock (catch-up does not apply that bound).
            await ledger.apply(input, { live: true });
            return { height: ledger.height, commitment: input.commitment };
          });
        }
      } finally {
        pending--;
      }
      reply(res, result?.pending ? 202 : 200, result);
    } catch (error) {
      const { status, message, extra } = publicError(error, label);
      refuse(req, res, status, { error: message, ...(extra ?? {}) });
    }
  }

  const server = http.createServer(handler);
  server.headersTimeout = limits.headersTimeoutMs;
  server.requestTimeout = limits.bodyTimeoutMs + limits.headersTimeoutMs;
  server.maxConnections = limits.maxConnections;

  return {
    role,
    statementVersion: genesis.version,
    stateDir: root,
    ledger,
    consensus,
    p2p,
    mode: consensusMode ? "consensus" : "solo",
    trust,
    bootstrap,
    wal,
    get resync() {
      return resync;
    },
    server,
    handler,
    limits,
    catchUp,
    get pending() {
      return pending;
    },
    get gossipError() {
      return gossipError;
    },
    address: () => ({ host, port: boundPort }),
    url: () => `http://127.0.0.1:${boundPort}`,
    listen() {
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(requestedPort, host, () => {
          server.off("error", reject);
          boundPort = server.address().port;
          if (consensus) {
            // The P2P socket is separate from the HTTP API (already open after a snapshot start).
            return Promise.resolve(p2pStarted ? null : p2p.start())
              .then(() => {
                p2pStarted = true;
                consensus.start();
                resolve({ host, port: boundPort, p2p: p2p.address ?? null });
              })
              .catch((error) => {
                server.close();
                reject(error);
              });
          }
          if (follower) {
            timer = setInterval(catchUp, limits.syncIntervalMs);
            timer.unref();
            catchUp();
          }
          resolve({ host, port: boundPort });
        });
      });
    },
    lockFile: lock?.file ?? null,
    /**
     * TEST-ONLY: stop as a killed process would. Sockets are closed, but the
     * store is NOT checkpointed or flushed and nothing is drained.
     */
    async crash() {
      clearInterval(timer);
      consensus?.stop();
      if (p2p) await Promise.resolve(p2p.stop()).catch(() => {});
      await new Promise((resolve) => {
        if (!server.listening) return resolve();
        server.close(() => resolve());
        server.closeAllConnections();
      });
      try {
        wal?.close();
      } catch {}
      ledger.crash();
      lock?.release();
    },
    close() {
      clearInterval(timer);
      consensus?.stop();
      const network = p2p ? Promise.resolve(p2p.stop()).catch(() => {}) : Promise.resolve();
      return network.then(() => new Promise((resolve) => {
        if (!server.listening) return resolve();
        server.close(() => resolve());
        server.closeAllConnections();
      })).then(async () => {
        // A verification or append that is already running must finish before
        // the log is closed and the directory is declared free.
        const drained = Promise.resolve(syncing)
          .catch(() => {})
          .then(() => ledger.serial(() => {}))
          .catch(() => {})
          .then(() => {
            try {
              wal?.close();
            } catch {}
            try {
              // Writes the store's final checkpoint. If that fails nothing is lost: the
              // journal is the commit point and the next open re-applies its tail.
              ledger.close();
            } catch (error) {
              note("final checkpoint on close failed (the next start recovers from the journal)", error);
            }
            lock?.release();
          });
        let wait;
        await Promise.race([
          drained,
          new Promise((resolve) => {
            wait = setTimeout(resolve, limits.lingerMs);
            wait.unref();
          }),
        ]);
        clearTimeout(wait);
      });
    },
  };
}
