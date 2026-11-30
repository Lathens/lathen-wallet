// Shielded node (proposer / follower) as an importable, side-effect-free
// factory. Importing this module reads no file, opens no socket and starts no
// timer. `js/server.mjs` is the command-line entry point built on it.
//
// Nothing here changes a consensus rule: admission is decided by Ledger. This
// file only bounds what an unauthenticated HTTP client can make the node do.
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import { randomBytes } from "node:crypto";
import {
  Ledger,
  LedgerError,
  isVerifierFailure,
  TAPE_NOTICE,
} from "./ledger.mjs";
import { readUpgrades, upgradesFile } from "./upgrades.mjs";

export const NODE_DEFAULTS = Object.freeze({
  stateDir: ".runtime",
  host: "127.0.0.1",
  proposerPort: 4870,
  followerPort: 4871,
});
export const NODE_LIMITS = Object.freeze({
  // Largest accepted request body (unchanged: 48 MiB).
  maxBodyBytes: 48 * 1024 * 1024,
  // Whole body must arrive within this time ...
  bodyTimeoutMs: 60_000,
  // ... and no gap between chunks may exceed this.
  bodyIdleTimeoutMs: 10_000,
  // Request line + headers must arrive within this time.
  headersTimeoutMs: 15_000,
  // POSTs being received, queued or verified at once. Bounds buffered bodies
  // (maxPending * maxBodyBytes) and the verification queue. Excess gets 429.
  maxPending: 8,
  // Open sockets.
  maxConnections: 128,
  // After an early refusal the rest of the body is discarded (not buffered)
  // for at most this long so the client can read the answer, then the socket
  // is destroyed.
  lingerMs: 2_000,
  // Follower catch-up / proposer gossip.
  peerTimeoutMs: 120_000,
  maxSyncBytes: 512 * 1024 * 1024,
  syncIntervalMs: 15_000,
  // Largest `limit` accepted by GET /blocks?from=&limit= (and the page size
  // used when `from` is given without `limit`). A request without either
  // parameter still returns the whole chain, as it always did.
  maxBlocksPerPage: 128,
  // Largest `limit` accepted by GET /tape?from=&limit=.
  maxTradesPerPage: 512,
  // New blocks a follower asks its peer for per catch-up request.
  syncBatch: 32,
  maxSyncRounds: 4096,
});

/** File, inside `<stateDir>/proposer`, that marks a state directory as in use by a proposer. */
export const STATE_LOCK_FILE = "node.lock";
const LOCK_FORMAT = "lathen-state-lock";
// Locks held by THIS process, by lock file path: nonce of the holder.
const heldLocks = new Map();
let exitHookInstalled = false;

function processAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    // EPERM: the process exists but belongs to someone else.
    return error?.code === "EPERM";
  }
}
function readLock(file) {
  try {
    const value = JSON.parse(fs.readFileSync(file, "utf8"));
    if (
      value &&
      typeof value === "object" &&
      value.format === LOCK_FORMAT &&
      Number.isSafeInteger(value.pid) &&
      value.pid > 0 &&
      typeof value.nonce === "string" &&
      typeof value.created === "string"
    )
      return value;
  } catch {}
  return null;
}
/**
 * Why an existing lock may be taken over, or null when it must be respected.
 * A lock is stale when its process is gone, when it names this very process
 * without being held by it (a previous process that had the same pid), or
 * when it was written before this machine last booted (the pid was reused).
 * An unreadable lock file is NOT treated as stale: fail closed.
 */
function staleReason(lock, file) {
  if (!lock) return null;
  if (lock.pid === process.pid)
    return heldLocks.has(file) ? null : "left by an earlier process";
  if (!processAlive(lock.pid)) return "its process is no longer running";
  const created = Date.parse(lock.created),
    booted = Date.now() - os.uptime() * 1000;
  if (Number.isFinite(created) && created < booted - 60_000)
    return "it predates the last system start";
  return null;
}
/**
 * Cross-process guard against two PROPOSERS on one state directory (both
 * would sign and append to the same journal: equivocation and a corrupt
 * file). Creates `<directory>/node.lock` exclusively, holding this pid. A
 * stale lock is moved aside atomically and replaced. Followers and read-only
 * tools never take or check this lock.
 *
 * Limits: this prevents mistakes, not attacks. A different, unrelated live
 * process that was given the dead node's pid makes the lock look held; the
 * error names the file so the operator can remove it after checking.
 *
 * @returns {{file: string, release: () => void}}
 */
export function acquireStateLock(directory, { role = "proposer" } = {}) {
  fs.mkdirSync(directory, { recursive: true });
  const file = path.join(directory, STATE_LOCK_FILE),
    nonce = randomBytes(12).toString("hex"),
    body = JSON.stringify({
      format: LOCK_FORMAT,
      role,
      pid: process.pid,
      nonce,
      created: new Date().toISOString(),
    });
  const refuse = (lock) =>
    Error(
      `State directory is in use by another ${role}` +
        (lock ? ` (process ${lock.pid}, since ${detail(lock.created)})` : "") +
        `. Two ${role}s must never share a state directory. If no such process is running, remove ${file} and start again`,
    );
  for (let attempt = 0; ; attempt++) {
    try {
      fs.writeFileSync(file, body, { flag: "wx" });
      break;
    } catch (error) {
      if (error?.code !== "EEXIST") throw error;
    }
    const lock = readLock(file);
    if (attempt >= 2 || !staleReason(lock, file)) throw refuse(lock);
    // Take the stale file out of the way atomically, then make sure what was
    // moved is the stale lock that was examined and not a fresh one written
    // by a node that started in between.
    const aside = `${file}.stale-${nonce}`;
    try {
      fs.renameSync(file, aside);
    } catch {
      continue; // someone else removed or replaced it; look again
    }
    const moved = readLock(aside);
    if (moved?.nonce !== lock.nonce) {
      try {
        fs.linkSync(aside, file); // restore; fails if a newer lock exists
      } catch {}
      try {
        fs.unlinkSync(aside);
      } catch {}
      throw refuse(moved);
    }
    try {
      fs.unlinkSync(aside);
    } catch {}
  }
  heldLocks.set(file, nonce);
  if (!exitHookInstalled) {
    exitHookInstalled = true;
    process.on("exit", () => {
      for (const [held, own] of heldLocks)
        try {
          if (readLock(held)?.nonce === own) fs.unlinkSync(held);
        } catch {}
    });
  }
  let released = false;
  return {
    file,
    release() {
      if (released) return;
      released = true;
      if (heldLocks.get(file) === nonce) heldLocks.delete(file);
      try {
        // Only ever remove our own lock.
        if (readLock(file)?.nonce === nonce) fs.unlinkSync(file);
      } catch {}
    },
  };
}

export const NODE_USAGE = `Usage: node js/server.mjs [options]
  (no options)             proposer on 127.0.0.1:4870, state in ./.runtime
  --follower               follower on 127.0.0.1:4871
  --state-dir <dir>        state directory (env LATHEN_STATE_DIR)
  --port <n>               own port (env LATHEN_PROPOSER_PORT / LATHEN_FOLLOWER_PORT)
  --peer-port <n>          the other node's loopback port
  --host <address>         bind address (default 127.0.0.1)
  --allow-non-loopback     required to bind anything but a loopback address
 Statement v4 chains only (consensus mode, js/v4-node.mjs):
  --p2p-port <n>           join the peer-to-peer network and run consensus; P2P listens on --host
  --seed <host:port>       a peer to connect to (repeatable; <peerId>@host:port pins its identity)
  --validator-key <file>   ML-DSA-87 consensus key of this validator (default: proposer/signing-key.json)
  --init-signing-state     first start of a validator key that has NEVER signed on this chain
  --sync <full|snapshot>   full (default): verify every block and proof since genesis; trusts nobody.
                           snapshot (first start only, needs --seed): verify every header and validator
                           certificate, load the state from peers, check it against a verified header,
                           then verify every later block. Trusts the validator quorum for the past.
  --checkpoint <h:hash>    refuse any chain whose block at height h has another commitment (repeatable)
  --read-origin <origin>   a web page origin (e.g. the block explorer) that may READ this node's public
                           GET routes from a browser; exact origin, repeatable. Submissions from a
                           browser stay refused
  --wallet-origin <origin> a browser WALLET origin (e.g. https://wallet.lathens.org) that may SUBMIT
                           transactions and read the wallet-sync routes; exact origin, repeatable,
                           default none. Separate from --read-origin (which never allows a submission)
  --prune <blocks>         delete proofs older than this many blocks (default: keep everything)
  --snapshot-interval <n>  offer a state snapshot to peers every n blocks (default 1024; 0 = none)
  --audit                  at start: rehash every stored file and re-check every held certificate (no proofs)
  --reverify               at start: verify every proof since genesis again (needs an unpruned full-sync store)
  --help`;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export function isLoopbackAddress(host) {
  if (host === "::1") return true;
  return net.isIPv4(host) && host.split(".")[0] === "127";
}

function port(value, label) {
  const text = String(value);
  if (!/^\d{1,5}$/.test(text) || Number(text) > 65535)
    throw Error(`Invalid ${label}: expected an integer 0-65535`);
  return Number(text);
}

/**
 * Pure: turns argv/env into a node configuration. Reads nothing from disk.
 * No arguments and no variables gives exactly the historical behaviour:
 * proposer, ./.runtime, 127.0.0.1:4870, follower expected on 4871.
 * Unknown arguments and set-but-empty variables are errors, so a typo cannot
 * silently fall back to the default state directory.
 */
export function resolveNodeConfig(
  argv = [],
  env = {},
  cwd = process.cwd(),
) {
  const flags = { follower: false, allowNonLoopback: false, help: false },
    values = {};
  const valued = ["--state-dir", "--port", "--peer-port", "--host", "--p2p-port", "--validator-key", "--sync", "--prune", "--snapshot-interval"];
  // Statement v4 consensus options; absent unless given, so nothing changes for other chains.
  const v4 = { seeds: [], checkpoints: [] };
  const args = argv.filter((a) => a !== "");
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--follower") flags.follower = true;
    else if (arg === "--allow-non-loopback") flags.allowNonLoopback = true;
    else if (arg === "--help" || arg === "-h") flags.help = true;
    else if (arg === "--init-signing-state") v4.initSigningState = true;
    else if (arg === "--reverify") v4.reverify = true;
    else if (arg === "--audit") v4.audit = true;
    else if (/^--(seed|checkpoint|read-origin|wallet-origin)(=|$)/.test(arg)) {
      const [name, inline] = arg.split(/=(.*)/s, 2),
        value = inline !== undefined ? inline : args[++i];
      if (value === undefined || value === "" || value.startsWith("--")) throw Error(`${name} needs a value`);
      if (name === "--seed") v4.seeds.push(value);
      else if (name === "--read-origin") {
        if (!/^https?:\/\/[a-z0-9.-]+(:[0-9]{1,5})?$/.test(value)) throw Error("--read-origin expects an exact origin such as https://explorer.example or http://127.0.0.1:5082");
        (v4.readOrigins ??= []).push(value);
      } else if (name === "--wallet-origin") {
        if (!/^https?:\/\/[a-z0-9.-]+(:[0-9]{1,5})?$/.test(value)) throw Error("--wallet-origin expects an exact origin such as https://wallet.example or http://127.0.0.1:5083");
        (v4.walletOrigins ??= []).push(value);
      } else {
        const match = /^([1-9][0-9]{0,14}):([0-9a-f]{64})$/.exec(value);
        if (!match) throw Error("--checkpoint expects <height>:<64 hex block commitment>");
        v4.checkpoints.push({ height: Number(match[1]), commitment: match[2] });
      }
    } else {
      const [name, inline] = arg.split(/=(.*)/s, 2);
      if (!valued.includes(name)) throw Error(`Unknown argument: ${arg}`);
      const value = inline !== undefined ? inline : args[++i];
      if (value === undefined || value === "" || value.startsWith("--"))
        throw Error(`${name} needs a value`);
      if (name in values) throw Error(`${name} given twice`);
      values[name] = value;
    }
  }
  const variable = (name) => {
    if (!(name in env) || env[name] === undefined) return undefined;
    if (String(env[name]).trim() === "")
      throw Error(`${name} is set but empty`);
    return String(env[name]);
  };
  const role = flags.follower ? "follower" : "proposer";
  const proposerPort = port(
      variable("LATHEN_PROPOSER_PORT") ?? NODE_DEFAULTS.proposerPort,
      "LATHEN_PROPOSER_PORT",
    ),
    followerPort = port(
      variable("LATHEN_FOLLOWER_PORT") ?? NODE_DEFAULTS.followerPort,
      "LATHEN_FOLLOWER_PORT",
    );
  const own =
      "--port" in values
        ? port(values["--port"], "--port")
        : flags.follower
          ? followerPort
          : proposerPort,
    peer =
      "--peer-port" in values
        ? port(values["--peer-port"], "--peer-port")
        : flags.follower
          ? proposerPort
          : followerPort;
  const host = values["--host"] ?? NODE_DEFAULTS.host;
  if (!net.isIP(host)) throw Error("--host must be an IP address");
  if (!isLoopbackAddress(host) && !flags.allowNonLoopback)
    throw Error(
      "Refusing a non-loopback bind address without --allow-non-loopback",
    );
  if ("--p2p-port" in values) v4.p2pPort = port(values["--p2p-port"], "--p2p-port");
  if ("--validator-key" in values) v4.validatorKeyFile = path.resolve(cwd, values["--validator-key"]);
  if ("--sync" in values) {
    if (!["full", "snapshot"].includes(values["--sync"])) throw Error("--sync expects full or snapshot");
    v4.sync = values["--sync"];
  }
  for (const [flag, key, min] of [["--prune", "prune", 1], ["--snapshot-interval", "snapshotInterval", 0]])
    if (flag in values) {
      if (!/^[0-9]{1,9}$/.test(values[flag]) || Number(values[flag]) < min)
        throw Error(`${flag} expects an integer of at least ${min}`);
      v4[key] = Number(values[flag]);
    }
  const v4Given =
    v4.seeds.length ||
    v4.checkpoints.length ||
    v4.initSigningState ||
    v4.reverify ||
    v4.audit ||
    v4.readOrigins?.length ||
    v4.walletOrigins?.length ||
    ["p2pPort", "validatorKeyFile", "sync", "prune", "snapshotInterval"].some((key) => key in v4);
  return {
    ...(v4Given ? { v4 } : {}),
    help: flags.help,
    role,
    stateDir: path.resolve(
      cwd,
      values["--state-dir"] ??
        variable("LATHEN_STATE_DIR") ??
        NODE_DEFAULTS.stateDir,
    ),
    host,
    port: own,
    allowNonLoopback: flags.allowNonLoopback,
    peerUrl: `http://127.0.0.1:${peer}`,
  };
}

/** One line, no control characters, bounded. Never includes a client address. */
function detail(error) {
  // `detail` is the bounded, non-enumerable operator note that
  // proof-process.mjs attaches instead of putting process output in `message`.
  const extra =
    typeof error === "object" &&
    error !== null &&
    typeof error.detail === "string"
      ? ` | ${error.detail}`
      : "";
  return (String(error?.message ?? error) + extra)
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .slice(0, 500);
}

/**
 * Parses the optional paging parameters of GET /blocks.
 * Neither parameter: null (the caller returns the whole chain, as before).
 * Otherwise {from, limit} with from >= 1 and 1 <= limit <= maxPage; a missing
 * `limit` means maxPage and a missing `from` means 1. Anything else throws.
 * Other query parameters are ignored, as the whole query string used to be.
 */
export function parseBlockRange(searchParams, maxPage) {
  const read = (name) => {
    const all = searchParams.getAll(name);
    if (all.length === 0) return undefined;
    if (all.length > 1 || !/^[0-9]{1,9}$/.test(all[0]))
      throw new HttpError(400, `Invalid ${name}: expected one positive integer`);
    return Number(all[0]);
  };
  const from = read("from"),
    limit = read("limit");
  if (from === undefined && limit === undefined) return null;
  if (from !== undefined && from < 1)
    throw new HttpError(400, "Invalid from: heights start at 1");
  if (limit !== undefined && (limit < 1 || limit > maxPage))
    throw new HttpError(400, `Invalid limit: expected 1-${maxPage}`);
  return { from: from ?? 1, limit: limit ?? maxPage };
}

/**
 * Creates (but does not start) a node.
 *
 * @param options.stateDir  directory holding genesis.json, upgrades.json,
 *                          proposer/signing-key.json and <role>/blocks.jsonl
 * @param options.role      "proposer" | "follower"
 * @param options.port      listen port (0 = ephemeral; see address())
 * @param options.host      bind address; non-loopback needs allowNonLoopback
 * @param options.peerUrl   the other node's base URL, null for none, or a
 *                          function returning either (read at each use)
 * @param options.verifier  injected verifier (tests); default real proof process
 * @param options.limits    overrides for NODE_LIMITS
 * @param options.log       (line) => void for local diagnostics
 */
export async function createNode({
  stateDir,
  role = "proposer",
  port: requestedPort,
  host = NODE_DEFAULTS.host,
  allowNonLoopback = false,
  peerUrl: peerOption = null,
  verifier,
  ledgerOptions = {},
  limits: limitOverrides = {},
  log = (line) => console.error(line),
  fetchImpl = (...args) => fetch(...args),
} = {}) {
  if (role !== "proposer" && role !== "follower")
    throw Error("Role must be proposer or follower");
  if (typeof stateDir !== "string" || !stateDir)
    throw Error("A state directory is required");
  if (!net.isIP(host)) throw Error("Bind address must be an IP address");
  if (!isLoopbackAddress(host) && allowNonLoopback !== true)
    throw Error("Refusing a non-loopback bind address without explicit opt-in");
  const follower = role === "follower",
    root = path.resolve(stateDir),
    limits = { ...NODE_LIMITS, ...limitOverrides };
  if (requestedPort === undefined)
    requestedPort = follower
      ? NODE_DEFAULTS.followerPort
      : NODE_DEFAULTS.proposerPort;
  port(requestedPort, "port");
  for (const name of [
    "maxBlocksPerPage",
    "maxTradesPerPage",
    "syncBatch",
    "maxSyncRounds",
  ])
    if (!Number.isSafeInteger(limits[name]) || limits[name] < 1)
      throw Error(`Limit ${name} must be a positive integer`);
  const peer = () =>
    (typeof peerOption === "function" ? peerOption() : peerOption) || null;

  const genesis = JSON.parse(
    fs.readFileSync(path.join(root, "genesis.json"), "utf8"),
  );
  // Statement v4 is a separate, fresh chain format (js/v4-genesis.mjs). A
  // state directory whose genesis document says `version: 4` is served by
  // js/v4-node.mjs; nothing below this line runs for it, and nothing in
  // v4-node.mjs runs for a v1-v3 chain.
  // Statement v5 (js/v5-genesis.mjs) uses the same node; the ledger selects the v5 suite.
  if (genesis?.version === 4 || genesis?.version === 5) {
    const { createNodeV4 } = await import("./v4-node.mjs");
    return createNodeV4(arguments[0]);
  }
  if (arguments[0]?.v4)
    throw Error("--p2p-port, --seed, --validator-key, --init-signing-state, --sync, --checkpoint, --read-origin, --wallet-origin, --prune, --snapshot-interval, --audit and --reverify apply to a statement v4 or v5 chain only");
  const key = follower
    ? null
    : Uint8Array.from(
        JSON.parse(
          fs.readFileSync(
            path.join(root, "proposer", "signing-key.json"),
            "utf8",
          ),
        ),
      );
  // Only a proposer signs and extends the journal, so only a proposer locks.
  const lock = follower
    ? null
    : acquireStateLock(path.join(root, role), { role });
  let ledger;
  try {
    ledger = await new Ledger(genesis, path.join(root, role), {
      ...ledgerOptions,
      secretKey: key,
      upgrades: readUpgrades(genesis, upgradesFile(root)),
      ...(verifier ? { verifier } : {}),
    }).load();
  } catch (error) {
    lock?.release();
    throw error;
  }

  let gossipError = null,
    syncing = null,
    pending = 0,
    boundPort = null,
    timer = null;

  function note(label, error) {
    try {
      log(`[lathen-node ${role}] ${label}: ${detail(error)}`);
    } catch {}
  }
  /** What a client (or /state) may be told about an error. */
  function publicError(error, label) {
    if (error instanceof HttpError)
      return { status: error.status, message: error.message };
    if (error instanceof LedgerError)
      return { status: 400, message: error.message };
    if (isVerifierFailure(error)) {
      note(`${label}: verifier`, error);
      return { status: 400, message: "Proof verification failed" };
    }
    note(label, error);
    return { status: 400, message: "Request rejected" };
  }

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
   * Follower catch-up in bounded pages. Each request overlaps the known tip by
   * one block: the block commitment binds its parent, so an equal tip means an
   * equal history, and a peer that is shorter than or different from what this
   * follower already holds is a history conflict exactly as before. A peer
   * that ignores the paging parameters answers with its whole chain, which is
   * handled the same way. Every new block still goes through ledger.apply().
   */
  function catchUp() {
    // A call made while a catch-up is running joins it instead of starting a
    // second one (there is never more than one in flight, as before).
    if (syncing) return syncing;
    const peerUrl = peer();
    if (!follower || !peerUrl) return Promise.resolve();
    return (syncing = runCatchUp(peerUrl));
  }
  async function runCatchUp(peerUrl) {
    try {
      for (let round = 0; ; round++) {
        if (round >= limits.maxSyncRounds)
          throw Error("Catch-up did not finish within the round limit");
        const known = ledger.blocks.length,
          from = Math.max(known, 1),
          response = await fetchImpl(
            `${peerUrl}/blocks?from=${from}&limit=${limits.syncBatch + 1}`,
            { signal: AbortSignal.timeout(limits.peerTimeoutMs) },
          );
        if (!response.ok) throw new HttpError(502, "Proposer unavailable");
        const blocks = await boundedJson(response);
        if (!Array.isArray(blocks))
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
        if (blocks.length && blocks[0].height > from)
          throw new HttpError(502, "Proposer unavailable");
        const applied = await ledger.exclusive(async () => {
          let count = 0,
            overlap = known === 0;
          for (const block of blocks) {
            if (block.height <= ledger.blocks.length) {
              if (
                block.commitment !== ledger.blocks[block.height - 1].commitment
              )
                throw new HttpError(409, "Proposer history conflict");
              if (block.height === known) overlap = true;
              continue;
            }
            // The peer must have shown the block this follower already holds
            // at its tip before anything is built on top of it.
            if (!overlap) throw new HttpError(409, "Proposer history conflict");
            await ledger.apply(block);
            count++;
          }
          if (!overlap) throw new HttpError(409, "Proposer history conflict");
          return count;
        });
        if (
          applied === 0 ||
          blocks.length !== limits.syncBatch + 1 ||
          blocks[0].height !== from
        )
          break;
      }
      gossipError = null;
    } catch (error) {
      gossipError =
        error instanceof HttpError || error instanceof LedgerError
          ? error.message
          : "Catch-up from proposer failed";
      if (!(error instanceof HttpError || error instanceof LedgerError))
        note("catch-up", error);
    } finally {
      syncing = null;
    }
  }

  function reply(res, code, data, headers = {}) {
    if (res.headersSent || res.destroyed) return;
    res.writeHead(code, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...headers,
    });
    res.end(JSON.stringify(data));
  }
  /**
   * Answers and makes sure an unread request body cannot keep the connection
   * (or memory) busy: the remainder is discarded, not buffered, and the socket
   * is destroyed after a short grace period.
   */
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
        if (size > limits.maxBodyBytes)
          return finish(new HttpError(413, "Message too large"));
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
    if (!isLoopbackAddress(host))
      list.push(net.isIPv6(host) ? `[${host}]:${p}` : `${host}:${p}`);
    return list;
  };

  async function handler(req, res) {
    let label = "request";
    try {
      if (!allowedHosts().includes(req.headers.host))
        return refuse(req, res, 403, { error: "Loopback host required" });
      if (req.headers.origin)
        return refuse(req, res, 403, {
          error:
            "Direct browser submission is disabled; use the local wallet gateway",
        });
      const url = new URL(req.url, "http://localhost"),
        route = url.pathname;
      if (req.method === "GET" && route === "/state")
        return reply(res, 200, { ...ledger.state(), role, gossipError });
      if (req.method === "GET" && route === "/blocks") {
        // No paging parameters: the whole chain (unchanged). With `from`
        // and/or `limit`: blocks from height `from`, at most `limit` of them;
        // an empty list when `from` is above the tip.
        const range = parseBlockRange(url.searchParams, limits.maxBlocksPerPage);
        return reply(
          res,
          200,
          range
            ? ledger.blocks.slice(range.from - 1, range.from - 1 + range.limit)
            : ledger.blocks,
          { "X-Lathen-Height": String(ledger.blocks.length) },
        );
      }
      if (req.method === "GET" && route === "/upgrades")
        return reply(res, 200, ledger.upgrades);
      if (req.method === "GET" && route === "/trades")
        // A synchronous snapshot of committed state; it does not wait behind
        // a verification in progress. The body stays a bare list; the header
        // carries the fact that entries are self-reported (see GET /tape).
        return reply(res, 200, await ledger.publicTrades(), {
          "X-Lathen-Tape": "unauthenticated-self-reported",
        });
      if (req.method === "GET" && route === "/tape") {
        // The same entries as /trades, labelled and paged by block height.
        // Always bounded: without parameters it is the first page.
        const range = parseBlockRange(
            url.searchParams,
            limits.maxTradesPerPage,
          ) ?? { from: 1, limit: limits.maxTradesPerPage },
          all = (await ledger.publicTrades()).filter(
            (t) => t.height >= range.from,
          ),
          trades = all.slice(0, range.limit);
        return reply(res, 200, {
          authenticated: false,
          notice: TAPE_NOTICE,
          height: ledger.blocks.length,
          tipTime: ledger.tipTime(),
          more: trades.length < all.length,
          trades,
        });
      }
      if (req.method === "GET" && route === "/protocol")
        return reply(res, 200, ledger.protocol());
      if (req.method === "GET" && route.startsWith("/transactions/")) {
        // Public lookup of a v3 transaction id (a hash of public journals).
        const id = route.slice("/transactions/".length);
        if (!/^[0-9a-f]{64}$/.test(id))
          throw new HttpError(400, "Invalid transaction id");
        const height = ledger.transactions.get(id);
        if (height === undefined)
          return reply(res, 404, { error: "Unknown transaction" });
        const block = ledger.blocks[height - 1];
        return reply(res, 200, {
          id,
          height,
          time: block.time,
          commitment: block.commitment,
          proofs: block.transaction.proofs.length,
        });
      }
      if (
        req.method !== "POST" ||
        !["/transactions", "/blocks"].includes(route)
      )
        return refuse(req, res, 404, { error: "Not found" });
      label = `POST ${route}`;
      if (!req.headers["content-type"]?.startsWith("application/json"))
        return refuse(req, res, 415, { error: "JSON required" });
      // Everything that can be decided without the body is decided first.
      if (route === "/transactions" && follower)
        return refuse(req, res, 400, {
          error: "Submit transactions to the proposer",
        });
      if (Number(req.headers["content-length"]) > limits.maxBodyBytes)
        return refuse(req, res, 413, { error: "Message too large" });
      if (pending >= limits.maxPending)
        return refuse(
          req,
          res,
          429,
          { error: "Node busy; retry later" },
          { "Retry-After": "1" },
        );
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
        // Cheap refusals (shape, sizes, on-chain replay, journal pre-decode)
        // before the request waits in the queue or reaches the verifier.
        if (route === "/transactions")
          ledger.prevalidate(input, { admission: true });
        result = await ledger.exclusive(async () => {
          if (route === "/blocks") {
            // A pushed block is a freshly proposed one: a timed block must
            // also be recent by this node's clock (catch-up does not apply
            // that bound, history is allowed to be old).
            await ledger.apply(input, true, { live: true });
            return {
              height: ledger.blocks.length,
              commitment: input.commitment,
            };
          }
          const block = await ledger.propose(input);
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
            gossipError =
              e instanceof HttpError ? e.message : "Follower unreachable";
          }
          return {
            height: block.height,
            commitment: block.commitment,
            replicated: gossipError === null,
            // v3 blocks only: transaction id (journals) and block time (ms).
            ...(ledger.transactionIds.has(block.height)
              ? {
                  id: ledger.transactionIds.get(block.height),
                  time: block.time,
                }
              : {}),
          };
        });
      } finally {
        pending--;
      }
      reply(res, 200, result);
    } catch (error) {
      const { status, message } = publicError(error, label);
      refuse(req, res, status, { error: message });
    }
  }

  const server = http.createServer(handler);
  server.headersTimeout = limits.headersTimeoutMs;
  server.requestTimeout = limits.bodyTimeoutMs + limits.headersTimeoutMs;
  server.maxConnections = limits.maxConnections;

  return {
    role,
    stateDir: root,
    ledger,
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
    close() {
      clearInterval(timer);
      return new Promise((resolve) => {
        if (!server.listening) return resolve();
        server.close(() => resolve());
        server.closeAllConnections();
      }).then(async () => {
        if (!lock) return;
        // A verification or append that is already running must finish
        // before the directory is declared free. close() does not wait for
        // it indefinitely; the lock is simply released later (or, if the
        // process ends first, by the exit hook / stale-lock detection).
        const drained = ledger
          .serial(() => {})
          .catch(() => {})
          .then(() => lock.release());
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
