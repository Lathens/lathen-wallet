// Production wiring of the statement-v5 verifier: a thin adapter around the WebAssembly
// prover/verifier module shipped by the v5 proof work (staging/v5, FORMAT.md 8, 8.1, 11, 12).
// No native binary, no WSL: the module runs inside Node.
//
// The module (an ES module, e.g. staging/v5/js/lathen-v5.mjs, at an operator-configured
// ABSOLUTE path) must export:
//   info()                       -> { circuitId: 64 hex, parameterSetId | parameterSet: string,
//                                     maxProofBytes?: 262144, ... } (an object or its JSON text)
//   verify(journal, proof)       -> true | false   (Uint8Array(668), Uint8Array proof "LPV5"...)
//                                   runs the public-only statement rules itself, then the STARK
//   validateStatement(journal)   -> { ok: true } | { ok: false, reason } (FORMAT.md 8.1 order);
//                                   true / undefined / false / a reason string / a throw are
//                                   understood as well
//   init()                       optional; awaited once before anything else
//   verifyDetailed(j, p)         optional; { ok, reason } (used for diagnostics only)
//   api()                        optional; the full object (the tree helpers merklePathNodes /
//                                   nodesBatch are then installed for the v5 note tree)
//
// Fails closed, before a node opens its ledger: no path configured, a module that cannot be
// loaded or lacks a function, info() naming another circuit identifier or parameter set than
// the genesis pins, or a proof limit other than FORMAT.md 11's 262,144 bytes. Per proof:
//   1. the journal and proof encodings, the proof size limit (BEFORE anything is verified:
//      `proof too large`) and the "LPV5" magic;
//   2. the statement rules twice - js/v5-codec.mjs validateStatement and the module's - which
//      must agree on the verdict AND on the reason; any disagreement is a VERIFIER FAILURE
//      (thrown), never an acceptance;
//   3. only `verify(...) === true` (the boolean) is a success.
// Step 3 runs in a worker thread by default (js/v5-verifier-worker.mjs, LATHEN_PROOF_V5_WORKERS,
// default 1; 0 = this thread) so that verification never blocks consensus. At most `maxQueue`
// proofs wait at a time; beyond that the call is refused with a busy verifier failure.
//
// The returned function has the LedgerV4 verifier call shape for v5:
//   ("verify", { proof: base64, journal: hex668 }, { version: 5, circuitId, parameterSetId })
//     -> { verified: boolean, circuitId, journal, reason? }
//   ("info") -> the module's info
// and carries .close() (stops the worker) and .stats().
import path from "node:path";
import { pathToFileURL } from "node:url";
import { validateStatement, hexToBytes, base64ToBytes, JOURNAL_BYTES, PROOF_MAGIC, MAX_PROOF_BYTES, MAX_PROOF_CHARS } from "./v5-codec.mjs";
import { installTreeAcceleratorV5 } from "./v5-tree.mjs";

export const V5_MODULE_ENV = "LATHEN_PROOF_V5_MODULE";
export const V5_WORKERS_ENV = "LATHEN_PROOF_V5_WORKERS";
/** FORMAT.md section 11: a node refuses a longer proof before verifying it. */
export const MAX_PROOF_BYTES_V5 = MAX_PROOF_BYTES;
/** The longest base64 text of a proof within the limit. */
export const MAX_PROOF_CHARS_V5 = MAX_PROOF_CHARS;
const HEX32 = /^[0-9a-f]{64}$/;

export class V5VerifierError extends Error {
  constructor(message, extra = {}) {
    super(message);
    this.name = "V5VerifierError";
    Object.assign(this, extra);
  }
}
const refuse = (message) => {
  throw new V5VerifierError(`Refusing to start a statement v5 node: ${message}`);
};

/** The module's own statement-rule verdict: { valid, reason | null }; anything unclear is invalid. */
async function moduleStatementVerdict(api, journal) {
  let out;
  try {
    out = await api.validateStatement(journal);
  } catch (error) {
    return { valid: false, reason: typeof error?.message === "string" ? error.message : null };
  }
  if (out === undefined || out === null || out === true) return { valid: true, reason: null };
  if (typeof out === "object") return out.ok === true ? { valid: true, reason: null } : { valid: false, reason: typeof out.reason === "string" ? out.reason : null };
  if (typeof out === "string") return { valid: false, reason: out };
  return { valid: false, reason: null };
}

function parseInfo(raw) {
  let info = raw;
  if (typeof info === "string") {
    try {
      info = JSON.parse(info);
    } catch {
      info = null;
    }
  }
  if (!info || typeof info !== "object") return null;
  const parameterSetId = info.parameterSetId ?? info.parameterSet;
  if (typeof info.circuitId !== "string" || !HEX32.test(info.circuitId) || typeof parameterSetId !== "string") return null;
  return { ...info, circuitId: info.circuitId, parameterSetId };
}

/** Proof checks in worker threads, with a bounded queue. Fails closed on any worker fault. */
function workerPool({ modulePath, info, workers, maxQueue }) {
  let WorkerClass = null;
  const slots = [],
    waiting = new Map();
  let next = 1,
    queued = 0,
    closed = false;
  const failAll = (slot, message) => {
    for (const [id, job] of slot.jobs) {
      job.reject(new V5VerifierError(`v5 verifier worker failed (${message}); the proof was not accepted`));
      slot.jobs.delete(id);
      queued--;
    }
  };
  async function spawn(slot) {
    WorkerClass ??= (await import("node:worker_threads")).Worker;
    const worker = new WorkerClass(new URL("./v5-verifier-worker.mjs", import.meta.url), {
      workerData: { modulePath, circuitId: info.circuitId, parameterSetId: info.parameterSetId },
    });
    slot.ready = new Promise((resolve, reject) => {
      worker.on("message", (m) => {
        if (m?.ready) {
          if (slot.jobs.size === 0) worker.unref();
          return resolve(worker);
        }
        if (m?.fatal) return reject(new V5VerifierError(`v5 verifier worker refused to start: ${m.fatal}`));
        const job = slot.jobs.get(m?.id);
        if (!job) return;
        slot.jobs.delete(m.id);
        queued--;
        if (slot.jobs.size === 0) worker.unref();
        job.resolve(m);
      });
      worker.on("error", (error) => {
        reject(error);
        failAll(slot, String(error?.message ?? error).slice(0, 200));
      });
      worker.on("exit", (code) => {
        reject(new V5VerifierError(`v5 verifier worker exited (${code})`));
        failAll(slot, `exit ${code}`);
        if (slot.worker === worker) slot.worker = null;
      });
    });
    slot.worker = worker;
    return slot.ready;
  }
  for (let i = 0; i < workers; i++) slots.push({ worker: null, ready: null, jobs: new Map() });
  return {
    async verify(journal, proof) {
      if (closed) throw new V5VerifierError("v5 verifier is closed");
      if (queued >= maxQueue) throw new V5VerifierError(`v5 verifier queue full (${maxQueue} proofs waiting); retry later`, { busy: true });
      const slot = slots.reduce((a, b) => (b.jobs.size < a.jobs.size ? b : a));
      queued++;
      const id = next++;
      const result = new Promise((resolve, reject) => slot.jobs.set(id, { resolve, reject }));
      try {
        const worker = slot.worker ? await slot.ready : await spawn(slot);
        worker.ref();
        worker.postMessage({ id, journal, proof });
      } catch (error) {
        if (slot.jobs.delete(id)) queued--;
        slot.worker = null;
        throw error instanceof V5VerifierError ? error : new V5VerifierError(`v5 verifier worker unavailable (${String(error?.message ?? error).slice(0, 200)})`);
      }
      return result;
    },
    async warm() {
      await Promise.all(slots.map((s) => (s.worker ? s.ready : spawn(s))));
    },
    stats: () => ({ mode: "worker", workers, queued, maxQueue }),
    async close() {
      closed = true;
      await Promise.all(slots.map((s) => s.worker?.terminate()));
    },
  };
}

/**
 * Loads the module and returns the verifier function for `genesis` (a validated v5 genesis).
 * @param options.modulePath   absolute path of the module; default process env LATHEN_PROOF_V5_MODULE
 * @param options.workers      worker threads for verify() (default env LATHEN_PROOF_V5_WORKERS or 1;
 *                             0 = verify on the calling thread). A test `importModule` forces 0.
 * @param options.maxQueue     proofs that may wait for a worker at once (default 256)
 * @param options.importModule TEST hook: (url) => module namespace
 */
export async function loadVerifierV5(genesis, { modulePath, env = process.env, importModule, workers, maxQueue = 256 } = {}) {
  if (genesis?.version !== 5 || !HEX32.test(genesis?.circuitId ?? "") || typeof genesis?.parameterSetId !== "string")
    refuse("the genesis does not pin a v5 circuit identifier and parameter set");
  modulePath ??= env?.[V5_MODULE_ENV];
  if (typeof modulePath !== "string" || !modulePath || !path.isAbsolute(modulePath))
    refuse(`no verifier module is configured (set ${V5_MODULE_ENV} to the absolute path of the shipped v5 wasm module); without it every proof would be refused`);
  if (importModule) workers = 0;
  workers ??= env?.[V5_WORKERS_ENV] !== undefined && env[V5_WORKERS_ENV] !== "" ? Number(env[V5_WORKERS_ENV]) : 1;
  if (!Number.isSafeInteger(workers) || workers < 0 || workers > 16) refuse(`${V5_WORKERS_ENV} expects 0..16`);
  if (!Number.isSafeInteger(maxQueue) || maxQueue < 1) refuse("maxQueue must be a positive integer");
  let mod;
  try {
    mod = await (importModule ?? ((url) => import(url)))(pathToFileURL(modulePath).href);
  } catch (error) {
    refuse(`the verifier module cannot be loaded (${String(error?.message ?? error).slice(0, 200)})`);
  }
  const api = mod?.verify ? mod : mod?.default?.verify ? mod.default : mod;
  if (typeof api?.init === "function") {
    try {
      await api.init();
    } catch (error) {
      refuse(`the verifier module failed to initialise (${String(error?.message ?? error).slice(0, 200)})`);
    }
  }
  for (const name of ["info", "verify", "validateStatement"])
    if (typeof api?.[name] !== "function") refuse(`the verifier module does not export ${name}()`);
  let info;
  try {
    info = parseInfo(await api.info());
  } catch {
    info = null;
  }
  if (!info) refuse("the verifier module's info() does not report a circuit identifier and parameter set");
  if (info.circuitId !== genesis.circuitId)
    refuse(`the verifier module is for circuit ${info.circuitId}, the genesis pins ${genesis.circuitId}`);
  if (info.parameterSetId !== genesis.parameterSetId)
    refuse(`the verifier module uses parameter set ${info.parameterSetId}, the genesis pins ${genesis.parameterSetId}`);
  if (info.maxProofBytes !== undefined && info.maxProofBytes !== MAX_PROOF_BYTES_V5)
    refuse(`the verifier module's proof limit is ${info.maxProofBytes} bytes, FORMAT.md 11 fixes ${MAX_PROOF_BYTES_V5}`);

  // The module's batched tree hashing for this process's v5 note trees (checked against pure JS
  // first; a module that computes a different tree is refused outright).
  let tree = false;
  if (typeof api.api === "function") {
    try {
      tree = installTreeAcceleratorV5(api.api(), { label: "v5 verifier module" });
    } catch (error) {
      refuse(String(error?.message ?? error));
    }
  }

  const pool = workers > 0 ? workerPool({ modulePath, info, workers, maxQueue }) : null;
  if (pool) {
    try {
      await pool.warm();
    } catch (error) {
      await pool.close();
      refuse(String(error?.message ?? error));
    }
  }
  let inline = 0;
  const verifyProof = pool
    ? (journal, proof) => pool.verify(journal, proof)
    : async (journal, proof) => {
        if (inline >= maxQueue) throw new V5VerifierError(`v5 verifier queue full (${maxQueue} proofs waiting); retry later`, { busy: true });
        inline++;
        try {
          const ok = (await api.verify(journal, proof)) === true;
          return { ok, ...(ok ? {} : { reason: "proof" }) };
        } finally {
          inline--;
        }
      };

  async function verifierV5(command, input, options) {
    if (command === "info") return { ...info };
    if (command !== "verify") throw new V5VerifierError("Unknown verifier command");
    if (options?.version !== 5 || options.circuitId !== info.circuitId || (options.parameterSetId !== undefined && options.parameterSetId !== info.parameterSetId))
      throw new V5VerifierError("Verifier asked for another circuit or parameter set");
    const journalHex = input?.journal;
    if (typeof journalHex !== "string" || journalHex.length !== 2 * JOURNAL_BYTES) return { verified: false, reason: "journal shape" };
    if (typeof input?.proof !== "string" || input.proof.length > MAX_PROOF_CHARS_V5) return { verified: false, reason: "proof too large" };
    let journal, proof;
    try {
      journal = hexToBytes(journalHex, "journal");
      proof = base64ToBytes(input.proof, "proof");
    } catch {
      return { verified: false, reason: "encoding" };
    }
    if (proof.length > MAX_PROOF_BYTES_V5) return { verified: false, reason: "proof too large" };
    if (proof.length < 4 || String.fromCharCode(...proof.subarray(0, 4)) !== PROOF_MAGIC) return { verified: false, reason: "proof wire domain" };
    let jsValid = true,
      reason = null;
    try {
      validateStatement(journal);
    } catch (error) {
      jsValid = false;
      reason = error.message;
    }
    // Cross-check of the two statement-rule implementations (fail closed on disagreement).
    const mine = await moduleStatementVerdict(api, journal);
    if (jsValid !== mine.valid || (!jsValid && mine.reason !== null && mine.reason !== reason))
      throw new V5VerifierError(
        `Statement validation differs between js/v5-codec.mjs (${jsValid ? "valid" : reason}) and the verifier module (${mine.valid ? "valid" : mine.reason ?? "invalid"})`,
      );
    if (!jsValid) return { verified: false, reason };
    const verdict = await verifyProof(journal, proof);
    return verdict.ok === true
      ? { verified: true, circuitId: info.circuitId, journal: journalHex }
      : { verified: false, circuitId: info.circuitId, reason: verdict.reason ?? "proof" };
  }
  verifierV5.close = async () => pool?.close();
  verifierV5.stats = () => ({ ...(pool ? pool.stats() : { mode: "inline", queued: inline, maxQueue }), treeAccelerator: tree });
  return verifierV5;
}
