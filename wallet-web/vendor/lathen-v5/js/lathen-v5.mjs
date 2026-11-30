// Statement v5 prover and verifier (WebAssembly) — JavaScript API.
//
// Statement v5: prover and verifier.
//
// Works in Node 22 and in browsers (main thread or a module Web Worker). Single-threaded wasm:
// no special headers, no SharedArrayBuffer. Proving takes on the order of 0.1 s; call it from a
// Worker in a browser so the page stays responsive.
//
//   import { load } from "./lathen-v5.mjs";
//   const v5 = await load();                      // or load(urlOrBytes) / load({ glue, wasm })
//   const { journal, proof } = v5.prove(witnessBytes);
//   const r = v5.verify(journal, proof);          // { ok: true } | { ok: false, reason }
//   const s = v5.validateStatement(journal);      // public-only rules, no proof
//
// RULE FOR EVERY CONSUMER (nodes, indexer, wallets): accept a transaction only through
// verify(journal, proof). It runs the statement validation and then the proof check. There is
// deliberately no API that checks a proof without validating its journal.

const DEFAULT_GLUE = new URL("../pkg/lathen_stark_v5.js", import.meta.url);
const DEFAULT_WASM = new URL("../pkg/lathen_stark_v5_bg.wasm", import.meta.url);

const isNode = typeof process !== "undefined" && process.versions != null && process.versions.node != null;

async function wasmBytes(source) {
  if (source instanceof Uint8Array || source instanceof ArrayBuffer) return source;
  const url = source instanceof URL ? source : new URL(source, import.meta.url);
  if (isNode && url.protocol === "file:") {
    const { readFile } = await import("node:fs/promises");
    return readFile(url);
  }
  const res = await fetch(url);
  if (!res.ok) throw new Error(`cannot fetch ${url}: ${res.status}`);
  return res.arrayBuffer();
}

function bytes(x, what, len) {
  if (!(x instanceof Uint8Array)) throw new TypeError(`${what} must be a Uint8Array`);
  if (len !== undefined && x.length !== len) throw new RangeError(`${what} must be ${len} bytes`);
  return x;
}
function u64(x, what) {
  const v = typeof x === "string" && /^(0|[1-9][0-9]{0,19})$/.test(x) ? BigInt(x) : x;
  if (typeof v !== "bigint" || v < 0n || v > 0x7fffffffffffffffn) throw new RangeError(`${what}: amount range`);
  return v;
}

export const JOURNAL_BYTES = 668;
export const WITNESS_BYTES = 3584;
/** FORMAT.md section 11: nodes refuse a longer proof before verifying. */
export const MAX_PROOF_BYTES = 262144;

/**
 * Loads and instantiates the module. `source` may be the wasm bytes, a URL of the .wasm file, or
 * `{ glue, wasm }` to load another build (the tests use this for the seeded test build).
 */
export async function load(source) {
  let glueUrl = DEFAULT_GLUE;
  let wasmSource = DEFAULT_WASM;
  if (source && typeof source === "object" && !(source instanceof Uint8Array) && !(source instanceof ArrayBuffer) && !(source instanceof URL)) {
    if (source.glue) glueUrl = source.glue;
    if (source.wasm) wasmSource = source.wasm;
  } else if (source) {
    wasmSource = source;
  }
  const w = await import(glueUrl.href ?? glueUrl);
  const module = await WebAssembly.compile(await wasmBytes(wasmSource));
  w.initSync({ module });
  let traps = 0;

  // A wasm trap (a Rust panic) is reported as a refusal; it is counted so that an operator can
  // see it. None is known: the native test suite feeds malformed proofs to the same code.
  const guarded = (fn, onTrap) => {
    try {
      return fn();
    } catch (e) {
      if (e instanceof WebAssembly.RuntimeError) {
        traps += 1;
        return onTrap(e);
      }
      throw e;
    }
  };

  const infoObject = Object.freeze({
    circuitId: w.circuit_id(),
    parameterSetId: w.parameter_set(),
    statementVersion: 5,
    maxProofBytes: MAX_PROOF_BYTES,
    library: w.library(),
    version: w.version(),
  });
  const api = {
    /** Hex circuit identifier this build proves and verifies (genesis pins it). */
    circuitId: infoObject.circuitId,
    parameterSet: infoObject.parameterSetId,
    library: infoObject.library,
    version: infoObject.version,
    /** The one authoritative info shape (FORMAT.md section 12). */
    info: () => ({ ...infoObject }),
    get traps() {
      return traps;
    },
    memoryBytes: () => w.wasm_memory_bytes(),

    /**
     * Pre-checks the witness (throws Error(reason) with the name of the first failing rule) and
     * proves. Masking randomness comes from the platform CSPRNG inside the module.
     */
    prove(witness) {
      const out = w.prove(bytes(witness, "witness"));
      return { journal: out.slice(0, JOURNAL_BYTES), proof: out.slice(JOURNAL_BYTES) };
    },

    /** Statement validation, then the proof. { ok: true } or { ok: false, reason }. */
    verify(journal, proof) {
      bytes(journal, "journal");
      bytes(proof, "proof");
      if (proof.length > MAX_PROOF_BYTES) return { ok: false, reason: "proof too large" };
      return guarded(
        () => {
          const reason = w.verify(journal, proof);
          return reason === "" ? { ok: true } : { ok: false, reason };
        },
        () => ({ ok: false, reason: "invalid proof: verifier trapped" }),
      );
    },

    /** The public-only rules alone (cheap admission pre-check; NOT a proof check). */
    validateStatement(journal) {
      const reason = w.validate_statement(bytes(journal, "journal"));
      return reason === "" ? { ok: true } : { ok: false, reason };
    },

    /** The native witness pre-check alone. */
    checkWitness(witness) {
      const reason = w.check_witness(bytes(witness, "witness"));
      return reason === "" ? { ok: true } : { ok: false, reason };
    },

    // ---- hash helpers: 32-byte digests in and out; throw on a non-canonical digest ----
    owner: (ask, nk) => w.owner(bytes(ask, "ask", 32), bytes(nk, "nk", 32)),
    binding: (chain, owner, salt) => w.binding(bytes(chain, "chain", 32), bytes(owner, "owner", 32), bytes(salt, "salt", 32)),
    /** Note commitment; also the ledger-created leaf and the genesis leaf. amount: bigint or decimal string. */
    leaf: (binding, asset, amount) => w.leaf(bytes(binding, "binding", 32), bytes(asset, "asset", 32), u64(amount, "amount")),
    nullifier: (nk, leaf, chain) => w.nullifier(bytes(nk, "nk", 32), bytes(leaf, "leaf", 32), bytes(chain, "chain", 32)),
    node: (left, right) => w.node(bytes(left, "left", 32), bytes(right, "right", 32)),
    plainAssetId: (chain, secret) => w.plain_asset_id(bytes(chain, "chain", 32), bytes(secret, "issuance secret", 32)),
    cap: (salt, asset, supply) => w.cap(bytes(salt, "issuance salt", 32), bytes(asset, "asset", 32), u64(supply, "supply")),
    byteHash: (tag, data) => w.byte_hash(tag, bytes(data, "data")),
    /** The 33 empty-subtree values EMPTY[0..32]. */
    emptySubtrees() {
      const all = w.empty_subtrees();
      return Array.from({ length: 33 }, (_, i) => all.slice(32 * i, 32 * i + 32));
    },
    /** Batched tree nodes: `pairs` = n × 64 bytes (left ‖ right) → n × 32 bytes. */
    nodesBatch: (pairs) => {
      bytes(pairs, "pairs");
      if (pairs.length % 64 !== 0) throw new RangeError("pairs are 64 bytes each");
      return w.nodes_batch(pairs);
    },
    /** The 33 values on the path from `leaf` (level 0) to the root (level 32) for an append/update. */
    merklePathNodes(leaf, index, path) {
      if (!Array.isArray(path) || path.length !== 32) throw new RangeError("a path has 32 siblings");
      const flat = new Uint8Array(1024);
      path.forEach((p, i) => flat.set(bytes(p, "sibling", 32), 32 * i));
      const all = w.merkle_path_nodes(bytes(leaf, "leaf", 32), index, flat);
      return Array.from({ length: 33 }, (_, i) => all.slice(32 * i, 32 * i + 32));
    },
    merkleRoot(leaf, index, path) {
      if (!Array.isArray(path) || path.length !== 32) throw new RangeError("a path has 32 siblings");
      const flat = new Uint8Array(1024);
      path.forEach((p, i) => flat.set(bytes(p, "sibling", 32), 32 * i));
      return w.merkle_root(bytes(leaf, "leaf", 32), index, flat);
    },
    exchangeBinding(t) {
      const two = (a) => {
        const o = new Uint8Array(64);
        o.set(bytes(a[0], "output", 32), 0);
        o.set(bytes(a[1], "output", 32), 32);
        return o;
      };
      return w.exchange_binding(
        bytes(t.chain, "chain", 32), bytes(t.domain, "domain", 32), t.kind, u64(t.expires, "expires"),
        bytes(t.assetA, "assetA", 32), u64(t.amountA, "amountA"), bytes(t.assetB, "assetB", 32), u64(t.amountB, "amountB"),
        bytes(t.nonce, "nonce", 32), two(t.outputsRole0), two(t.outputsRole1),
      );
    },
  };
  // present only in the test build
  if (typeof w.prove_with_seed_test_only === "function") {
    api.proveWithSeedTestOnly = (witness, seed) => {
      const out = w.prove_with_seed_test_only(bytes(witness, "witness"), bytes(seed, "seed", 64));
      return { journal: out.slice(0, JOURNAL_BYTES), proof: out.slice(JOURNAL_BYTES) };
    };
    api.traceDigestTestOnly = (witness) => w.trace_digest_test_only(bytes(witness, "witness"));
  }
  return api;
}

// ---------------------------------------------------------------- module-level API
// For consumers that import this file as "the verifier module" (shielded-core/js/v5-verifier.mjs):
//   await init();  info() -> { circuitId, parameterSetId, statementVersion, maxProofBytes, library, version }
//   verify(journal, proof) -> boolean (statement validation, then the proof)
//   verifyDetailed(journal, proof) -> { ok, reason? }
//   validateStatement(journal) -> { ok: true } | { ok: false, reason }   (reason order: FORMAT.md 8.1)
let singleton = null;
const need = () => {
  if (!singleton) throw new Error("lathen-v5: call init() first");
  return singleton;
};
/** Loads the default build (or `source`, as for load()). Idempotent. */
export async function init(source) {
  if (!singleton) singleton = await load(source);
  return singleton;
}
export const info = () => need().info();
export const verify = (journal, proof) => need().verify(journal, proof).ok === true;
export const verifyDetailed = (journal, proof) => need().verify(journal, proof);
export const validateStatement = (journal) => need().validateStatement(journal);
export const prove = (witness) => need().prove(witness);
export const api = () => need();
