// The ONE place the wallet meets the v5 proof system.
//
// The V5-PROOF deliverable is a WebAssembly prover + verifier with (roughly) this JS API:
//   prove(witnessBytes: Uint8Array(3584)) -> { proof: Uint8Array, journal: Uint8Array(668) }
//   verify(journal: Uint8Array, proof: Uint8Array) -> boolean   (runs the V rules itself)
//   validateStatement(journal) -> statement | throws
//   info() -> { circuitId, version, ... }
// `createProverAdapter(module)` wraps any object with that shape: it pre-checks the witness
// with the wallet's transcription of the relation (relation.mjs), insists that the returned
// journal is byte-identical to the statement inside the witness, runs the codec's statement
// validation, measures the time, and returns transport forms (base64 proof, hex journal).
//
// `TEST_ONLY_STUB_PROVER` is NOT a proof system: its "proof" is a labelled hash of the journal
// that anyone can forge. It exists so the wallet, the web app and the tests can run before the
// wasm module lands. Nothing that accepts it may hold value. A node (or the fake node of the
// tests) accepts it only when the test verifier is injected explicitly.
import { validateStatement, bytesToHex, hexToBytes, bytesToBase64, base64ToBytes, PROOF_MAGIC } from "../v5-codec.mjs";
import { checkWitness } from "./relation.mjs";
import { sha256 } from "./crypto.mjs";
import { utf8, concat, equalBytes } from "./bytes.mjs";

export const STUB_LABEL = "TEST-ONLY-STUB-NOT-A-PROOF";
const STUB_PREFIX = concat(utf8(PROOF_MAGIC), utf8(STUB_LABEL));
const stubProofFor = (journal) => concat(STUB_PREFIX, sha256(concat(utf8("Lathen/v5/test-only-stub"), journal)));

export const TEST_ONLY_STUB_PROVER = Object.freeze({
  prove(witness) {
    const { journal } = checkWitness(witness);
    return { proof: stubProofFor(journal), journal };
  },
  verify(journal, proof) {
    try {
      validateStatement(journal);
      return proof instanceof Uint8Array && equalBytes(proof, stubProofFor(journal));
    } catch {
      return false;
    }
  },
  validateStatement,
  info: () => ({ name: STUB_LABEL, real: false, circuitId: "00".repeat(32), version: 5 }),
});
export const isStubProof = (proofBase64) => {
  try {
    const p = base64ToBytes(proofBase64);
    return p.length === STUB_PREFIX.length + 32 && equalBytes(p.subarray(0, STUB_PREFIX.length), STUB_PREFIX);
  } catch {
    return false;
  }
};

/**
 * @param module  the wasm module's API (or the stub)
 * @param now     clock for the measured proof time (default performance.now / Date.now)
 */
export function createProverAdapter(module, { now = () => (globalThis.performance?.now?.() ?? Date.now()) } = {}) {
  if (!module || typeof module.prove !== "function" || typeof module.verify !== "function") throw Error("A prover module with prove() and verify() is required");
  const info = () => {
    const i = module.info?.() ?? {};
    return { ...i, real: i.real !== false && i.name !== STUB_LABEL };
  };
  return {
    info,
    /** { proof: base64, journal: hex, statement, ms, real } */
    async prove(witnessBytes) {
      const { journal: expected } = checkWitness(witnessBytes);
      // The module's native pre-check (named reasons) when it has one: the authority.
      const native = (typeof module.checkWitness === "function" ? module : typeof module.api === "function" ? module.api() : null)?.checkWitness?.(witnessBytes);
      if (native && native.ok === false) throw Object.assign(Error(`The witness is refused: ${native.reason}`), { reason: native.reason });
      const started = now(),
        out = await module.prove(witnessBytes),
        ms = Math.round(now() - started);
      const journal = out.journal instanceof Uint8Array ? out.journal : hexToBytes(out.journal),
        proof = out.proof instanceof Uint8Array ? out.proof : base64ToBytes(out.proof);
      if (!equalBytes(journal, expected)) throw Error("The prover returned a different statement than the one it was given");
      const statement = validateStatement(journal);
      return { proof: bytesToBase64(proof), journal: bytesToHex(journal), statement, ms, real: info().real };
    },
    /** Verifies a counterparty's half (exchange). Statement validation runs first. */
    async verify(journalHex, proofBase64) {
      try {
        const journal = hexToBytes(journalHex);
        validateStatement(journal);
        return (await module.verify(journal, base64ToBytes(proofBase64))) === true;
      } catch {
        return false;
      }
    },
  };
}
