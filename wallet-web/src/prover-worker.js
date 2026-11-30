// Dedicated proving worker, started by the key worker. It receives witness bytes and returns
// { proof, journal }. Which engine runs is the operator's choice (config/operator.json "prover"):
//   module       URL (same origin) of the v5 wasm module's JS wrapper: prove / verify / info.
//                Loaded once; its integrity is covered by release.json like every served file.
//   testOnlyStub true: until the wasm module ships, the TEST-ONLY stub of the wallet core
//                (labelled; its "proofs" are hashes anyone can forge and only a node running
//                the test verifier accepts them).
import { TEST_ONLY_STUB_PROVER } from "../lib/js/wallet-core/prover.mjs";

let engine = null;
let resolveReady;
const ready = new Promise((resolve) => (resolveReady = resolve));

self.onmessage = async (e) => {
  const m = e.data;
  if (m?.init) {
    try {
      if (m.init.module) {
        const mod = await import(new URL(m.init.module, self.location.origin + "/").href);
        engine = mod.default ?? mod;
        await engine.init?.();
      } else if (m.init.testOnlyStub) engine = TEST_ONLY_STUB_PROVER;
    } catch {
      engine = null;
    }
    const info = engine ? { ...(engine.info?.() ?? {}), available: true } : { available: false, real: false };
    postMessage({ info });
    resolveReady();
    return;
  }
  await ready;
  try {
    if (!engine) throw Error("Proving is not available in this wallet release yet");
    let result;
    if (m.op === "prove") {
      // The module's native witness pre-check names the first failing rule.
      const pre = engine.api?.().checkWitness?.(m.args.witness);
      if (pre && pre.ok === false) throw Error(`The witness is refused: ${pre.reason}`);
      result = await engine.prove(m.args.witness);
    }
    else if (m.op === "verify") result = await engine.verify(m.args.journal, m.args.proof);
    else throw Error("Unknown prover call");
    postMessage({ re: m.id, ok: true, result });
  } catch (error) {
    postMessage({ re: m.id, ok: false, error: String(error?.message ?? error).slice(0, 300) });
  }
};
