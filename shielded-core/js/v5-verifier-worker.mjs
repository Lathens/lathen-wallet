// Worker thread of js/v5-verifier.mjs: runs the shipped v5 WebAssembly module's verify(journal,
// proof) off the main thread, so a burst of proof checks (about 20-40 ms each) never blocks the
// node's event loop (consensus timers, P2P, HTTP). It loads the SAME module file as the main
// thread and refuses to serve unless its info() names the circuit id and parameter set the
// main thread was started with (workerData.circuitId / parameterSetId).
//
// in:  { id, journal: Uint8Array(668), proof: Uint8Array }
// out: { ready: true } once, then { id, ok: boolean, reason? } per request;
//      { fatal: message } when the module cannot be used (the main thread fails closed).
import { parentPort, workerData } from "node:worker_threads";
import { pathToFileURL } from "node:url";

const { modulePath, circuitId, parameterSetId } = workerData;
let api;
try {
  const mod = await import(pathToFileURL(modulePath).href);
  api = mod?.verify ? mod : mod?.default?.verify ? mod.default : mod;
  if (typeof api.init === "function") await api.init();
  let info = await api.info();
  if (typeof info === "string") info = JSON.parse(info);
  if (info?.circuitId !== circuitId || (info?.parameterSetId ?? info?.parameterSet) !== parameterSetId)
    throw Error(`the worker's module reports circuit ${info?.circuitId} / ${info?.parameterSetId ?? info?.parameterSet}`);
  if (typeof api.verify !== "function") throw Error("the module does not export verify()");
} catch (error) {
  parentPort.postMessage({ fatal: String(error?.message ?? error).slice(0, 300) });
  process.exit(1);
}
parentPort.on("message", async ({ id, journal, proof }) => {
  let ok = false,
    reason;
  try {
    if (typeof api.verifyDetailed === "function") {
      const r = await api.verifyDetailed(journal, proof);
      ok = r?.ok === true;
      reason = ok ? undefined : String(r?.reason ?? "proof");
    } else {
      ok = (await api.verify(journal, proof)) === true;
      reason = ok ? undefined : "proof";
    }
  } catch (error) {
    ok = false;
    reason = `verifier error: ${String(error?.message ?? error).slice(0, 200)}`;
  }
  parentPort.postMessage({ id, ok, ...(reason ? { reason } : {}) });
});
parentPort.postMessage({ ready: true });
