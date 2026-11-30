// Page side of the wallet: starts the key worker, answers its storage requests from IndexedDB
// (through whichever IndexedDB factory the page holds: its own, or the one the Storage Access
// API returned), and offers a promise API. Pages never see a key; they see public views.
const DB = "lathen-wallet", STORE = "kv";

export function openDb(factory = globalThis.indexedDB) {
  return new Promise((resolve, reject) => {
    const req = factory.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? Error("Browser storage is unavailable"));
  });
}
export function kv(db) {
  const run = (mode, fn) =>
    new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, mode),
        r = fn(tx.objectStore(STORE));
      tx.oncomplete = () => resolve(r?.result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error ?? Error("Storage write aborted"));
    });
  return {
    get: (k) => run("readonly", (s) => s.get(k)),
    put: (k, v) => run("readwrite", (s) => s.put(v, k)).then(() => undefined),
    del: (k) => run("readwrite", (s) => s.delete(k)).then(() => undefined),
  };
}

export async function loadConfig() {
  const res = await fetch("config/operator.json", { cache: "no-cache", credentials: "omit" });
  if (!res.ok) throw Error("This wallet has no operator configuration");
  const config = await res.json();
  let genesis = null;
  try {
    const g = await fetch(config.genesis, { cache: "no-cache", credentials: "omit" });
    if (g.ok) genesis = await g.json();
  } catch {
    genesis = null;
  }
  return { config, genesis };
}

/** Starts the key worker with storage `store` (kv()). Returns the client API. */
export function startWallet({ config, genesis, store, nodeUrl }) {
  const worker = new Worker(new URL("./key-worker.js", import.meta.url), { type: "module" });
  const calls = new Map(),
    listeners = new Set();
  let seq = 0;
  worker.onmessage = async (e) => {
    const m = e.data;
    if (m.storageReq) {
      try {
        const value = m.method === "get" ? await store.get(m.key) : m.method === "put" ? await store.put(m.key, m.value) : await store.del(m.key);
        worker.postMessage({ storageRes: m.storageReq, ok: true, value });
      } catch (error) {
        worker.postMessage({ storageRes: m.storageReq, ok: false, error: String(error?.message ?? error) });
      }
      return;
    }
    if (m.event) {
      for (const fn of listeners)
        try {
          fn(m.event, m.data);
        } catch {
          /* listener's own problem */
        }
      return;
    }
    const c = calls.get(m.re);
    if (!c) return;
    calls.delete(m.re);
    if (m.ok) c.resolve(m.result);
    else c.reject(Object.assign(Error(m.error), { category: m.category }));
  };
  const rpc = (op, args) =>
    new Promise((resolve, reject) => {
      const id = ++seq;
      calls.set(id, { resolve, reject });
      worker.postMessage({ id, op, args });
    });
  const api = {
    rpc,
    call: (method, args) => rpc("call", { method, args }),
    on: (fn) => (listeners.add(fn), () => listeners.delete(fn)),
    ready: rpc("init", { config, genesis, nodeUrl }),
    terminate: () => worker.terminate(),
  };
  // Activity keeps the wallet unlocked; inactivity locks it in the worker.
  let last = 0;
  const activity = () => {
    const t = Date.now();
    if (t - last > 15000) {
      last = t;
      rpc("touch").catch(() => {});
    }
  };
  for (const ev of ["pointerdown", "keydown"]) addEventListener(ev, activity, { passive: true });
  return api;
}
