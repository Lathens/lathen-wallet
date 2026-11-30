// HTTP access to a node, built on an injected fetch. Bounded: every call has a timeout and a
// response size limit; no cookie or credential is ever sent; no referrer.
export const DEFAULT_LIMITS = Object.freeze({ timeoutMs: 15000, maxBytes: 8 * 1024 * 1024, maxBlocksBytes: 64 * 1024 * 1024 });

export function makeHttp(fetchImpl = (...a) => globalThis.fetch(...a), limits = {}) {
  const L = { ...DEFAULT_LIMITS, ...limits };
  async function call(url, init, { maxBytes = L.maxBytes, timeoutMs = L.timeoutMs } = {}) {
    const controller = new AbortController(),
      timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(url, { ...init, credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer", redirect: "error", signal: controller.signal });
      const text = await res.text();
      if (text.length > maxBytes) throw Error("The node's answer is too large");
      let data = null;
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        data = null;
      }
      return { status: res.status, ok: res.ok, data };
    } catch (error) {
      if (error?.name === "AbortError") throw Error("The node did not answer in time");
      throw Error(error?.message?.startsWith("The node") ? error.message : "The node could not be reached");
    } finally {
      clearTimeout(timer);
    }
  }
  return {
    get: (url, opts) => call(url, { method: "GET" }, opts),
    post: (url, body, opts) => call(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }, opts),
    limits: L,
  };
}
/** Printable, bounded text from a node (never trusted as markup). */
export const printable = (v) => String(v ?? "").replace(/[\u0000-\u001f\u007f]+/g, " ").slice(0, 300);
