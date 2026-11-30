// Bounded reads from a node (gap TM-013). A node is trusted for availability only, so every
// request the wallet makes has a wall-clock deadline that covers the whole exchange including
// the body, and a byte budget that is enforced while the body is streamed. Nothing here logs
// or returns request bodies.
export const NODE_LIMITS = Object.freeze({
  timeoutMs: 30_000, // /upgrades, /state
  blocksTimeoutMs: 120_000, // one /blocks request
  submitTimeoutMs: 240_000, // POST /transactions (the node verifies the proof first)
  maxUpgradesBytes: 1024 * 1024,
  maxStateBytes: 4 * 1024 * 1024,
  // A node that ignores the range parameters returns its whole chain in one reply. The
  // development chain holds at most 128 blocks of roughly 0.3-0.9 MiB each.
  maxBlocksBytes: 128 * 1024 * 1024,
  maxSubmitResponseBytes: 64 * 1024,
  syncBatch: 16, // blocks requested per round from a range-aware node
  maxBlocksPerResponse: 4096,
  maxSyncRounds: 1024,
});

export function resolveLimits(overrides = {}) {
  const limits = { ...NODE_LIMITS };
  for (const [key, value] of Object.entries(overrides)) {
    if (!Object.hasOwn(NODE_LIMITS, key))
      throw Error(`Unknown wallet network limit ${key}`);
    if (!Number.isSafeInteger(value) || value < 1)
      throw Error(`Wallet network limit ${key} must be a positive integer`);
    limits[key] = value;
  }
  return limits;
}

class NodeReadError extends Error {}

// Text a node sent that will be shown to the operator: bounded and stripped of control bytes.
export function printable(value, max = 300) {
  return typeof value === "string"
    ? value.replace(/[^\x20-\x7e]/g, " ").slice(0, max)
    : "";
}

// Fetches and parses JSON. Rejects with a plain message on timeout, oversize or bad JSON.
// Returns {ok, status, data}; data is null when a non-2xx reply is not JSON.
export async function fetchJson(
  transport,
  url,
  { timeoutMs, maxBytes, what = "Node request", init = {} },
) {
  const controller = new AbortController();
  let timer;
  // The deadline is raced as well as signalled, so a transport that ignores the abort signal
  // still cannot stall the wallet.
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(
        new NodeReadError(
          `${what}: node did not answer within ${timeoutMs / 1000} s`,
        ),
      );
      controller.abort();
    }, timeoutMs);
  });
  const tooLarge = () => {
    controller.abort();
    return new NodeReadError(
      `${what}: node response exceeded ${maxBytes} bytes`,
    );
  };
  const work = (async () => {
    const response = await transport(url, {
      ...init,
      redirect: "error",
      signal: controller.signal,
    });
    const declared = Number(response.headers?.get?.("content-length"));
    if (Number.isFinite(declared) && declared > maxBytes) throw tooLarge();
    let raw;
    const reader = response.body?.getReader?.();
    if (reader) {
      const chunks = [];
      let total = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          reader.cancel().catch(() => {});
          throw tooLarge();
        }
        chunks.push(value);
      }
      raw = Buffer.concat(chunks).toString("utf8");
    } else {
      raw = await response.text();
      if (Buffer.byteLength(raw) > maxBytes) throw tooLarge();
    }
    let data = null;
    try {
      data = JSON.parse(raw);
    } catch {
      if (response.ok)
        throw new NodeReadError(`${what}: node sent invalid JSON`);
    }
    return { ok: response.ok, status: response.status, data };
  })();
  work.catch(() => {});
  try {
    return await Promise.race([work, deadline]);
  } catch (error) {
    if (error instanceof NodeReadError) throw error;
    // Transport failures (refused connection, redirect, TLS) carry no node-supplied text.
    throw Error(`${what}: node unreachable`);
  } finally {
    clearTimeout(timer);
  }
}
