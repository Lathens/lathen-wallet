// In-memory Lathen P2P network for deterministic tests.
//
// `createMemoryNetwork()` returns a factory whose `createP2P(options)` takes
// the same options as the real `createP2P` and returns a node with the same
// interface, running the SAME node logic (js/p2p-core.mjs). Only the link is
// different: no sockets, no cryptography, and delivery that the test controls
// (delay, loss, reordering, partitions, and optionally virtual time).
//
// Differences from the TCP transport, all deliberate and listed in
// docs/chain/p2p.md: no encryption or signatures (peer ids are still derived
// from `identity.publicKey`, and chain/genesis/identity-pin checks are made at
// "handshake"); a link can be told to lose or reorder messages, which a TCP
// connection never does; send priorities are not modelled (delivery is FIFO per
// link unless reordering is switched on).
//
// TEST INFRASTRUCTURE ONLY. It opens no socket and touches no file unless the
// caller passes `storeDir`.
import { createCore, mergeLimits, maxMessageBytes, realClock } from "./p2p-core.mjs";
import { P2PError, PROTOCOL_VERSION, chainBytes, peerIdOf, validatorKeyIdOf, sha256 } from "./p2p-wire.mjs";
import { formatAddr, isLoopback } from "./p2p-peers.mjs";

// Small seeded generator (mulberry32) so a run can be replayed exactly.
export function seededRng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const flush = () => new Promise((resolve) => setImmediate(resolve));

// Virtual time: timers fire only inside `advance()`, in (time, creation) order.
export function createVirtualClock(start = 1_900_000_000_000) {
  let now = start,
    seq = 0;
  const timers = new Set();
  const due = (target) => {
    let next = null;
    for (const t of timers) if (t.at <= target && (!next || t.at < next.at || (t.at === next.at && t.seq < next.seq))) next = t;
    return next;
  };
  return {
    virtual: true,
    now: () => now,
    setTimeout(fn, ms) {
      const t = { at: now + Math.max(0, Number(ms) || 0), seq: seq++, fn };
      timers.add(t);
      return t;
    },
    clearTimeout(t) {
      timers.delete(t);
    },
    pending: () => timers.size,
    // Run every timer due within the next `ms` virtual milliseconds. Promise
    // continuations (async handlers) are flushed after each timer.
    async advance(ms = 0) {
      const target = now + ms;
      await flush();
      for (;;) {
        const next = due(target);
        if (!next) {
          await flush();
          if (!due(target)) break;
          continue;
        }
        timers.delete(next);
        now = Math.max(now, next.at);
        next.fn();
        await flush();
      }
      now = target;
    },
  };
}

// Real time, with zero-delay work run on setImmediate (no 1 ms timer floor).
const immediateClock = Object.freeze({
  virtual: false,
  now: () => Date.now(),
  setTimeout(fn, ms, background = false) {
    if (!(ms > 0)) return { immediate: setImmediate(fn) };
    return { timer: realClock.setTimeout(fn, ms, background) };
  },
  clearTimeout(handle) {
    if (!handle) return;
    if (handle.immediate) clearImmediate(handle.immediate);
    else if (handle.timer) clearTimeout(handle.timer);
  },
});

const normBytes = (value, label) => chainBytes(value, label).toString("hex");

export function createMemoryNetwork({
  seed = 1,
  delay = 0, // ms | [min, max] | (fromId, toId, rng) => ms
  loss = 0, // probability a message is silently dropped
  reorder = 0, // probability a message is held back and overtaken
  reorderWindowMs = 50,
  virtualTime = false,
  tap = null, // (fromId, toId, bytes) => void: observe every message put on a link
} = {}) {
  const rng = seededRng(seed),
    clock = virtualTime ? createVirtualClock() : immediateClock,
    listeners = new Map(), // "host:port" -> endpoint
    endpoints = [],
    blocked = new Set(), // "idA|idB" pairs that cannot communicate
    pairConf = new Map(), // "idA|idB" -> { delay, loss, reorder }
    stats = { sent: 0, delivered: 0, dropped: 0, bytes: 0 };
  let conf = { delay, loss, reorder },
    nextPort = 30000,
    nextIndex = 0;

  const pair = (a, b) => (a < b ? `${a}|${b}` : `${b}|${a}`);
  const idOf = (x) => (typeof x === "string" ? x : x.id);
  const linkConf = (a, b) => ({ ...conf, ...(pairConf.get(pair(a, b)) ?? {}) });
  function delayFor(a, b) {
    const d = linkConf(a, b).delay;
    if (typeof d === "function") return Math.max(0, d(a, b, rng));
    if (Array.isArray(d)) return d[0] + rng() * (d[1] - d[0]);
    return d;
  }

  function makeLinkPair(dialer, listener, dialAddr) {
    const make = (self, other, direction) => ({
      peerId: other.id,
      publicKey: other.publicKey,
      validatorKeyId: other.validatorKeyId,
      direction,
      ip: other.ip,
      port: direction === "outbound" ? listener.address.port : other.ephemeralPort,
      dialAddr: direction === "outbound" ? dialAddr : null,
      listenPort: other.address?.port ?? 0,
      onMessage: null,
      onClose: null,
      closed: false,
      inFlight: 0,
      lastAt: 0,
      self,
      other,
      twin: null,
      send(bytes) {
        if (this.closed) return false;
        if (this.inFlight + bytes.length > self.limits.maxSendQueueBytes) return false;
        tap?.(self.id, other.id, bytes); // may change link settings for this very message
        const twin = this.twin,
          size = bytes.length,
          c = linkConf(self.id, other.id),
          now = clock.now();
        stats.sent++;
        stats.bytes += size;
        if (blocked.has(pair(self.id, other.id)) || rng() < c.loss) {
          stats.dropped++;
          return true;
        }
        let at = now + delayFor(self.id, other.id);
        if (rng() < c.reorder) at += rng() * reorderWindowMs;
        else at = this.lastAt = Math.max(at, this.lastAt); // FIFO, like a TCP stream
        const copy = Buffer.from(bytes); // the receiver never aliases the sender's memory
        this.inFlight += size;
        clock.setTimeout(() => {
          this.inFlight -= size;
          if (twin.closed) return;
          if (size > twin.self.maxMessage) {
            // Same outcome as the TCP reassembly limit: the receiver hangs up
            // and holds the sender responsible.
            twin.self.gate?.strike(twin.ip, "oversized-message");
            return twin.end("oversized-message", true);
          }
          stats.delivered++;
          twin.onMessage?.(copy);
        }, at - now);
        return true;
      },
      // Local teardown plus notification of the other side.
      end(reason, remoteFault = false) {
        if (this.closed) return;
        this.closed = true;
        this.self.links.delete(this);
        const twin = this.twin;
        this.onClose?.(reason, remoteFault);
        if (!twin.closed) {
          const at = (this.lastAt = Math.max(clock.now() + delayFor(self.id, other.id), this.lastAt));
          clock.setTimeout(() => twin.end("closed"), at - clock.now());
        }
      },
      close(reason = "closed") {
        this.end(reason, false);
      },
    });
    const out = make(dialer, listener, "outbound"),
      inn = make(listener, dialer, "inbound");
    out.twin = inn;
    inn.twin = out;
    dialer.links.add(out);
    listener.links.add(inn);
    return [out, inn];
  }

  function createP2P({
    identity,
    listen = null,
    seeds = [],
    chainId,
    genesisHash,
    limits,
    storeDir = null,
    allowNonLoopback = false,
    log = null,
    protectPeer = null,
    validatorIdOf = validatorKeyIdOf,
    ip = null, // memory network only: the address other nodes see this node as
    protocolVersion = PROTOCOL_VERSION, // memory network only: for mismatch tests
  } = {}) {
    const index = nextIndex++;
    const publicKey = identity?.publicKey ?? sha256("Lathen/p2p/memory-identity", String(seed), String(index));
    const merged = mergeLimits(limits);
    const endpoint = {
      id: identity?.id ?? peerIdOf(publicKey),
      publicKey,
      validatorKeyId: identity?.validator?.publicKey ? validatorIdOf(identity.validator.publicKey) : null,
      chain: normBytes(chainId, "chainId"),
      genesis: normBytes(genesisHash, "genesisHash"),
      version: protocolVersion,
      limits: merged,
      maxMessage: maxMessageBytes(merged),
      ip: ip ?? listen?.host ?? "127.0.0.1",
      ephemeralPort: 50000 + index,
      address: null,
      links: new Set(),
      gate: null,
      onLink: null,
      closedDown: false,
    };
    const transport = {
      set gate(g) {
        endpoint.gate = g;
      },
      get gate() {
        return endpoint.gate;
      },
      set onLink(fn) {
        endpoint.onLink = fn;
      },
      async listen() {
        endpoint.closedDown = false;
        if (!listen) return null;
        const host = listen.host ?? "127.0.0.1";
        if (!isLoopback(host) && !(allowNonLoopback || listen.allowNonLoopback))
          throw new P2PError("EBIND", "Refusing a non-loopback P2P bind address without allowNonLoopback");
        const port = listen.port || nextPort++,
          addr = formatAddr(host, port);
        if (listeners.has(addr)) throw new P2PError("EADDRINUSE", `Address in use: ${addr}`);
        endpoint.address = { host, port };
        listeners.set(addr, endpoint);
        return endpoint.address;
      },
      dial({ host, port, expectedId }) {
        const addr = formatAddr(host, port);
        return new Promise((resolve, reject) => {
          const fail = (code, message) => reject(new P2PError(code, message));
          clock.setTimeout(() => {
            const target = listeners.get(addr);
            if (endpoint.closedDown) return fail("ESTOPPED", "Node stopped");
            if (!target || target.closedDown || blocked.has(pair(endpoint.id, target.id)))
              return fail("ECONNREFUSED", "Connection refused");
            if (target.gate && !target.gate.admit(endpoint.ip)) return fail("ECONNRESET", "Connection refused by peer");
            const reason =
              target.version !== endpoint.version
                ? "version-mismatch"
                : target.chain !== endpoint.chain
                  ? "chain-mismatch"
                  : target.genesis !== endpoint.genesis
                    ? "genesis-mismatch"
                    : null;
            if (reason) {
              target.gate?.strike(endpoint.ip, reason);
              return fail("EHANDSHAKE", reason);
            }
            if (expectedId && expectedId !== target.id) return fail("EHANDSHAKE", "peer-id-mismatch");
            const [out, inn] = makeLinkPair(endpoint, target, addr);
            target.onLink?.(inn);
            endpoint.onLink?.(out);
            resolve(out);
          }, delayFor(endpoint.id, listeners.get(addr)?.id ?? ""));
        });
      },
      async close() {
        endpoint.closedDown = true;
        if (endpoint.address) listeners.delete(formatAddr(endpoint.address.host, endpoint.address.port));
        for (const link of [...endpoint.links]) link.close("stopped");
      },
    };
    const node = createCore({
      id: endpoint.id,
      transport,
      seeds,
      limits,
      storeDir,
      clock,
      rng: seededRng(seed * 7919 + index + 1),
      log,
      protectPeer,
    });
    endpoints.push({ endpoint, node });
    return node;
  }

  return {
    createP2P,
    clock,
    rng,
    stats,
    nodes: () => endpoints.map((e) => e.node),
    // Global or per-pair impairment. Per-pair settings override the global ones.
    setDelay: (d) => void (conf = { ...conf, delay: d }),
    setLoss: (p) => void (conf = { ...conf, loss: p }),
    setReorder: (p) => void (conf = { ...conf, reorder: p }),
    setLink(a, b, settings) {
      if (settings === null) pairConf.delete(pair(idOf(a), idOf(b)));
      else pairConf.set(pair(idOf(a), idOf(b)), { ...(pairConf.get(pair(idOf(a), idOf(b))) ?? {}), ...settings });
    },
    // partition([a, b], [c, d], ...): nodes in different groups cannot exchange
    // messages or open connections. Existing links stay up but carry nothing
    // (like a black-holed route); request timeouts and ping timeouts then act
    // as they would on a real network. heal() removes every partition.
    partition(...groups) {
      const sets = groups.map((g) => g.map(idOf));
      for (let i = 0; i < sets.length; i++)
        for (let j = i + 1; j < sets.length; j++) for (const a of sets[i]) for (const b of sets[j]) blocked.add(pair(a, b));
    },
    isolate(node) {
      for (const { endpoint } of endpoints) if (endpoint.id !== idOf(node)) blocked.add(pair(endpoint.id, idOf(node)));
    },
    heal() {
      blocked.clear();
    },
    // Cut a connection the way a dropped TCP connection would be cut.
    disconnect(a, b) {
      const A = endpoints.find((e) => e.endpoint.id === idOf(a))?.endpoint;
      for (const link of [...(A?.links ?? [])]) if (link.peerId === idOf(b)) link.close("network");
    },
    // Virtual time only.
    advance(ms) {
      if (!clock.virtual) throw new Error("advance() needs createMemoryNetwork({ virtualTime: true })");
      return clock.advance(ms);
    },
    async stopAll() {
      for (const { node } of endpoints) await node.stop();
    },
  };
}
