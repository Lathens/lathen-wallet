// Lathen P2P node logic above an abstract authenticated link: peer admission,
// scoring and bans, gossip with dedup and a validation hook, request/response,
// Dandelion-style stem relay, peer exchange, and tip announcements.
//
// The SAME code runs over the real TCP transport (js/p2p-tcp.mjs) and over the
// in-memory test network (js/p2p-memory.mjs); the two differ only in how bytes
// move between links. That is what keeps their semantics equal.
//
// A transport provides:
//   listen() -> Promise<{host, port} | null>      close() -> Promise
//   dial({host, port, expectedId}) -> Promise<link>
//   onLink = (link) => void     called synchronously when a link is established
//   gate = { admit(ip) -> bool, strike(ip, reason) }   set by this module
// and a link provides:
//   peerId, publicKey, validatorKeyId, direction, ip, port, dialAddr, listenPort
//   send(bytes, priority) -> bool      close(reason)
//   onMessage = (bytes) => void        onClose = (reason, remoteFault) => void
//
// Privacy rule (PROJECT_PLAN rule 10): nothing in this file logs or emits a
// peer address or peer id together with a transaction or message id.
//
// See docs/chain/p2p.md.
import path from "node:path";
import { randomBytes } from "node:crypto";
import {
  KIND,
  RES_OK,
  RES_ERROR,
  RES_BUSY,
  P2PError,
  WireError,
  checkName,
  decode,
  decodeValue,
  encodeValue,
  encodeHave,
  encodeWant,
  encodeMsg,
  encodeReq,
  encodeRes,
  encodeStem,
  encodePing,
  encodePong,
  encodeStatus,
  messageId,
  toBytes,
  MAX_TIP_BYTES,
} from "./p2p-wire.mjs";
import {
  AddressBook,
  BoundedMap,
  TokenBucket,
  formatAddr,
  isLocal,
  normalizeIp,
  parseAddr,
  selectEviction,
  selectOutbound,
  shuffle,
} from "./p2p-peers.mjs";

const KiB = 1024,
  MiB = 1024 * KiB;

export const P2P_DEFAULTS = Object.freeze({
  // --- connections
  maxInbound: 32,
  maxOutbound: 8,
  maxPeersPerIp: 2, // inbound connections per remote IP
  inboundPerIpPerMinute: 12, // inbound connection attempts per remote IP
  exemptLocal: true, // loopback/private addresses skip the per-IP rules and IP bans
  maxPendingHandshakes: 32,
  handshakeTimeoutMs: 10_000,
  strikesBeforeIpBan: 5, // failed handshakes / protocol violations before an IP ban
  // --- gossip
  topics: Object.freeze({
    tx: Object.freeze({ maxBytes: 512 * KiB, fanout: 8, eagerBytes: 8 * KiB, stem: true }),
    block: Object.freeze({ maxBytes: 8 * MiB, fanout: 8, eagerBytes: 8 * KiB }),
    consensus: Object.freeze({ maxBytes: 1 * MiB, fanout: Infinity, eagerBytes: 16 * KiB, priority: 0 }),
  }),
  defaultTopic: Object.freeze({ maxBytes: 1 * MiB, fanout: 8, eagerBytes: 8 * KiB }),
  seenMax: 32768,
  seenTtlMs: 10 * 60_000,
  cacheBytes: 64 * MiB,
  cacheTtlMs: 2 * 60_000,
  wantTimeoutMs: 10_000,
  maxWants: 4096,
  // --- request/response
  maxRequestBytes: 64 * KiB,
  maxResponseBytes: 8 * MiB,
  requestTimeoutMs: 10_000,
  maxInflightPerPeer: 8, // inbound requests being served for one peer
  maxPendingRequests: 256, // outbound requests awaiting an answer
  // --- per-peer rate limits (inbound traffic from one peer)
  peerMsgsPerSec: 200,
  peerMsgBurst: 400,
  peerBytesPerSec: 4 * MiB,
  peerBytesBurst: 32 * MiB,
  serveBytesPerSec: 2 * MiB, // gossip bodies served to one peer on WANT
  serveBytesBurst: 16 * MiB,
  // --- scoring
  banThreshold: 100,
  banMs: 60 * 60_000,
  // --- liveness
  pingIntervalMs: 15_000,
  pingTimeoutMs: 20_000,
  // --- peer management
  tickMs: 2_000,
  pexIntervalMs: 60_000,
  pexMinIntervalMs: 10_000,
  maxAddrsPerResponse: 32,
  saveIntervalMs: 30_000,
  anchorAfterMs: 10 * 60_000,
  stableAfterMs: 60_000, // an outbound connection that lasted this long clears its dial backoff
  // --- Dandelion-style stem relay
  stemEpochMs: 10 * 60_000,
  stemFluffProbability: 0.1,
  // Fail-safe (open announcement by a node on the stem path): 20 s + Exp(mean 20 s), drawn
  // independently by EVERY node that put the message on the stem, origin and relays alike.
  // The fixed part is longer than three consensus rounds with the default timeouts (propose
  // 4 s + 5 s + 6 s), so ordinary proposer rotation and one or two stem re-routes come first;
  // the exponential part makes the first node to give up (nearly) uniform among the holders.
  stemEmbargoMs: 20_000, // fail-safe: fixed part
  stemEmbargoJitterMs: 20_000, // fail-safe: mean of the exponential random part
  stemPadBytes: 0, // > 0: stem frames are padded to a multiple of this size
  stemPoolMax: 256,
  // --- transport (used by js/p2p-tcp.mjs; the memory network honours the size limit)
  recordBytes: 32 * KiB,
  maxSendQueueBytes: 64 * MiB,
  stallMs: 30_000,
  rekeyAfterRecords: 2 ** 22,
  rekeyAfterBytes: 2 ** 32,
  rekeyAfterMs: 60 * 60_000,
});

export const PENALTY = Object.freeze({
  invalidMessage: 20, // a validation hook returned 'reject'
  protocol: 50, // malformed, oversized or impossible message
  rate: 1, // one message over the rate limit
  wantTimeout: 5, // announced a message and did not deliver it
  requestTimeout: 2,
  badResponse: 5,
  pingTimeout: 10,
  unexpected: 10, // e.g. a stem message on a topic that has no stem phase
});

export function mergeLimits(overrides = {}) {
  const topics = { ...P2P_DEFAULTS.topics };
  for (const [name, conf] of Object.entries(overrides.topics ?? {}))
    topics[checkName(name)] = { ...(topics[name] ?? P2P_DEFAULTS.defaultTopic), ...conf };
  return {
    ...P2P_DEFAULTS,
    ...overrides,
    topics,
    defaultTopic: { ...P2P_DEFAULTS.defaultTopic, ...(overrides.defaultTopic ?? {}) },
  };
}
// Largest application message a link must carry.
export function maxMessageBytes(limits) {
  let max = Math.max(limits.maxResponseBytes, limits.maxRequestBytes, limits.defaultTopic.maxBytes);
  for (const t of Object.values(limits.topics)) max = Math.max(max, t.maxBytes);
  return max + Math.max(0, limits.stemPadBytes) + 256;
}

export const realClock = Object.freeze({
  now: () => Date.now(),
  // Background timers (the maintenance tick) do not keep the process alive;
  // timers something is waiting on (request timeouts, fail-safes) do.
  setTimeout: (fn, ms, background = false) => {
    const t = setTimeout(fn, ms);
    if (background) t.unref?.();
    return t;
  },
  clearTimeout: (t) => clearTimeout(t),
});

export function createCore({
  id,
  transport,
  seeds = [],
  limits: limitOverrides,
  storeDir = null,
  clock = realClock,
  rng = Math.random,
  log = null,
  protectPeer = null,
}) {
  const limits = mergeLimits(limitOverrides),
    peers = new Map(), // peerId -> peer
    topics = new Map(), // topic -> [handler]
    methods = new Map(), // method -> handler
    listeners = new Map(), // event -> Set<fn>
    seen = new BoundedMap(limits.seenMax), // message id hex -> expiry
    cache = new Map(), // message id hex -> { topic, payload, at }
    wants = new Map(), // message id hex -> { topic, id, announcers, asked, current, timer }
    validating = new Set(),
    pendingRequests = new Map(), // `${peerId}:${n}` -> { resolve, reject, timer }
    scoreMemory = new BoundedMap(4096), // peerId -> { score, at }   (negative scores survive reconnects)
    ipStrikes = new BoundedMap(4096), // ip -> { count, at }
    ipAttempts = new BoundedMap(4096), // ip -> TokenBucket
    dialing = new Set(),
    book = new AddressBook({
      file: storeDir ? path.join(storeDir, "p2p-addrbook.json") : null,
      rng,
    }),
    stem = { peer: null, mode: "relay", until: 0, pool: new Map() };
  let running = false,
    cacheSize = 0,
    address = null,
    status = null, // { height, tip }
    tickTimer = null,
    lastPex = 0,
    lastSave = 0,
    lastPing = 0,
    lastDecay = 0;
  const stats = { published: 0, delivered: 0, duplicates: 0, relayed: 0, rejected: 0, stemmed: 0, fluffed: 0, bytesIn: 0, bytesOut: 0 };

  const note = (level, message, fields) => {
    try {
      log?.(level, message, fields);
    } catch {
      /* a broken logger must not break the node */
    }
  };
  function emit(event, data) {
    for (const fn of listeners.get(event) ?? []) {
      try {
        fn(data);
      } catch {
        /* listener errors are the listener's problem */
      }
    }
  }
  const report = (error) => emit("error", error);
  const exempt = (ip) => limits.exemptLocal && isLocal(ip);
  const topicConf = (topic) => limits.topics[topic] ?? limits.defaultTopic;
  const priorityOf = (topic, size) => topicConf(topic).priority ?? (size > 64 * KiB ? 2 : 1);

  // ---------------------------------------------------------------- admission
  transport.gate = {
    // Called before any handshake work is done for an inbound socket.
    admit(ipRaw) {
      const ip = normalizeIp(ipRaw),
        now = clock.now();
      if (!running) return false;
      if (exempt(ip)) return true;
      if (book.isBanned(`ip:${ip}`, now)) return false;
      let bucket = ipAttempts.get(ip);
      if (!bucket) ipAttempts.set(ip, (bucket = new TokenBucket(limits.inboundPerIpPerMinute / 60, limits.inboundPerIpPerMinute, now)));
      return bucket.take(1, now);
    },
    // A failed handshake or a transport-level protocol violation from an IP.
    strike(ipRaw, reason) {
      const ip = normalizeIp(ipRaw),
        now = clock.now();
      emit("transport:strike", { ip, reason });
      if (exempt(ip)) return;
      const s = ipStrikes.get(ip) ?? { count: 0, at: now };
      if (now - s.at > limits.banMs) Object.assign(s, { count: 0, at: now });
      s.count++;
      ipStrikes.set(ip, s);
      if (s.count >= limits.strikesBeforeIpBan) {
        book.ban(`ip:${ip}`, now + limits.banMs);
        note("warn", "ip banned", { ip, reason });
        emit("peer:ban", { ip, reason });
      }
    },
  };

  transport.onLink = (link) => {
    const now = clock.now(),
      refuse = (reason) => {
        link.close(reason);
        return null;
      };
    if (!running) return refuse("stopped");
    if (link.peerId === id) {
      if (link.dialAddr) book.remove(link.dialAddr);
      return refuse("self");
    }
    if (book.isBanned(`id:${link.peerId}`, now)) return refuse("banned");
    const ip = normalizeIp(link.ip);
    const existing = peers.get(link.peerId);
    if (existing) {
      // Two links to one peer (usually a simultaneous dial). Both ends keep
      // the link whose initiator has the smaller peer id.
      const initiator = (direction) => (direction === "outbound" ? id : link.peerId);
      if (existing.direction === link.direction || initiator(link.direction) > initiator(existing.direction))
        return refuse("duplicate");
      dropPeer(existing, "duplicate");
    }
    if (link.direction === "inbound") {
      const inbound = [...peers.values()].filter((p) => p.direction === "inbound");
      if (!exempt(ip) && inbound.filter((p) => p.ip === ip).length >= limits.maxPeersPerIp) return refuse("per-ip-limit");
      if (inbound.length >= limits.maxInbound) {
        const victim = selectEviction(inbound, { isProtected: (p) => protectPeer?.(view(p)) === true });
        if (!victim) return refuse("full");
        dropPeer(victim, "evicted");
      }
    }
    const remembered = scoreMemory.get(link.peerId);
    const peer = {
      id: link.peerId,
      link,
      ip,
      addr: link.dialAddr ?? formatAddr(ip, link.port),
      direction: link.direction,
      validatorKeyId: link.validatorKeyId ?? null,
      height: null,
      tip: null,
      // Negative scores decay by one point a minute and survive reconnects.
      score: remembered ? Math.min(0, remembered.score + Math.floor((now - remembered.at) / 60_000)) : 0,
      connectedAt: now,
      rtt: null,
      ping: null,
      known: new BoundedMap(4096),
      inflight: 0,
      requestSeq: 0,
      lastPexServed: -Infinity,
      msgBucket: new TokenBucket(limits.peerMsgsPerSec, limits.peerMsgBurst, now),
      byteBucket: new TokenBucket(limits.peerBytesPerSec, limits.peerBytesBurst, now),
      serveBucket: new TokenBucket(limits.serveBytesPerSec, limits.serveBytesBurst, now),
    };
    peers.set(peer.id, peer);
    link.onMessage = (bytes) => onMessage(peer, bytes);
    link.onClose = (reason, remoteFault) => {
      if (peers.get(peer.id) !== peer) return;
      if (remoteFault) penalize(peer, reason, PENALTY.protocol);
      forget(peer, reason);
    };
    if (peer.direction === "outbound") {
      book.markGood(peer.addr, peer.id, now);
      // Ask a freshly dialled peer for addresses (outbound peers only: an
      // attacker cannot make this node take addresses by connecting to it).
      exchangeAddrs(peer);
    } else if (link.listenPort) {
      // Hearsay until this node has dialled it successfully itself.
      book.add(formatAddr(ip, link.listenPort), peer.id, now, peer.id);
    }
    if (status) send(peer, encodeStatus(status.height, status.tip), 0);
    note("info", "peer connected", { peer: peer.id, direction: peer.direction });
    emit("peer:connect", view(peer));
    return peer;
  };

  const view = (p) => ({
    id: p.id,
    addr: p.addr,
    direction: p.direction,
    validatorKeyId: p.validatorKeyId,
    height: p.height,
    tip: p.tip,
    score: p.score,
    rtt: p.rtt,
    connectedAt: p.connectedAt,
  });

  function forget(peer, reason) {
    if (peers.get(peer.id) !== peer) return;
    peers.delete(peer.id);
    if (peer.score < 0) scoreMemory.set(peer.id, { score: peer.score, at: clock.now() });
    if (peer.direction === "outbound") {
      // Short-lived outbound connections back off further; long-lived ones reset it.
      if (clock.now() - peer.connectedAt >= limits.stableAfterMs) book.markStable(peer.addr);
      else book.markAttempt(peer.addr, clock.now());
    }
    for (const [key, pending] of pendingRequests)
      if (pending.peerId === peer.id) {
        pendingRequests.delete(key);
        clock.clearTimeout(pending.timer);
        pending.reject(new P2PError("EDISCONNECTED", "Peer disconnected"));
      }
    for (const [key, want] of wants) if (want.current === peer.id) nextWant(key, false);
    note("info", "peer disconnected", { peer: peer.id, reason });
    emit("peer:disconnect", { id: peer.id, reason });
  }
  function dropPeer(peer, reason) {
    forget(peer, reason);
    peer.link.close(reason);
  }
  function banPeer(peer, reason) {
    const until = clock.now() + limits.banMs;
    book.ban(`id:${peer.id}`, until);
    if (!exempt(peer.ip)) book.ban(`ip:${peer.ip}`, until);
    note("warn", "peer banned", { peer: peer.id, reason });
    emit("peer:ban", { id: peer.id, reason });
    dropPeer(peer, "banned");
  }
  function penalize(peer, reason, points) {
    peer.score -= points;
    emit("peer:penalty", { id: peer.id, reason, points, score: peer.score });
    if (peer.score <= -limits.banThreshold && peers.get(peer.id) === peer) banPeer(peer, reason);
  }
  const reward = (peer) => {
    if (peer.score < 100) peer.score++;
  };
  function send(peer, bytes, priority) {
    stats.bytesOut += bytes.length;
    return peer.link.send(bytes, priority);
  }

  // ------------------------------------------------------------------- gossip
  function isSeen(key) {
    const until = seen.get(key);
    if (until === undefined) return false;
    if (until > clock.now()) return true;
    seen.delete(key);
    return false;
  }
  const markSeen = (key) => seen.set(key, clock.now() + limits.seenTtlMs);
  function cachePut(key, topic, payload) {
    if (cache.has(key)) return;
    const now = clock.now();
    cache.set(key, { topic, payload, at: now });
    cacheSize += payload.length;
    for (const [k, entry] of cache) {
      if (cacheSize <= limits.cacheBytes && now - entry.at <= limits.cacheTtlMs) break;
      cache.delete(k);
      cacheSize -= entry.payload.length;
    }
  }
  async function validate(topic, payload, peerId, meta) {
    let out = "accept";
    for (const handler of topics.get(topic) ?? []) {
      let result;
      try {
        result = await handler(payload, peerId, meta);
      } catch (error) {
        emit("error", error);
        result = "ignore"; // a local failure is not the peer's fault
      }
      if (result === "reject") return "reject";
      if (result !== "accept") out = "ignore";
    }
    return out;
  }
  // Bodies go to at most `fanout` peers and only when small; everyone else
  // (and every peer, for large bodies) gets a 32-byte announcement and pulls
  // the body once, from one peer.
  function broadcast(topic, idBytes, payload) {
    const conf = topicConf(topic),
      key = idBytes.toString("hex"),
      eager = payload.length <= conf.eagerBytes;
    let pushed = 0;
    for (const peer of shuffle([...peers.values()], rng)) {
      if (peer.known.has(key)) continue;
      if (eager && pushed < conf.fanout) {
        pushed++;
        peer.known.set(key, 1);
        send(peer, encodeMsg(topic, payload), priorityOf(topic, payload.length));
      } else send(peer, encodeHave(topic, [idBytes]), 0);
    }
  }
  function clearWant(key) {
    const want = wants.get(key);
    if (!want) return;
    clock.clearTimeout(want.timer);
    wants.delete(key);
  }
  function nextWant(key, timedOut) {
    const want = wants.get(key);
    if (!want) return;
    clock.clearTimeout(want.timer);
    if (timedOut) {
      const slow = peers.get(want.current);
      if (slow) penalize(slow, "want-timeout", PENALTY.wantTimeout);
    }
    for (;;) {
      const next = want.announcers.shift();
      if (next === undefined) return void wants.delete(key);
      const peer = peers.get(next);
      if (!peer) continue;
      want.current = next;
      want.timer = clock.setTimeout(() => nextWant(key, true), limits.wantTimeoutMs);
      send(peer, encodeWant(want.topic, [want.id]), 0);
      return;
    }
  }
  function fluff(topic, idBytes, payload) {
    const key = idBytes.toString("hex"),
      held = stem.pool.get(key);
    if (held) {
      clock.clearTimeout(held.timer);
      stem.pool.delete(key);
    }
    clearWant(key);
    markSeen(key);
    cachePut(key, topic, payload);
    stats.fluffed++;
    broadcast(topic, idBytes, payload);
  }

  // --------------------------------------------------------------------- stem
  const outboundIds = () => [...peers.values()].filter((p) => p.direction === "outbound").map((p) => p.id);
  /**
   * Peers a stem message may be handed to. Outbound peers only (a peer this node chose to
   * dial; anyone can connect inbound). A node with NO outbound peer at all uses its inbound
   * peers instead: the alternative, announcing its own transaction openly at once, tells
   * every peer what one inbound peer would learn.
   */
  function stemCandidates(excluded) {
    const out = outboundIds(),
      pool = out.length ? out : [...peers.keys()];
    return pool.filter((id) => !excluded.has(id));
  }
  function stemEpoch(avoid = null) {
    const now = clock.now(),
      out = stemCandidates(new Set());
    if (avoid === null && now < stem.until && (stem.peer === null ? out.length === 0 : peers.has(stem.peer))) return;
    const choice = avoid ? out.filter((id) => !avoid.has(id)) : out;
    stem.peer = choice.length ? choice[Math.floor(rng() * choice.length)] : null;
    stem.mode = rng() < limits.stemFluffProbability ? "fluff" : "relay";
    stem.until = now + limits.stemEpochMs * (0.75 + rng() * 0.5);
  }
  const embargo = () => limits.stemEmbargoMs + -Math.log(1 - rng()) * limits.stemEmbargoJitterMs;
  /**
   * Hands a held stem message to ONE peer that has not had it from this node and did not
   * send it to this node: the epoch's stem peer if it qualifies, otherwise another one.
   * Returns false when there is no such peer (or none accepted the frame).
   */
  function stemSend(held) {
    const used = new Set([...held.sent, ...held.from]);
    for (;;) {
      const options = stemCandidates(used);
      if (options.length === 0) return false;
      const target = stem.peer !== null && options.includes(stem.peer) ? stem.peer : options[Math.floor(rng() * options.length)];
      used.add(target);
      if (!send(peers.get(target), encodeStem(held.topic, held.payload, limits.stemPadBytes), 1)) continue;
      held.sent.add(target);
      stats.stemmed++;
      return true;
    }
  }
  // Pass a message one hop along the stem, or start the fluff phase here.
  function stemOut(topic, idBytes, payload, fromPeer) {
    stemEpoch();
    const key = idBytes.toString("hex"),
      relayed = fromPeer !== null,
      held = { topic, id: idBytes, payload, timer: null, sent: new Set(), from: new Set(relayed ? [fromPeer] : []) };
    if ((relayed && stem.mode === "fluff") || stem.pool.size >= limits.stemPoolMax) return fluff(topic, idBytes, payload);
    if (!stemSend(held)) return fluff(topic, idBytes, payload);
    // Fail-safe: if the fluffed message has not come back by a randomised
    // deadline, this node starts the fluff phase itself. Origin and relays draw
    // from the same distribution; the timer is never restarted by a re-route.
    held.timer = clock.setTimeout(() => stem.pool.has(key) && fluff(topic, idBytes, payload), embargo());
    stem.pool.set(key, held);
  }
  /**
   * A stem message this node already holds on the stem arrived AGAIN: the stem path has
   * looped back (with one stem peer per node it must, sooner or later). The message is
   * passed on to a peer that has not had it; a node with no such peer left ends the stem
   * and starts the fluff phase. Origin and relays follow the same rule. A second copy from
   * the SAME peer changes nothing (a peer cannot make this node send or fluff by repeating).
   */
  function stemLoop(held, fromPeer) {
    if (held.from.has(fromPeer)) return;
    held.from.add(fromPeer);
    if (!stemSend(held)) fluff(held.topic, held.id, held.payload);
  }
  /**
   * Re-route (publish(..., { reroute: true })): the caller still waits for this message. On
   * the stem it is handed to one MORE peer that has not had it (and, if the epoch's stem peer
   * was among those tried, a new stem peer is chosen for the rest of the epoch: it may be
   * swallowing what it is given). Nothing is announced openly; with no untried peer nothing is
   * sent and the embargo timer decides. A message that is already public is announced again
   * to peers that do not know it (for example one that connected after the fluff).
   */
  function reroute(topic, idBytes, payload) {
    const key = idBytes.toString("hex"),
      held = stem.pool.get(key);
    if (held) {
      // Once per message: the stem peer it was first handed to is replaced, if another exists.
      if (!held.rotated && stem.peer !== null && held.sent.has(stem.peer)) {
        held.rotated = true;
        const tried = new Set([...held.sent, ...held.from]);
        if (stemCandidates(tried).length > 0) stemEpoch(tried);
      }
      stemSend(held);
      return "stem";
    }
    if (isSeen(key)) {
      if (cache.has(key)) broadcast(topic, idBytes, payload);
      return "open";
    }
    return null;
  }

  // ----------------------------------------------------------------- inbound
  function onMessage(peer, raw) {
    if (peers.get(peer.id) !== peer) return;
    const now = clock.now(),
      bytes = toBytes(raw);
    stats.bytesIn += bytes.length;
    if (!peer.msgBucket.take(1, now) || !peer.byteBucket.take(bytes.length, now))
      return penalize(peer, "rate-limit", PENALTY.rate);
    let m;
    try {
      m = decode(bytes);
    } catch (error) {
      if (!(error instanceof WireError)) throw error;
      return penalize(peer, "malformed-message", PENALTY.protocol);
    }
    switch (m.kind) {
      case KIND.HAVE:
        return onHave(peer, m);
      case KIND.WANT:
        return onWant(peer, m);
      // Async paths: an unexpected failure is reported, never left unhandled.
      case KIND.MSG:
        return void onGossip(peer, m).catch(report);
      case KIND.STEM:
        return void onStem(peer, m).catch(report);
      case KIND.REQ:
        return void onRequest(peer, m).catch(report);
      case KIND.RES:
        return onResponse(peer, m);
      case KIND.PING:
        return void send(peer, encodePong(m.nonce), 0);
      case KIND.PONG:
        if (peer.ping && peer.ping.nonce.equals(m.nonce)) {
          peer.rtt = now - peer.ping.at;
          peer.ping = null;
        }
        return;
      case KIND.STATUS:
        peer.height = m.height;
        peer.tip = m.tip.toString("hex");
        return emit("peer:status", { id: peer.id, height: m.height, tip: peer.tip });
    }
  }
  function onHave(peer, m) {
    if (!topics.has(m.topic)) return;
    for (const idBytes of m.ids) {
      const key = idBytes.toString("hex");
      peer.known.set(key, 1);
      const held = stem.pool.get(key);
      if (held) {
        // A message this node stemmed has reached the fluff phase elsewhere.
        if (held.topic === m.topic) fluff(held.topic, held.id, held.payload);
        continue;
      }
      if (isSeen(key) || validating.has(key)) continue;
      const want = wants.get(key);
      if (want) {
        if (want.announcers.length < 8) want.announcers.push(peer.id);
        continue;
      }
      if (wants.size >= limits.maxWants) continue;
      wants.set(key, { topic: m.topic, id: Buffer.from(idBytes), announcers: [peer.id], current: null, timer: null });
      nextWant(key, false);
    }
  }
  function onWant(peer, m) {
    for (const idBytes of m.ids) {
      const key = idBytes.toString("hex"),
        entry = cache.get(key);
      if (!entry || entry.topic !== m.topic) continue;
      // Serving bodies is the one cheap-request / large-answer path in gossip.
      if (!peer.serveBucket.take(entry.payload.length, clock.now())) continue;
      peer.known.set(key, 1);
      send(peer, encodeMsg(entry.topic, entry.payload), priorityOf(entry.topic, entry.payload.length));
    }
  }
  async function onGossip(peer, m) {
    const conf = topicConf(m.topic);
    if (m.payload.length > conf.maxBytes) return penalize(peer, "oversized-message", PENALTY.protocol);
    if (m.payload.length === 0) return penalize(peer, "empty-message", PENALTY.protocol);
    if (!topics.has(m.topic)) return;
    const idBytes = messageId(m.topic, m.payload),
      key = idBytes.toString("hex");
    peer.known.set(key, 1);
    if (stem.pool.has(key)) return fluff(m.topic, idBytes, stem.pool.get(key).payload);
    if (isSeen(key) || validating.has(key)) {
      stats.duplicates++;
      return;
    }
    clearWant(key);
    validating.add(key);
    let result;
    try {
      result = await validate(m.topic, m.payload, peer.id, { stem: false });
    } finally {
      validating.delete(key);
    }
    markSeen(key);
    if (!running) return;
    if (result === "reject") {
      stats.rejected++;
      if (peers.get(peer.id) === peer) penalize(peer, "invalid-message", PENALTY.invalidMessage);
      return;
    }
    stats.delivered++;
    if (result !== "accept") return;
    reward(peer);
    stats.relayed++;
    cachePut(key, m.topic, m.payload);
    broadcast(m.topic, idBytes, m.payload);
  }
  async function onStem(peer, m) {
    const conf = topicConf(m.topic);
    if (!conf.stem) return penalize(peer, "unexpected-stem", PENALTY.unexpected);
    if (m.payload.length > conf.maxBytes || m.payload.length === 0) return penalize(peer, "oversized-message", PENALTY.protocol);
    if (!topics.has(m.topic)) return;
    const idBytes = messageId(m.topic, m.payload),
      key = idBytes.toString("hex");
    if (stem.pool.has(key)) return stemLoop(stem.pool.get(key), peer.id);
    if (isSeen(key) || validating.has(key)) return;
    validating.add(key);
    let result;
    try {
      result = await validate(m.topic, m.payload, peer.id, { stem: true });
    } finally {
      validating.delete(key);
    }
    if (!running) return;
    if (result === "reject") {
      markSeen(key);
      stats.rejected++;
      if (peers.get(peer.id) === peer) penalize(peer, "invalid-message", PENALTY.invalidMessage);
      return;
    }
    stats.delivered++;
    if (result !== "accept") return void markSeen(key);
    if (isSeen(key)) return; // fluffed by someone else while validating
    stemOut(m.topic, idBytes, m.payload, peer.id);
  }

  // --------------------------------------------------------- request/response
  async function onRequest(peer, m) {
    const answer = (status, value) => {
      if (peers.get(peer.id) !== peer) return;
      let body;
      try {
        body = encodeValue(value);
      } catch {
        return void send(peer, encodeRes(m.id, RES_ERROR, encodeValue("Unencodable response")), 1);
      }
      if (body.length > limits.maxResponseBytes)
        return void send(peer, encodeRes(m.id, RES_ERROR, encodeValue("Response too large")), 1);
      send(peer, encodeRes(m.id, status, body), body.length > 64 * KiB ? 2 : 1);
    };
    if (m.body.length > limits.maxRequestBytes) return penalize(peer, "oversized-request", PENALTY.protocol);
    let params;
    try {
      params = decodeValue(m.body);
    } catch {
      return penalize(peer, "malformed-request", PENALTY.protocol);
    }
    const handler = methods.get(m.method);
    if (!handler) return answer(RES_ERROR, "Unknown method");
    // Backpressure: a peer that asks faster than it is served is told to wait.
    if (peer.inflight >= limits.maxInflightPerPeer) return answer(RES_BUSY, "Busy");
    peer.inflight++;
    try {
      answer(RES_OK, await handler(params, peer.id));
    } catch (error) {
      // Only errors a handler marks as public are described to the peer.
      if (error instanceof P2PError && error.code === "EBUSY") answer(RES_BUSY, "Busy");
      else answer(RES_ERROR, error instanceof P2PError ? error.message : "Request failed");
      if (!(error instanceof P2PError)) emit("error", error);
    } finally {
      peer.inflight--;
    }
  }
  function onResponse(peer, m) {
    const key = `${peer.id}:${m.id}`,
      pending = pendingRequests.get(key);
    if (!pending) return; // late answer to a request that already timed out
    pendingRequests.delete(key);
    clock.clearTimeout(pending.timer);
    if (m.body.length > limits.maxResponseBytes + 1) {
      penalize(peer, "oversized-response", PENALTY.protocol);
      return pending.reject(new P2PError("ETOOBIG", "Response too large"));
    }
    let value;
    try {
      value = decodeValue(m.body);
    } catch {
      penalize(peer, "malformed-response", PENALTY.badResponse);
      return pending.reject(new P2PError("EBADRESPONSE", "Malformed response"));
    }
    if (m.status === RES_OK) return pending.resolve(value);
    if (m.status === RES_BUSY) return pending.reject(new P2PError("EBUSY", "Peer busy"));
    pending.reject(new P2PError("EREMOTE", typeof value === "string" ? value.slice(0, 200) : "Remote error"));
  }
  function request(peerId, method, params, { timeout = limits.requestTimeoutMs } = {}) {
    return new Promise((resolve, reject) => {
      const peer = peers.get(peerId);
      if (!running) return reject(new P2PError("ESTOPPED", "Node is not running"));
      if (!peer) return reject(new P2PError("ENOPEER", "Not connected to that peer"));
      if (pendingRequests.size >= limits.maxPendingRequests) return reject(new P2PError("EBUSY", "Too many pending requests"));
      checkName(method);
      const body = encodeValue(params);
      if (body.length > limits.maxRequestBytes) return reject(new P2PError("ETOOBIG", "Request too large"));
      const n = (peer.requestSeq = (peer.requestSeq + 1) >>> 0),
        key = `${peerId}:${n}`;
      const timer = clock.setTimeout(() => {
        if (!pendingRequests.delete(key)) return;
        if (peers.get(peerId) === peer) penalize(peer, "request-timeout", PENALTY.requestTimeout);
        reject(new P2PError("ETIMEDOUT", `Request '${method}' timed out`));
      }, timeout);
      pendingRequests.set(key, { peerId, resolve, reject, timer });
      if (!send(peer, encodeReq(n, method, body), 1)) {
        pendingRequests.delete(key);
        clock.clearTimeout(timer);
        reject(new P2PError("EBUSY", "Send queue full"));
      }
    });
  }

  // ------------------------------------------------------------ peer exchange
  methods.set("p2p.addrs", (_params, peerId) => {
    const peer = peers.get(peerId),
      now = clock.now();
    if (!peer || now - peer.lastPexServed < limits.pexMinIntervalMs) throw new P2PError("EBUSY", "Busy");
    peer.lastPexServed = now;
    return { addrs: book.sample(limits.maxAddrsPerResponse, now, new Set([peer.addr])) };
  });
  function exchangeAddrs(peer) {
    request(peer.id, "p2p.addrs", undefined).then(
      (value) => {
        const addrs = value?.addrs;
        if (!Array.isArray(addrs) || addrs.length > limits.maxAddrsPerResponse) {
          if (peers.get(peer.id) === peer) penalize(peer, "bad-addrs", PENALTY.badResponse);
          return;
        }
        const now = clock.now();
        for (const text of addrs) {
          let parsed;
          try {
            parsed = parseAddr(text);
          } catch {
            continue;
          }
          // A peer on the public network must not steer this node at its own
          // loopback or private network.
          if (isLocal(parsed.host) && !isLocal(peer.ip)) continue;
          book.add(formatAddr(parsed.host, parsed.port), peer.id, now);
        }
      },
      () => {},
    );
  }

  // -------------------------------------------------------------- maintenance
  function dial(entry) {
    dialing.add(entry.addr);
    book.markAttempt(entry.addr, clock.now());
    transport
      .dial({ host: entry.host, port: entry.port, expectedId: entry.id })
      .catch((error) => emit("dial:error", { addr: entry.addr, code: error?.code ?? "EDIAL", message: error?.message }))
      .finally(() => dialing.delete(entry.addr));
  }
  function tick() {
    if (!running) return;
    const now = clock.now(),
      all = [...peers.values()],
      outbound = all.filter((p) => p.direction === "outbound");
    const want = limits.maxOutbound - outbound.length - dialing.size;
    if (want > 0) {
      const selfAddrs = new Set(address ? [formatAddr(address.host, address.port)] : []);
      const connected = [
        ...all.map((p) => ({ addr: p.addr, direction: p.direction, ...splitAddr(p.addr) })),
        ...[...dialing].map((addr) => ({ addr, direction: "outbound", ...splitAddr(addr) })),
      ];
      for (const entry of selectOutbound({ book, connected, connectedIds: new Set(peers.keys()), want, now, rng, selfAddrs }))
        dial(entry);
    }
    if (now - lastPing >= limits.pingIntervalMs) {
      lastPing = now;
      for (const peer of all) {
        if (peer.ping && now - peer.ping.at > limits.pingTimeoutMs) {
          penalize(peer, "ping-timeout", PENALTY.pingTimeout);
          if (peers.get(peer.id) === peer) dropPeer(peer, "ping-timeout");
        } else if (!peer.ping) {
          peer.ping = { nonce: randomBytes(8), at: now };
          send(peer, encodePing(peer.ping.nonce), 0);
        }
      }
    }
    if (now - lastDecay >= 60_000) {
      // Forgiveness: negative scores recover by one point a minute.
      const steps = Math.floor((now - lastDecay) / 60_000);
      lastDecay += steps * 60_000;
      for (const peer of all) if (peer.score < 0) peer.score = Math.min(0, peer.score + steps);
    }
    if (now - lastPex >= limits.pexIntervalMs && outbound.length) {
      lastPex = now;
      exchangeAddrs(outbound[Math.floor(rng() * outbound.length)]);
    }
    const anchors = outbound
      .filter((p) => now - p.connectedAt >= limits.anchorAfterMs)
      .sort((a, b) => a.connectedAt - b.connectedAt)
      .map((p) => p.addr);
    if (anchors.length && anchors.slice(0, book.limits.maxAnchors).join() !== book.anchors.join()) book.setAnchors(anchors);
    if (now - lastSave >= limits.saveIntervalMs) {
      lastSave = now;
      try {
        book.save();
      } catch (error) {
        emit("error", error);
      }
    }
    tickTimer = clock.setTimeout(tick, limits.tickMs, true);
  }
  function splitAddr(addr) {
    try {
      const { host, port } = parseAddr(addr);
      return { host, port };
    } catch {
      return { host: addr, port: 0 };
    }
  }

  // ---------------------------------------------------------------- public API
  const node = {
    id,
    limits,
    get address() {
      return address;
    },
    get running() {
      return running;
    },
    async start() {
      if (running) return node;
      book.load();
      const now = clock.now();
      for (const seed of seeds) book.add(seed, "seed", now);
      running = true;
      try {
        address = await transport.listen();
      } catch (error) {
        running = false;
        throw error;
      }
      lastPing = lastPex = lastSave = lastDecay = now;
      tick();
      return node;
    },
    async stop() {
      if (!running) return;
      running = false;
      clock.clearTimeout(tickTimer);
      for (const peer of [...peers.values()]) dropPeer(peer, "stopped");
      for (const want of wants.values()) clock.clearTimeout(want.timer);
      wants.clear();
      for (const held of stem.pool.values()) clock.clearTimeout(held.timer);
      stem.pool.clear();
      for (const pending of pendingRequests.values()) {
        clock.clearTimeout(pending.timer);
        pending.reject(new P2PError("ESTOPPED", "Node stopped"));
      }
      pendingRequests.clear();
      await transport.close();
      try {
        book.save();
      } catch (error) {
        emit("error", error);
      }
    },
    peers: () => [...peers.values()].map(view).map(({ id, addr, direction, validatorKeyId, height }) => ({ id, addr, direction, validatorKeyId, height })),
    peerInfo: () => [...peers.values()].map(view),
    subscribe(topic, handler) {
      checkName(topic);
      if (typeof handler !== "function") throw new TypeError("handler must be a function");
      topics.set(topic, [...(topics.get(topic) ?? []), handler]);
      return () => topics.set(topic, (topics.get(topic) ?? []).filter((h) => h !== handler));
    },
    // Gossip `bytes` on `topic`. Returns the message id (hex). Local
    // subscribers are NOT called for a node's own messages. On a topic with a
    // stem phase (default: 'tx') the message first travels the stem; pass
    // { stem: false } to gossip immediately.
    // { reroute: true }: this node still waits for a message it published or relayed earlier
    // (same bytes). See reroute() above: another stem peer, never an open announcement.
    publish(topic, bytes, { stem: useStem, reroute: again = false } = {}) {
      checkName(topic);
      if (!(bytes instanceof Uint8Array)) throw new TypeError("publish expects a Uint8Array");
      if (!running) throw new P2PError("ESTOPPED", "Node is not running");
      const conf = topicConf(topic),
        payload = Buffer.from(bytes);
      if (payload.length === 0 || payload.length > conf.maxBytes) throw new P2PError("ETOOBIG", `Message size not allowed on '${topic}'`);
      const idBytes = messageId(topic, payload),
        key = idBytes.toString("hex");
      if (again && reroute(topic, idBytes, payload) !== null) return key;
      if (isSeen(key) || stem.pool.has(key)) return key;
      stats.published++;
      if (conf.stem && useStem !== false) stemOut(topic, idBytes, payload, null);
      else {
        markSeen(key);
        cachePut(key, topic, payload);
        broadcast(topic, idBytes, payload);
      }
      return key;
    },
    /**
     * The caller no longer waits for this message (for a transaction: it is in a block, or the
     * ledger refuses it now). A pending fail-safe timer is cancelled, so nothing is announced
     * later for it. Says nothing to any peer.
     */
    retire(topic, bytes) {
      const key = messageId(topic, Buffer.from(bytes)).toString("hex"),
        held = stem.pool.get(key);
      if (!held) return false;
      clock.clearTimeout(held.timer);
      stem.pool.delete(key);
      markSeen(key);
      return true;
    },
    request,
    handle(method, handler) {
      checkName(method);
      if (typeof handler !== "function") throw new TypeError("handler must be a function");
      if (method.startsWith("p2p.")) throw new Error("The 'p2p.' method prefix is reserved");
      methods.set(method, handler);
    },
    // Tip announcement: tells every peer this node's height (and tip id).
    setStatus({ height, tip = "" }) {
      const tipBytes = typeof tip === "string" ? Buffer.from(tip, "hex") : Buffer.from(tip);
      if (tipBytes.length > MAX_TIP_BYTES) throw new P2PError("ETOOBIG", "Tip id too long");
      const frame = encodeStatus(height, tipBytes);
      status = { height, tip: tipBytes };
      for (const peer of peers.values()) send(peer, frame, 0);
    },
    on(event, fn) {
      if (!listeners.has(event)) listeners.set(event, new Set());
      listeners.get(event).add(fn);
      return () => listeners.get(event)?.delete(fn);
    },
    // Operator / application controls.
    penalize(peerId, reason = "application", points = PENALTY.invalidMessage) {
      const peer = peers.get(peerId);
      if (peer) penalize(peer, String(reason).slice(0, 64), points);
    },
    ban(peerId, reason = "manual") {
      const peer = peers.get(peerId);
      if (peer) banPeer(peer, reason);
      else book.ban(`id:${peerId}`, clock.now() + limits.banMs);
    },
    unban(peerId) {
      book.unban(`id:${peerId}`);
    },
    disconnect(peerId, reason = "manual") {
      const peer = peers.get(peerId);
      if (peer) dropPeer(peer, reason);
    },
    addAddress(addr) {
      return book.add(addr, "seed", clock.now());
    },
    // Dial now rather than at the next maintenance tick. Resolves to the peer id.
    async connect(addr) {
      const { host, port, id: expectedId } = parseAddr(addr);
      book.add(addr, "seed", clock.now());
      const link = await transport.dial({ host, port, expectedId });
      return link.peerId;
    },
    stats: () => ({ ...stats, peers: peers.size, seen: seen.size, cacheBytes: cacheSize, stemPool: stem.pool.size, wants: wants.size }),
    // Introspection for tests and operators; not part of the frozen interface.
    _internals: { book, stem, peers, seen, cache, wants, clock, stemEpoch },
  };
  return node;
}
