// Peer bookkeeping for the Lathen P2P layer: addresses and network groups,
// token buckets, the persisted address book with bans, diverse outbound
// selection and inbound eviction. Pure logic, no sockets, so the
// eclipse-resistance rules can be unit tested directly.
//
// See docs/chain/p2p.md.
import fs from "node:fs";
import path from "node:path";
import net from "node:net";

const PEER_ID = /^[0-9a-f]{64}$/;

// "host:port", "[v6]:port" or "<peerId>@host:port" (a pinned identity).
export function parseAddr(text) {
  if (typeof text !== "string" || text.length > 400) throw Error("Invalid peer address");
  let id = null,
    rest = text;
  const at = text.indexOf("@");
  if (at >= 0) {
    id = text.slice(0, at);
    rest = text.slice(at + 1);
    if (!PEER_ID.test(id)) throw Error("Invalid peer id in address");
  }
  const m = /^\[([0-9a-fA-F:.]+)\]:(\d{1,5})$/.exec(rest) || /^([^:\s\[\]@]+):(\d{1,5})$/.exec(rest);
  if (!m) throw Error("Invalid peer address");
  const port = Number(m[2]);
  if (port < 1 || port > 65535) throw Error("Invalid peer port");
  return { id, host: m[1].toLowerCase(), port };
}
export const formatAddr = (host, port) => (net.isIPv6(host) ? `[${host}]:${port}` : `${host}:${port}`);
export function normalizeIp(ip) {
  if (typeof ip !== "string") return "";
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
  return (mapped ? mapped[1] : ip).toLowerCase();
}
export function isLoopback(host) {
  const h = normalizeIp(host);
  return h === "localhost" || h === "::1" || /^127\./.test(h);
}
// Addresses that are not globally routable; never worth a diversity slot of
// their own on the public network, and exempt from per-IP rules by default.
export function isLocal(host) {
  const h = normalizeIp(host);
  if (isLoopback(h)) return true;
  if (net.isIPv4(h)) {
    const [a, b] = h.split(".").map(Number);
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || a === 0;
  }
  if (net.isIPv6(h)) return /^f[cd]/.test(h) || /^fe[89ab]/.test(h);
  return false;
}
// Network group used for diversity: IPv4 /16, IPv6 /32. Local addresses and
// host names group by their full address (they say nothing about topology).
export function netGroup(host, port = 0) {
  const h = normalizeIp(host);
  if (isLocal(h) || (!net.isIPv4(h) && !net.isIPv6(h))) return `local:${h}:${port}`;
  if (net.isIPv4(h)) return `v4:${h.split(".").slice(0, 2).join(".")}`;
  const [head, tail] = h.split("::"),
    front = head ? head.split(":") : [],
    back = tail ? tail.split(":") : [],
    fill = h.includes("::") ? Math.max(0, 8 - front.length - back.length) : 0,
    groups = [...front, ...Array(fill).fill("0"), ...back];
  return `v6:${groups.slice(0, 2).map((g) => g.padStart(4, "0")).join(":")}`;
}

export class TokenBucket {
  constructor(ratePerSec, burst, now) {
    this.rate = ratePerSec;
    this.burst = burst;
    this.tokens = burst;
    this.at = now;
  }
  take(cost, now) {
    if (this.rate === Infinity) return true;
    this.tokens = Math.min(this.burst, this.tokens + ((now - this.at) / 1000) * this.rate);
    this.at = now;
    if (this.tokens < cost) return false;
    this.tokens -= cost;
    return true;
  }
}

// Bounded map with oldest-first eviction and optional expiry.
export class BoundedMap {
  constructor(max) {
    this.max = max;
    this.map = new Map();
  }
  get size() {
    return this.map.size;
  }
  has(k) {
    return this.map.has(k);
  }
  get(k) {
    return this.map.get(k);
  }
  set(k, v) {
    this.map.delete(k);
    this.map.set(k, v);
    while (this.map.size > this.max) this.map.delete(this.map.keys().next().value);
  }
  delete(k) {
    return this.map.delete(k);
  }
}

export function shuffle(list, rng) {
  const a = [...list];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

export const BOOK_DEFAULTS = Object.freeze({
  maxNew: 1024, // addresses heard about but never connected to
  maxTried: 256, // addresses this node completed an outbound handshake with
  maxAddrsPerSource: 32, // "new" entries any one source may hold
  maxAnchors: 2,
  backoffBaseMs: 5_000,
  backoffMaxMs: 60 * 60_000,
});

// Address book. `tried` entries were verified by an outbound handshake made by
// this node; `new` entries are hearsay. Only tried entries are ever shared by
// peer exchange, and each source is capped, so a single peer cannot fill the
// book with addresses it controls.
export class AddressBook {
  constructor({ file = null, limits = {}, rng = Math.random } = {}) {
    this.file = file;
    this.limits = { ...BOOK_DEFAULTS, ...limits };
    this.rng = rng;
    this.entries = new Map(); // addr -> entry
    this.bans = new Map(); // "id:<peerId>" | "ip:<ip>" -> until (ms)
    this.anchors = []; // addrs of the last long-lived outbound peers
    this.dirty = false;
  }
  load() {
    if (!this.file || !fs.existsSync(this.file)) return this;
    let data;
    try {
      data = JSON.parse(fs.readFileSync(this.file, "utf8"));
    } catch {
      return this; // a damaged book is discarded, never trusted
    }
    if (data?.version !== 1 || !Array.isArray(data.entries)) return this;
    for (const e of data.entries.slice(0, this.limits.maxNew + this.limits.maxTried)) {
      try {
        const { host, port } = parseAddr(e.addr);
        this.entries.set(formatAddr(host, port), {
          addr: formatAddr(host, port),
          host,
          port,
          id: PEER_ID.test(e.id ?? "") ? e.id : null,
          tried: e.tried === true,
          source: typeof e.source === "string" ? e.source.slice(0, 80) : "book",
          lastSeen: Number(e.lastSeen) || 0,
          lastSuccess: Number(e.lastSuccess) || 0,
          attempts: 0,
          nextTry: 0,
        });
      } catch {
        /* skip a bad row */
      }
    }
    for (const [k, until] of Object.entries(data.bans ?? {}))
      if (/^(id|ip):/.test(k) && Number.isFinite(until)) this.bans.set(k, until);
    this.anchors = (Array.isArray(data.anchors) ? data.anchors : [])
      .filter((a) => this.entries.has(a))
      .slice(0, this.limits.maxAnchors);
    return this;
  }
  save() {
    if (!this.file || !this.dirty) return;
    const data = {
      version: 1,
      entries: [...this.entries.values()].map(({ addr, id, tried, source, lastSeen, lastSuccess }) => ({
        addr,
        id,
        tried,
        source,
        lastSeen,
        lastSuccess,
      })),
      bans: Object.fromEntries(this.bans),
      anchors: this.anchors,
    };
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const tmp = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data));
    fs.renameSync(tmp, this.file);
    this.dirty = false;
  }
  get(addr) {
    return this.entries.get(addr);
  }
  count(tried) {
    let n = 0;
    for (const e of this.entries.values()) if (e.tried === tried) n++;
    return n;
  }
  // Record an address heard from `source` ("seed", "self-report" or a peer id).
  add(addrText, source, now, pinnedId = null) {
    let parsed;
    try {
      parsed = parseAddr(addrText);
    } catch {
      return false;
    }
    const addr = formatAddr(parsed.host, parsed.port),
      existing = this.entries.get(addr);
    if (existing) {
      existing.lastSeen = now;
      if (source === "seed" && (parsed.id || pinnedId)) existing.id = parsed.id || pinnedId;
      return false;
    }
    if (source !== "seed") {
      let fromSource = 0;
      for (const e of this.entries.values()) if (!e.tried && e.source === source) fromSource++;
      if (fromSource >= this.limits.maxAddrsPerSource) return false;
    }
    if (this.count(false) >= this.limits.maxNew) {
      // Evict a random non-seed hearsay entry: an attacker cannot choose which.
      const victims = [...this.entries.values()].filter((e) => !e.tried && e.source !== "seed");
      if (victims.length === 0) return false;
      this.entries.delete(victims[Math.floor(this.rng() * victims.length)].addr);
    }
    this.entries.set(addr, {
      addr,
      host: parsed.host,
      port: parsed.port,
      id: parsed.id || pinnedId,
      tried: false,
      source,
      lastSeen: now,
      lastSuccess: 0,
      attempts: 0,
      nextTry: 0,
    });
    this.dirty = true;
    return true;
  }
  remove(addr) {
    if (this.entries.delete(addr)) this.dirty = true;
    this.anchors = this.anchors.filter((a) => a !== addr);
  }
  markAttempt(addr, now) {
    const e = this.entries.get(addr);
    if (!e) return;
    e.attempts++;
    e.nextTry =
      now + Math.min(this.limits.backoffMaxMs, this.limits.backoffBaseMs * 2 ** Math.min(20, e.attempts - 1));
  }
  // An outbound handshake to `addr` completed and authenticated `id`.
  markGood(addr, id, now) {
    const e = this.entries.get(addr);
    if (!e) return;
    if (!e.tried && this.count(true) >= this.limits.maxTried) {
      // Demote the stalest tried entry back to hearsay.
      const stale = [...this.entries.values()].filter((x) => x.tried).sort((a, b) => a.lastSuccess - b.lastSuccess)[0];
      if (stale) stale.tried = false;
    }
    // The dial backoff is NOT cleared here: a peer that accepts the handshake and
    // then hangs up (full, evicted us) must not be redialled at once.
    Object.assign(e, { tried: true, id, lastSuccess: now, lastSeen: now });
    this.dirty = true;
  }
  // The connection to `addr` lasted: forget earlier failures.
  markStable(addr) {
    const e = this.entries.get(addr);
    if (e) Object.assign(e, { attempts: 0, nextTry: 0 });
  }
  setAnchors(addrs) {
    this.anchors = addrs.filter((a) => this.entries.has(a)).slice(0, this.limits.maxAnchors);
    this.dirty = true;
  }
  ban(key, until) {
    this.bans.set(key, until);
    this.dirty = true;
  }
  unban(key) {
    if (this.bans.delete(key)) this.dirty = true;
  }
  isBanned(key, now) {
    const until = this.bans.get(key);
    if (until === undefined) return false;
    if (until > now) return true;
    this.bans.delete(key);
    this.dirty = true;
    return false;
  }
  // Addresses offered to a peer that asks: verified ones only, random sample.
  sample(count, now, exclude = new Set()) {
    const good = [...this.entries.values()].filter(
      (e) => e.tried && !exclude.has(e.addr) && !this.isBanned(`ip:${e.host}`, now) && !(e.id && this.isBanned(`id:${e.id}`, now)),
    );
    return shuffle(good, this.rng)
      .slice(0, count)
      .map((e) => e.addr);
  }
}

// Choose up to `want` addresses to dial.
//
// Eclipse resistance, in order:
//  1. anchors (previous long-lived outbound peers) first, so a restart does not
//     hand the whole outbound set to whoever answers first;
//  2. never two outbound peers in one network group (IPv4 /16, IPv6 /32);
//  3. alternate between verified ("tried") and hearsay ("new") entries, so a
//     flood of hearsay cannot crowd out peers this node has actually used;
//  4. the choice inside each class is uniformly random.
// `connected` is the list of currently connected or dialling addresses with
// their direction; inbound peers do not consume outbound diversity slots.
export function selectOutbound({ book, connected = [], connectedIds = new Set(), want, now, rng = Math.random, selfAddrs = new Set() }) {
  const usedGroups = new Set(),
    usedAddrs = new Set(selfAddrs);
  for (const c of connected) {
    usedAddrs.add(c.addr);
    if (c.direction === "outbound") usedGroups.add(netGroup(c.host, c.port));
  }
  const ok = (e) =>
    !usedAddrs.has(e.addr) &&
    e.nextTry <= now &&
    !usedGroups.has(netGroup(e.host, e.port)) &&
    !(e.id && connectedIds.has(e.id)) &&
    !book.isBanned(`ip:${e.host}`, now) &&
    !(e.id && book.isBanned(`id:${e.id}`, now));
  const picked = [];
  const take = (e) => {
    picked.push(e);
    usedAddrs.add(e.addr);
    usedGroups.add(netGroup(e.host, e.port));
  };
  for (const addr of book.anchors) {
    const e = book.get(addr);
    if (picked.length < want && e && ok(e)) take(e);
  }
  const all = [...book.entries.values()];
  const tried = { list: shuffle(all.filter((e) => e.tried), rng), at: 0 },
    fresh = { list: shuffle(all.filter((e) => !e.tried), rng), at: 0 };
  // An entry that is not acceptable now cannot become acceptable later in this
  // selection, so each list is walked once.
  const pull = (pool) => {
    while (pool.at < pool.list.length) {
      const e = pool.list[pool.at++];
      if (ok(e)) return e;
    }
    return null;
  };
  let preferTried = rng() < 0.5;
  while (picked.length < want) {
    const e = preferTried ? (pull(tried) ?? pull(fresh)) : (pull(fresh) ?? pull(tried));
    if (!e) break;
    take(e);
    preferTried = !preferTried;
  }
  return picked;
}

// Choose an inbound peer to disconnect when a new inbound connection arrives
// and the inbound slots are full. Returns null when every candidate is
// protected (the newcomer is then refused instead).
//
// Protected, so that an attacker cannot displace them just by connecting a lot:
// peers the application marks (for example known validators), the best-scored,
// the lowest-latency and the longest-connected peers. Among the rest, the
// youngest peer of the most crowded network group goes.
export function selectEviction(peers, { protectScore = 4, protectLatency = 4, protectAge = 4, isProtected = () => false } = {}) {
  let pool = peers.filter((p) => p.direction === "inbound" && !isProtected(p));
  const protect = (sorted, n) => {
    const keep = new Set(sorted.slice(0, n).map((p) => p.id));
    pool = pool.filter((p) => !keep.has(p.id));
  };
  protect([...pool].sort((a, b) => b.score - a.score || a.connectedAt - b.connectedAt), protectScore);
  protect(
    [...pool].filter((p) => p.rtt != null).sort((a, b) => a.rtt - b.rtt),
    protectLatency,
  );
  protect([...pool].sort((a, b) => a.connectedAt - b.connectedAt), protectAge);
  if (pool.length === 0) return null;
  const groups = new Map();
  for (const p of pool) {
    const g = netGroup(p.ip, 0);
    groups.set(g, [...(groups.get(g) ?? []), p]);
  }
  const crowded = [...groups.values()].sort(
    (a, b) => b.length - a.length || Math.max(...b.map((p) => p.connectedAt)) - Math.max(...a.map((p) => p.connectedAt)),
  )[0];
  return crowded.sort((a, b) => b.connectedAt - a.connectedAt)[0];
}
