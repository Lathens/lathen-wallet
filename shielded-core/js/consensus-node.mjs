// Lathen BFT v1: the driver that connects the pure consensus core
// (js/consensus-core.mjs) to a network, a ledger ("app"), a write-ahead log,
// a clock and a mempool.
//
// See
// docs/chain/consensus-implementation.md.
//
// Importing this module opens nothing and starts nothing.
//
// The core is called synchronously for every input; the effects it returns go
// into ONE first-in-first-out queue executed by a single asynchronous pump.
// That keeps the order the core relies on: a "wal" effect is durable before
// the "broadcast" that follows it is sent. If a write-ahead-log append fails,
// the node stops (fail-stop); it never sends a message it could not log.
//
// Network interface used (the frozen P2P interface):
//   p2p.subscribe(topic, handler(bytes, peerId) -> "accept" | "ignore" | "reject")
//   p2p.publish(topic, bytes)        topics "tx", "block", "consensus"
//   p2p.request(peerId, method, params, { timeout }),  p2p.handle(method, handler)
//   p2p.peers()
// plus its additive extras: publish(..., { stem: false }) for consensus and
// block messages (only "tx" uses the stem relay), setStatus / on("peer:status")
// through js/p2p-sync.mjs for tip announcements and bounded block ranges.
// A node's own publishes are not delivered back to it: the core processes its
// own votes and proposals locally. Only an exact "accept" is relayed.
// Request methods served: "status" and "blocks.range" { from, limit } ->
// { from, blocks, more } (js/p2p-sync.mjs, certified blocks);
// "consensus.block" { height, blockId } -> a proposed block this node holds;
// "consensus.votes" { height } -> the votes and signed proposals this node
// holds for its current rounds (anti-entropy pull).
//
// Wire messages (JSON, UTF-8):
//   consensus: { k: "vote", ...signed vote, seq } | { k: "proposal", ...signed proposal, block, seq }
//              | { k: "evidence", evidence } | { k: "setUpdate", update }
//   tx:        the transaction container, or { tx, seq } when re-announced
//   block:     a block with its commit certificate
// `seq` is not signed and carries no meaning: gossip layers drop bytes they
// have already seen, so a RE-SENT message needs different bytes. A receiver
// that already holds the vote answers "ignore" and the copy is not relayed.
//
// App interface (js/consensus-app-v4.mjs adapts LedgerV4; the simulation
// harness has a small in-memory one):
//   chainId, genesisHash, params, limits { maxTransactionsPerBlock, maxBlockBytes }
//   height(), validatorSet(height) -> { set }
//   precheck(tx) -> { id, bytes }    cheap, no verification; error.malformed = true for shape errors
//   verify(tx)                       proof verification (async, cached by the app)
//   recheck(tx)                      cheap re-validation against the tip (throws)
//   buildBlock(txs, { evidence, setUpdate }) -> { block | null }
//   validateBlock(block)             full validation of a proposal (throws)
//   commit(block, certificate)       the decided block
//   applyCertified(block)            a block with its certificate (catch-up, gossip)
//   verifyCertified(block) -> bool   synchronous commitment + certificate check
//   blocks(from, limit), transactionsOf(block), transactionIds(block)
//   checkEvidence(evidence), checkSetUpdate(update)   (throw; error.known = true if already recorded)
import { ConsensusCore } from "./consensus-core.mjs";
import { Mempool } from "./consensus-mempool.mjs";
import { evidenceId, mlDsa87Crypto } from "./consensus-types.mjs";
import { attachSync, syncBlocks } from "./p2p-sync.mjs";

export const realClock = Object.freeze({
  now: () => Date.now(),
  setTimeout: (fn, ms) => {
    const handle = setTimeout(fn, ms);
    handle.unref?.();
    return handle;
  },
  clearTimeout: (handle) => clearTimeout(handle),
});
export const NODE_DEFAULTS = Object.freeze({
  statusIntervalMs: 2_000, // height announcement + re-send of own consensus messages
  // A transaction that is still pooled this long after it was admitted (or last re-routed) is
  // handed to ONE more stem peer; it is never announced openly from here (the open fail-safe
  // is the relay layer's randomized embargo, 20 s and more, on every node of the stem path).
  // 3 s: above the usual commit time, so it does not fire for a healthy transaction, and
  // below the 4 s propose timeout, so a second path is tried before round 1 ends.
  txGossipIntervalMs: 3_000,
  txGossipBatch: 4,
  syncBatch: 4, // blocks per "blocks.range" request
  syncLimits: {}, // overrides for js/p2p-sync.mjs SYNC_DEFAULTS (e.g. maxBatchBytes)
  requestTimeoutMs: 10_000,
  maxConcurrentVerifications: 2,
  maxPendingAdmissions: 64,
  maxEvidencePool: 64,
  maxAlarms: 64,
});

export function createConsensusNode({
  app,
  p2p,
  signer = null, // { consensusKey: base64 public key, secretKey } or null (follower)
  wal = null, // FileWal / MemoryWal; REQUIRED with a signer
  clock = realClock,
  random = Math.random, // only picks which peer to ask; seeded in simulations
  crypto = mlDsa87Crypto,
  options = {},
  mempool: mempoolOptions = {},
  log = () => {},
  onFatal = () => {},
  // RESYNC RULE (docs/chain/node-integration.md): while the next height is at or
  // below `resync.floor()`, this validator signs NOTHING NEW - its store lost a
  // block record it may have signed for, so its own disk cannot say what it
  // signed. It follows and syncs like a node without a key. `resync.replay()`
  // may return { height, messages }: votes that ARE in its signing log; those
  // exact messages are re-sent (same bytes as before, never a new signature).
  resync = null,
} = {}) {
  if (!app || !p2p) throw Error("An app and a network are required");
  if (signer && !wal) throw Error("A validator needs a write-ahead log: refusing to sign without one");
  const opt = { ...NODE_DEFAULTS, ...options };
  const maxMessageBytes = app.limits.maxBlockBytes + 1024 * 1024;
  const core = new ConsensusCore({
      chainId: app.chainId,
      genesisHash: app.genesisHash,
      params: app.params,
      signer,
      crypto,
    }),
    mempool = new Mempool(mempoolOptions),
    evidencePool = new Map(), // evidence id -> evidence
    inFlight = new Map(), // transaction id -> admission promise
    timers = new Set(),
    queue = [],
    alarms = [],
    commitListeners = new Set(),
    droppedReasons = new Map(), // transaction id -> why it left the mempool after a block (bounded)
    stats = { commits: 0, proposed: 0, synced: 0 };
  let seq = 0,
    resyncAlarm = null,
    pulling = false,
    pendingSetUpdate = null,
    pumping = false,
    started = false,
    stopped = false,
    syncing = false,
    verifying = 0,
    verifyWaiters = [],
    ticker = null,
    syncHandle = null,
    fatalError = null;

  const encode = (value) => Buffer.from(JSON.stringify(value), "utf8");
  function decode(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length > maxMessageBytes) return null;
    try {
      const value = JSON.parse(Buffer.from(bytes).toString("utf8"));
      return value && typeof value === "object" && !Array.isArray(value) ? value : null;
    } catch {
      return null;
    }
  }
  const peerId = (peer) => (typeof peer === "string" ? peer : peer?.id);
  function alarm(message) {
    if (alarms.length >= opt.maxAlarms) alarms.shift();
    alarms.push({ at: clock.now(), message });
    try {
      log(`[consensus] ALARM: ${message}`);
    } catch {}
  }
  function fatal(error) {
    if (stopped) return;
    fatalError = error;
    stop();
    try {
      onFatal(error);
    } catch {}
  }
  function later(fn, ms) {
    const handle = clock.setTimeout(() => {
      timers.delete(handle);
      if (!stopped) fn();
    }, ms);
    timers.add(handle);
    return handle;
  }
  function publish(topic, value) {
    try {
      p2p.publish(topic, encode(value), { stem: false });
    } catch {}
  }
  // ---- transaction relay ---------------------------------------------------------
  // The exact bytes a pooled transaction travels as (as this node first published or received
  // them): a re-route must send the SAME message, so that every node on the stem recognises
  // it, and the relay layer is told when the transaction is no longer waited for.
  const wires = new Map(); // transaction id -> Buffer
  function relay(id, wire, again) {
    try {
      // Stem first (one peer). `again`: one more stem peer; never an open announcement.
      p2p.publish("tx", wire, again ? { reroute: true } : {});
    } catch {}
  }
  /** Forgets the relay state of every transaction that left the pool (included, refused now, expired). */
  function retireRelayed() {
    for (const [id, wire] of wires) {
      if (mempool.has(id) || inFlight.has(id)) continue;
      wires.delete(id);
      try {
        p2p.retire?.("tx", wire);
      } catch {}
    }
  }
  function announce() {
    try {
      syncHandle?.announce({ height: app.height(), tip: app.tip?.() ?? "" });
    } catch {}
  }

  // ---- the effect queue ------------------------------------------------------
  function dispatch(event) {
    if (stopped || !started) return "ignore";
    const fx = core.handle(event),
      verdict = core.verdict;
    if (fx.length) {
      queue.push(...fx);
      pump();
    }
    return verdict;
  }
  function enqueue(effect) {
    queue.push(effect);
    pump();
  }
  function pump() {
    if (pumping || stopped) return;
    pumping = true;
    (async () => {
      try {
        while (queue.length && !stopped) await run(queue.shift());
      } catch (error) {
        fatal(error);
      } finally {
        pumping = false;
      }
    })();
  }
  async function run(effect) {
    switch (effect.type) {
      case "wal":
        // Durable before anything later in the queue (the broadcast) runs.
        await wal.append(effect.record.height, effect.record);
        break;
      case "broadcast":
        if (effect.message.k === "proposal") stats.proposed++;
        publish("consensus", { ...effect.message, seq: ++seq });
        break;
      case "timer":
        later(() => dispatch({ type: "timeout", height: effect.height, round: effect.round, step: effect.step }), effect.ms);
        break;
      case "build":
        void build(effect);
        break;
      case "validate":
        void validate(effect);
        break;
      case "commit":
        await commitDecided(effect);
        break;
      case "evidence":
        addEvidence(effect.evidence, true);
        break;
      case "fetchBlock":
        void fetchBlock(effect);
        break;
      case "ahead":
        break; // the sender's height is recorded by the topic handler
      case "alarm":
        alarm(effect.message);
        break;
      case "begin":
        await beginHeight();
        break;
      case "external":
        await applyExternal(effect);
        break;
    }
  }

  // ---- heights ----------------------------------------------------------------
  async function beginHeight() {
    const height = app.height() + 1,
      { set } = app.validatorSet(height);
    let records = [],
      canSign = !!signer;
    const floor = signer && resync ? resync.floor() : 0;
    if (signer && height <= floor) {
      // The signing log is not opened and not pruned: nothing may be signed here.
      canSign = false;
      if (resyncAlarm !== floor) {
        resyncAlarm = floor;
        alarm(
          `resync required: this validator signs nothing new until its ledger has reached height ${floor} with certified blocks (its store dropped an unfinished block record); following without voting`,
        );
      }
    } else if (signer) {
      const loaded = wal.load(height);
      records = loaded.records;
      if (loaded.mustNotSign) {
        canSign = false;
        alarm(
          `height ${height} is not above the highest height this key has signed at (${wal.highestHeight}) and its log is not available: following without voting`,
        );
      } else wal.prune(height);
    }
    const fx = core.begin({ height, set, records, canSign, work: hasWork() });
    queue.push(...fx);
  }
  function hasWork() {
    return mempool.size > 0 || includableEvidence().length > 0 || includableSetUpdate() !== null;
  }
  function signalWork() {
    dispatch({ type: "work", available: hasWork() });
  }
  function includableEvidence() {
    const out = [];
    for (const [id, evidence] of evidencePool) {
      try {
        app.checkEvidence(evidence);
        if (out.length < app.params.maxEvidencePerBlock) out.push(evidence);
      } catch {
        evidencePool.delete(id); // recorded, expired or no longer valid
      }
    }
    return out;
  }
  function includableSetUpdate() {
    if (!pendingSetUpdate) return null;
    try {
      app.checkSetUpdate(pendingSetUpdate);
      return pendingSetUpdate;
    } catch {
      pendingSetUpdate = null;
      return null;
    }
  }
  async function build({ height, round }) {
    let block = null;
    try {
      const transactions = mempool.take(app.limits.maxTransactionsPerBlock),
        evidence = includableEvidence(),
        setUpdate = includableSetUpdate();
      try {
        ({ block } = await app.buildBlock(transactions, { evidence, setUpdate }));
      } catch {
        // Never let bad consensus content stop transactions from being proposed.
        ({ block } = await app.buildBlock(transactions, { evidence: [], setUpdate: null }));
      }
    } catch (error) {
      block = null;
      try {
        log(`[consensus] building a proposal failed: ${String(error?.message ?? error).slice(0, 200)}`);
      } catch {}
    }
    dispatch({ type: "built", height, round, block });
  }
  async function validate({ height, blockId, block }) {
    let valid = false;
    try {
      await app.validateBlock(block);
      valid = true;
    } catch {}
    if (valid) {
      // Its transactions are verified now: keep them, so a later proposer can
      // include them even if this proposer's own gossip never arrived.
      for (const transaction of app.transactionsOf(block)) {
        try {
          const { id, bytes } = app.precheck(transaction);
          mempool.add(id, transaction, bytes, clock.now());
        } catch {}
      }
    }
    dispatch({ type: "validated", height, blockId, valid });
  }
  async function commitDecided({ height, block, certificate }) {
    try {
      await app.commit(block, certificate);
    } catch (error) {
      // A storage failure is not a verdict on the block: the node cannot know what
      // reached its disk. Fail-stop; only a restart (store recovery) may decide.
      if (app.halted?.()) return fatal(Error(`the ledger's storage failed while committing height ${height}: ${String(error?.message ?? error).slice(0, 200)}`));
      if (app.height() < height) {
        // Safety over liveness: a block this node's ledger refuses is never
        // applied, whatever a quorum signed. The node stays at this height.
        alarm(
          `the ledger refused the block decided at height ${height}: ${String(error?.message ?? error).slice(0, 200)}`,
        );
        return;
      }
    }
    if (stopped) return;
    stats.commits++;
    await afterCommit({ ...block, certificate }, true);
  }
  async function applyExternal({ block, resolve }) {
    let applied = false;
    try {
      if (block?.height === app.height() + 1) {
        await app.applyCertified(block);
        applied = app.height() === block.height;
      }
    } catch {}
    if (app.halted?.()) {
      resolve?.(false);
      return fatal(Error("the ledger's storage failed while applying a certified block; restart to recover"));
    }
    if (applied && !stopped) {
      stats.synced++;
      await afterCommit(block, false);
    }
    resolve?.(applied);
  }
  async function afterCommit(block, gossipBlock) {
    for (const id of app.transactionIds(block)) mempool.remove(id);
    // A transaction that no longer passes after this block (for example a pool intent whose
    // minimum output the new pool state cannot meet) is dropped; its reason is kept briefly so
    // the node can answer the submitter with it instead of leaving the outcome unknown.
    mempool.revalidate((transaction) => app.recheck(transaction), clock.now(), (id, error) => {
      droppedReasons.set(id, String(error?.message ?? "no longer valid").replace(/[\u0000-\u001f\u007f]+/g, " ").slice(0, 300));
      while (droppedReasons.size > 512) droppedReasons.delete(droppedReasons.keys().next().value);
    });
    retireRelayed();
    if (gossipBlock) publish("block", block);
    announce();
    for (const listener of commitListeners) {
      try {
        listener(block);
      } catch {}
    }
    await beginHeight();
  }
  async function fetchBlock({ height, blockId }) {
    for (const peer of safePeers()) {
      if (stopped || core.height !== height) return;
      try {
        const block = await p2p.request(peer, "consensus.block", { height, blockId }, { timeout: opt.requestTimeoutMs });
        if (block && typeof block === "object" && block.commitment === blockId) {
          dispatch({ type: "block", height, block });
          return;
        }
      } catch {}
    }
  }
  /**
   * Anti-entropy: ask one peer for the votes and proposals it holds at this
   * height and feed them to the core as ordinary messages (each signature is
   * verified there). Gossip alone is not enough: a message lost on the way,
   * or the second vote of an equivocator that a peer rightly did not relay,
   * would otherwise never arrive.
   */
  async function pull() {
    if (pulling || stopped) return;
    const peers = safePeers();
    if (!peers.length) return;
    pulling = true;
    try {
      const height = core.height,
        peer = peers[Math.floor(random() * peers.length)],
        held = await p2p.request(peer, "consensus.votes", { height }, { timeout: opt.requestTimeoutMs });
      if (stopped || !held || held.height !== core.height) return;
      if (Array.isArray(held.votes))
        for (const vote of held.votes.slice(0, 4096)) dispatch({ type: "message", message: { k: "vote", ...vote } });
      if (Array.isArray(held.proposals))
        for (const proposal of held.proposals.slice(0, 8)) {
          if (!proposal || core.height !== height || core.hasProposal(proposal.round)) continue;
          let block = core.blockOf(proposal.blockId);
          if (!block) {
            try {
              block = await p2p.request(peer, "consensus.block", { height, blockId: proposal.blockId }, { timeout: opt.requestTimeoutMs });
            } catch {
              block = null;
            }
          }
          if (block && !stopped) dispatch({ type: "message", message: { k: "proposal", ...proposal, block } });
        }
    } catch {
    } finally {
      pulling = false;
    }
  }
  function safePeerHeights() {
    try {
      return (p2p.peers() ?? []).map((peer) => peer?.height).filter(Number.isSafeInteger);
    } catch {
      return [];
    }
  }
  function safePeers() {
    try {
      return (p2p.peers() ?? []).map(peerId).filter((id) => typeof id === "string");
    } catch {
      return [];
    }
  }

  // ---- catch-up ---------------------------------------------------------------
  // Transport: the sync primitives of js/p2p-sync.mjs ("blocks.range" in
  // bounded batches, tip announcements). Validity: every block goes through
  // applyCertified() - its certificate is verified against the validator set
  // in force at that height and the block is replayed through the ledger.
  function external(block) {
    return new Promise((resolve) => enqueue({ type: "external", block, resolve }));
  }
  const sleep = (ms) => new Promise((resolve) => later(resolve, ms));
  async function sync() {
    if (syncing || stopped) return;
    syncing = true;
    try {
      await syncBlocks(p2p, {
        from: app.height() + 1,
        rng: random,
        sleep,
        limits: { maxBlocksPerRequest: opt.syncBatch, requestTimeoutMs: opt.requestTimeoutMs, ...opt.syncLimits },
        async onBlocks(blocks) {
          let applied = 0;
          for (const block of blocks) {
            if (stopped) throw Object.assign(Error("stopped"), { applied });
            if (block?.height <= app.height()) {
              applied++; // committed meanwhile by consensus or gossip
              continue;
            }
            if (!(await external(block))) throw Object.assign(Error("Block refused"), { applied });
            applied++;
          }
        },
      });
    } catch {
    } finally {
      syncing = false;
    }
  }
  function noteHeight(peer, height) {
    if (Number.isSafeInteger(height) && height > app.height()) void sync();
  }

  // ---- mempool admission --------------------------------------------------------
  async function verifySlot() {
    if (verifying >= opt.maxConcurrentVerifications) await new Promise((resolve) => verifyWaiters.push(resolve));
    verifying++;
  }
  function releaseSlot() {
    verifying--;
    verifyWaiters.shift()?.();
  }
  /**
   * Admission: cheap pre-checks (shape, sizes, public rules on the claimed
   * journals, duplicates, capacity) BEFORE the proof is verified; then the
   * verifier; then the pool and gossip. Resolves { id, status } with status
   * "added" | "duplicate" | "stale" (the ledger refuses it by now, typically because it
   * was included in a block while it was being verified); rejects with the reason otherwise.
   */
  async function submitTransaction(transaction, { gossip = true, wire = null } = {}) {
    if (stopped) throw Error("Node stopped");
    const { id, bytes } = app.precheck(transaction);
    if (mempool.has(id)) return { id, status: "duplicate" };
    if (inFlight.has(id)) return inFlight.get(id);
    if (!mempool.room(bytes, clock.now())) throw Object.assign(Error("Mempool full"), { busy: true });
    if (inFlight.size >= opt.maxPendingAdmissions) throw Object.assign(Error("Too many transactions being verified"), { busy: true });
    const admission = (async () => {
      await verifySlot();
      try {
        await app.verify(transaction);
      } finally {
        releaseSlot();
      }
      // Verification takes time (0.3 s and more with the genuine verifier). The block that
      // carries this very transaction may have been committed meanwhile: the pre-check above
      // passed before that, and the commit's own clean-up of the pool ran before this entry
      // existed. A transaction the ledger now refuses must not enter the pool: it would start
      // a round that can propose nothing, and this validator would sign a nil prevote for it.
      try {
        app.recheck(transaction);
      } catch {
        return { id, status: "stale" };
      }
      const status = mempool.add(id, transaction, bytes, clock.now());
      if (status === "full") throw Object.assign(Error("Mempool full"), { busy: true });
      if (status === "added") {
        wires.set(id, wire ?? Buffer.from(encode(transaction)));
        if (gossip) relay(id, wires.get(id), false);
        signalWork();
      }
      return { id, status };
    })();
    inFlight.set(id, admission);
    try {
      return await admission;
    } finally {
      inFlight.delete(id);
    }
  }
  function addEvidence(evidence, gossip) {
    let id;
    try {
      id = evidenceId(evidence);
    } catch {
      return "reject";
    }
    if (evidencePool.has(id)) return "ignore";
    try {
      app.checkEvidence(evidence);
    } catch (error) {
      return error?.known ? "ignore" : "reject";
    }
    if (evidencePool.size >= opt.maxEvidencePool) evidencePool.delete(evidencePool.keys().next().value);
    evidencePool.set(id, evidence);
    if (gossip) publish("consensus", { k: "evidence", evidence });
    signalWork();
    return "accept";
  }
  /** A quorum-signed validator-set update, to be proposed in a block. Throws if it is not valid now. */
  function submitSetUpdate(update, { gossip = true } = {}) {
    app.checkSetUpdate(update);
    pendingSetUpdate = update;
    if (gossip) publish("consensus", { k: "setUpdate", update });
    signalWork();
  }

  // ---- topics and requests -------------------------------------------------------
  function onConsensus(bytes, from) {
    const message = decode(bytes);
    if (!message) return "reject";
    if (message.k === "evidence") return addEvidence(message.evidence, false);
    if (message.k === "setUpdate") {
      try {
        if (pendingSetUpdate && JSON.stringify(pendingSetUpdate) === JSON.stringify(message.update)) return "ignore";
        submitSetUpdate(message.update, { gossip: false });
        return "accept";
      } catch {
        return "ignore";
      }
    }
    if (Number.isSafeInteger(message.height) && message.height > core.height) noteHeight(peerId(from), message.height - 1);
    return dispatch({ type: "message", message });
  }
  async function onTransaction(bytes) {
    const message = decode(bytes);
    if (!message) return "reject";
    const transaction =
      Object.keys(message).length === 2 && "tx" in message && "seq" in message ? message.tx : message;
    try {
      const { status } = await submitTransaction(transaction, { gossip: false, wire: Buffer.from(bytes) });
      return status === "added" ? "accept" : "ignore";
    } catch (error) {
      return error?.malformed || error?.verifier ? "reject" : "ignore";
    }
  }
  function onBlock(bytes, from) {
    const block = decode(bytes);
    if (!block || !Number.isSafeInteger(block.height)) return "reject";
    if (block.height <= app.height()) return "ignore";
    if (block.height > app.height() + 1) {
      noteHeight(peerId(from), block.height);
      return "ignore";
    }
    if (!app.verifyCertified(block)) return "reject";
    enqueue({ type: "external", block, resolve: null });
    return "accept";
  }
  function serveBlock(params) {
    if (!Number.isSafeInteger(params?.height) || typeof params.blockId !== "string") throw Error("Invalid request");
    return params.height === core.height ? core.blockOf(params.blockId) : null;
  }
  function serveVotes(params) {
    return Number.isSafeInteger(params?.height) && params.height === core.height ? core.snapshot() : null;
  }
  function tick() {
    if (stopped) return;
    announce();
    dispatch({ type: "resend" });
    // Under the resync floor the core has no key; votes this validator already
    // logged for the height it stopped at are re-sent unchanged.
    const replay = signer && resync && app.height() + 1 <= resync.floor() ? resync.replay?.() : null;
    if (replay && replay.height === app.height() + 1)
      for (const message of replay.messages) publish("consensus", { k: "vote", ...message, seq: ++seq });
    void pull();
    const now = clock.now();
    if (mempool.expire(now) > 0) signalWork();
    retireRelayed();
    // A transaction that is STILL pooled after the interval is RE-ROUTED: the relay layer hands
    // the same message to one more stem peer (and replaces a stem peer that may be swallowing
    // what it is given). It is not announced openly: an open announcement a few seconds after
    // submission, made only by the node that holds the transaction first, would name that node.
    // Every node that holds it, origin or relay, does the same, so the two cannot be told apart
    // by it. A transaction that is already public is announced again to peers that lack it.
    for (const entry of mempool.dueForGossip(now, opt.txGossipIntervalMs, opt.txGossipBatch)) {
      const wire = wires.get(entry.id);
      if (wire) relay(entry.id, wire, true);
    }
    if (safePeerHeights().some((height) => height > app.height())) void sync();
    ticker = later(tick, opt.statusIntervalMs);
  }

  function start() {
    if (started) throw Error("Consensus node already started");
    started = true;
    p2p.subscribe("consensus", onConsensus);
    p2p.subscribe("tx", onTransaction);
    p2p.subscribe("block", onBlock);
    syncHandle = attachSync(p2p, {
      getStatus: () => ({ height: app.height(), tip: app.tip?.() ?? "" }),
      getBlocks: (from, limit) => (from < 1 ? [] : app.blocks(from, Math.min(limit, opt.syncBatch))),
      onTip: (peer, { height }) => noteHeight(peer, height),
      limits: { maxBlocksPerRequest: opt.syncBatch, ...opt.syncLimits },
    });
    announce();
    p2p.handle("consensus.block", serveBlock);
    p2p.handle("consensus.votes", serveVotes);
    enqueue({ type: "begin" });
    ticker = later(tick, opt.statusIntervalMs);
  }
  function stop() {
    stopped = true;
    try {
      syncHandle?.detach();
    } catch {}
    for (const handle of timers) clock.clearTimeout(handle);
    timers.clear();
    queue.length = 0;
    for (const waiter of verifyWaiters.splice(0)) waiter();
  }

  return {
    core,
    mempool,
    start,
    stop,
    submitTransaction,
    submitSetUpdate,
    submitEvidence: (evidence) => addEvidence(evidence, true),
    /** Why a transaction this node had admitted was dropped from its mempool after a block, or null. */
    droppedReason: (id) => droppedReasons.get(id) ?? null,
    onCommit(listener) {
      commitListeners.add(listener);
      return () => commitListeners.delete(listener);
    },
    evidence: () => [...evidencePool.values()],
    alarms: () => alarms.slice(),
    get fatalError() {
      return fatalError;
    },
    get stopped() {
      return stopped;
    },
    status() {
      return {
        ...core.status(),
        committedHeight: app.height(),
        validator: core.index >= 0,
        resyncFloor: signer && resync ? resync.floor() : 0,
        mempool: mempool.size,
        mempoolBytes: mempool.bytes,
        evidence: evidencePool.size,
        pendingSetUpdate: pendingSetUpdate !== null,
        syncing,
        alarms: alarms.length,
        ...stats,
      };
    },
  };
}
