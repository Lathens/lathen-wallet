// TEST DOUBLE. A minimal in-process stand-in for the v5 node's HTTP API (routes as the v4 node:
// /protocol, /headers, /effects, /pools, /pools/<id>, POST /transactions), built from the v5
// codec, the Poseidon2 tree and the ASSUMED header format of js/wallet-core/chain.mjs.
// It exists only so the wallet can be tested before the V5-LEDGER agent's node lands. It is
// not a ledger: one transaction per block, no persistence, no consensus, and it accepts the
// TEST-ONLY stub proof through an explicitly injected test verifier.
import http from "node:http";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  validateStatement, decodeJournal, envelopeHash, transactionId, noteLeaf, KIND, ZERO32, NATIVE_ASSET_ID, hexToBytes, base64ToBytes, bytesToBase64, chainIdFromSeed, isCanonicalDigest,
} from "../../js/v5-codec.mjs";
import { Frontier } from "../../js/wallet-core/tree.mjs";
import { quietConsensusRoot, blockCommitment, genesisHash, genesisTip, genesisLeaves, validatorSet, precommitPreimage, PRECOMMIT_CONTEXT, foldNullifier, validatorId, txBodyHash, transactionsRootOf } from "../../js/wallet-core/chain.mjs";
import { launchIds, validateLaunchParams, readPool, computeTrade } from "../../js/wallet-core/market.mjs";
import { genesisAllocationEntry } from "../../js/wallet-core/note.mjs";
import { platformRandom, sha256 } from "../../js/wallet-core/crypto.mjs";
import { utf8, bytesToHex, canonical } from "../../js/wallet-core/bytes.mjs";
import { TEST_ONLY_STUB_PROVER } from "../../js/wallet-core/prover.mjs";

/** The node-side TEST verifier: accepts the stub proof only. Injected explicitly. */
export const TEST_VERIFIER = (journal, proof) => TEST_ONLY_STUB_PROVER.verify(journal, proof);

/** Genesis with `validators` deterministic ML-DSA-87 keys and native allocations to receiving cards. */
export function makeGenesis({ validators = 1, allocations = [], seed = "fake", market = true, launchFee = null, rootWindow = 64, expiryMax = 1000 } = {}) {
  const chainId = chainIdFromSeed(utf8("lathen-v5-test-chain/" + seed));
  const keys = Array.from({ length: validators }, (_, i) => ml_dsa87.keygen(sha256(utf8(`fake-validator/${seed}/${i}`))));
  const entries = keys
    .map((k) => ({ k, id: validatorId(k.publicKey) }))
    .sort((a, b) => (a.id < b.id ? -1 : 1));
  const genesis = {
    format: "lathen-genesis/v5", version: 5, statementVersion: 5, chainId, circuitId: ZERO32, proofSuite: "TEST-ONLY-stub",
    noteEncryptionSuite: "ML-KEM-1024/HKDF-SHA512/AES-256-GCM", envelopeBytes: 3680, treeDepth: 32, rootWindow, expiryMax,
    limits: { maxTransactionsPerBlock: 8 }, fees: { policy: "zero" },
    market: { enabled: market, maxIntentTtl: 64, quoteAsset: NATIVE_ASSET_ID, launchFee: launchFee ?? { asset: ZERO32, amount: "0" } },
    time: { genesisTime: 1 },
    consensus: { validators: entries.map(({ k }) => ({ consensusKey: bytesToBase64(k.publicKey), governanceKey: bytesToBase64(k.publicKey), power: 1 })) },
    native: { ticker: "XLH", decimals: 8, allocation: allocations.map(({ to, amount }) => genesisAllocationEntry(to, chainId, amount, platformRandom)) },
  };
  return { genesis, secretKeys: entries.map(({ k }) => k.secretKey) };
}

export class FakeNodeV5 {
  constructor({ genesis, secretKeys, verifier = TEST_VERIFIER, signers = null }) {
    this.genesis = genesis;
    this.secretKeys = secretKeys;
    this.verifier = verifier;
    this.chainId = genesis.chainId;
    this.gHash = genesisHash(genesis);
    this.set = validatorSet(this.chainId, genesis.consensus.validators);
    this.signers = signers ?? secretKeys.map((_, i) => i);
    this.frontier = new Frontier();
    this.nullifiers = new Set();
    this.commitments = new Set();
    this.issued = new Set();
    this.blocks = [];
    this.pools = new Map();
    this.tape = [];
    this.time = 1000;
    this.hold = false; // accept submissions but do not include them
    this.held = [];
    this.dropNextAnswer = false; // include, but answer as if the connection broke
    this.submissions = 0;
    for (const e of genesisLeaves(genesis)) {
      this.frontier.append(e.leaf);
      this.commitments.add(e.leaf);
    }
    this.roots = [{ height: 0, root: this.frontier.rootHex() }];
    this.nullifierDigest = ZERO32;
    this.nullifierCount = 0;
  }
  get height() {
    return this.blocks.length;
  }
  tip() {
    return this.blocks.length ? this.blocks.at(-1).header.commitment : genesisTip(this.chainId, this.gHash);
  }
  /** Validates one container against the state; returns { effects, apply } or throws Error(reason). */
  check(container) {
    const next = this.height + 1,
      { proofs, journals, envelopes } = container ?? {};
    if (!Array.isArray(proofs) || !Array.isArray(journals) || proofs.length !== journals.length || ![1, 2].includes(proofs.length) || !Array.isArray(envelopes)) throw Error("Malformed transaction");
    const st = journals.map((j, k) => {
      let s;
      try {
        s = validateStatement(j);
      } catch (e) {
        throw Error("Statement rejected: " + e.message);
      }
      if (!this.verifier(hexToBytes(j), base64ToBytes(proofs[k]))) throw Error("Proof verification failed");
      return s;
    });
    for (const s of st) {
      if (s.chain !== this.chainId || s.domain !== this.domainOf()) throw Error("Wrong chain or genesis domain");
      const w = this.roots.filter((r) => r.height >= this.height - this.genesis.rootWindow);
      if (!w.some((r) => r.root === s.root)) throw Error("Unaccepted or stale root");
      const e = Number(s.expires);
      if (e < next || e > next - 1 + this.genesis.expiryMax) throw Error("Transaction expired or expiry out of range");
      if (s.fee_amount !== "0") throw Error("Fees are not enabled");
    }
    const pair = st.length === 2;
    if (pair) {
      const [a, b] = st;
      if (![KIND.EXCHANGE_PRIVATE, KIND.EXCHANGE_PUBLIC].includes(a.kind) || a.kind !== b.kind) throw Error("Paired proofs must be exchange halves");
      if (a.role !== 0 || b.role !== 1 || a.exchange_binding !== b.exchange_binding || a.expires !== b.expires || a.swap_amount_a !== b.swap_amount_a || a.swap_asset_a !== b.swap_asset_a || a.swap_amount_b !== b.swap_amount_b || a.swap_asset_b !== b.swap_asset_b)
        throw Error("Mismatched exchange halves");
    } else if ([KIND.EXCHANGE_PRIVATE, KIND.EXCHANGE_PUBLIC].includes(st[0].kind)) throw Error("Exchange half requires its counterpart");
    const s0 = st[0],
      pool = s0.kind === KIND.POOL_BUY || s0.kind === KIND.POOL_SELL;
    if (envelopes.length !== 2 * st.length + (pool ? 1 : 0)) throw Error("Output envelope binding mismatch");
    st.forEach((s, k) => {
      for (const j of [0, 1]) if (envelopeHash(this.chainId, j, envelopes[2 * k + j], 3680) !== s.envelopes[j]) throw Error("Output envelope binding mismatch");
    });
    if (pool && envelopeHash(this.chainId, 2, envelopes[2], 3680) !== s0.market_envelope) throw Error("Output envelope binding mismatch");
    const nulls = st.flatMap((s) => s.nullifiers),
      leaves = st.flatMap((s) => s.outputs);
    if (new Set(nulls).size !== nulls.length || nulls.some((n) => this.nullifiers.has(n))) throw Error("Nullifier already spent or repeated");
    if (new Set(leaves).size !== leaves.length || leaves.some((c) => this.commitments.has(c) || c === ZERO32)) throw Error("Invalid output commitment or full note tree");
    let output = null,
      poolUpdate = null,
      launch = null;
    if (s0.kind === KIND.ISSUANCE && (this.issued.has(s0.issuance_asset) || s0.issuance_asset === NATIVE_ASSET_ID)) throw Error("Asset already issued or invalid public cap");
    if (pool) {
      const p = this.pools.get(s0.market_ref);
      if (!p) throw Error("Pool intent rejected by market rules: E_POOL");
      const pr = readPool(p),
        side = s0.kind === KIND.POOL_BUY ? "buy" : "sell";
      if (s0.value_asset !== (side === "buy" ? pr.quoteAsset : pr.tokenDigest)) throw Error("Pool intent rejected by market rules: E_ASSET");
      if (Number(s0.expires) - this.height > this.genesis.market.maxIntentTtl) throw Error("Pool intent window out of range");
      let c;
      try {
        c = computeTrade(pr, side, BigInt(s0.value_amount));
      } catch (e) {
        throw Error("Pool intent rejected by market rules: " + e.code);
      }
      if (c.amountOut < BigInt(s0.min_out)) throw Error("Pool intent rejected by market rules: E_SLIPPAGE");
      const asset = side === "buy" ? pr.tokenDigest : pr.quoteAsset;
      output = { asset, amount: c.amountOut.toString() };
      leaves.push(noteLeaf(s0.recipient_binding, asset, c.amountOut));
      poolUpdate = { ...p, tokenReserve: c.next.tokenReserve.toString(), quoteReserve: c.next.quoteReserve.toString(), virtualQuote: c.next.virtualQuote.toString(), protocolFees: c.next.protocolFees.toString(), burned: (c.next.burned ?? 0n).toString(), phase: c.next.phase ? "graduated" : "curve", sequence: String(Number(p.sequence) + 1) };
    }
    if (s0.kind === KIND.LAUNCH) {
      if (!container.launch) throw Error("Launch parameters required");
      const v = validateLaunchParams(container.launch),
        ids = launchIds(this.chainId, container.launch),
        fee = this.genesis.market.launchFee;
      if (ids.paramsHash !== s0.market_ref || s0.value_amount !== fee.amount || (fee.amount !== "0" && s0.value_asset !== fee.asset)) throw Error("Launch fee or launch reference mismatch");
      if (this.pools.has(ids.poolId)) throw Error("Launch rejected by market rules: E_EXISTS");
      launch = { poolId: ids.poolId, tokenAsset: ids.tokenAsset, params: container.launch, tokenReserve: v.curveSupply.toString(), quoteReserve: "0", virtualQuote: v.virtualQuote.toString(), protocolFees: "0", burned: "0", phase: "curve", sequence: "0" };
    } else if (container.launch !== undefined) throw Error("Unexpected launch parameters");
    const id = transactionId(journals),
      kind = s0.kind;
    return {
      effects: { id, kind, leaves, envelopes: [...envelopes], nullifiers: nulls },
      output,
      apply: () => {
        for (const n of nulls) this.nullifiers.add(n);
        for (const c of leaves) this.commitments.add(c);
        if (kind === KIND.ISSUANCE) this.issued.add(s0.issuance_asset);
        if (poolUpdate) this.pools.set(poolUpdate.poolId, poolUpdate);
        if (launch) this.pools.set(launch.poolId, launch);
      },
      body: txBodyHash(container),
    };
  }
  domainOf() {
    return (this._domain ??= decodeDomain(this.chainId, this.gHash));
  }
  /** Seals one block with these checked transactions. */
  seal(checked) {
    for (const c of checked) c.apply();
    const leaves = checked.flatMap((c) => c.effects.leaves),
      nulls = checked.flatMap((c) => c.effects.nullifiers);
    for (const l of leaves) this.frontier.append(l);
    for (const n of nulls) this.nullifierDigest = foldNullifier(this.nullifierDigest, n);
    this.nullifierCount += nulls.length;
    this.time += 1000;
    const height = this.height + 1,
      header = {
        version: 4, chain: this.chainId, genesis: this.gHash, height, previous: this.tip(), time: this.time,
        transactionsRoot: transactionsRootOf(checked.map((c) => c.body)), transactionCount: checked.length,
        noteRoot: this.frontier.rootHex(), noteCount: this.frontier.size, nullifierDigest: this.nullifierDigest, nullifierCount: this.nullifierCount,
        marketRoot: bytesToHex(sha256(utf8(canonical([...this.pools.values()])))), registryRoot: ZERO32, validatorSetHash: this.set.setHash, consensusRoot: quietConsensusRoot(this.set.setHash), evidence: [], setUpdate: null,
      };
    header.commitment = blockCommitment(header);
    const pre = precommitPreimage(this.chainId, this.gHash, this.set.setHash, height, 0, header.commitment),
      context = utf8(PRECOMMIT_CONTEXT),
      order = this.signers.map((i) => i).sort((a, b) => a - b);
    header.certificate = { height, round: 0, blockId: header.commitment, setHash: this.set.setHash, signers: order, signatures: order.map((i) => bytesToBase64(ml_dsa87.sign(pre, this.secretKeys[i], { context }))) };
    for (const c of checked) if (c.output) this.tape.push({ seq: this.tape.length + 1, kind: "pool-trade", height, id: c.effects.id, output: { ...c.output, commitment: c.effects.leaves[2] } });
    this.blocks.push({ header, effects: { height, commitment: header.commitment, transactions: checked.map((c) => c.effects) } });
    this.roots.push({ height, root: header.noteRoot });
    return height;
  }
  submit(container) {
    this.submissions++;
    const checked = this.check(container);
    if (this.hold) {
      this.held.push(container);
      return { id: checked.effects.id, held: true };
    }
    const height = this.seal([checked]);
    return { id: checked.effects.id, height };
  }
  /** Includes held submissions (each re-checked) in one block. */
  release() {
    const list = this.held.splice(0);
    const checked = [];
    for (const c of list)
      try {
        checked.push(this.check(c));
      } catch {
        /* dropped */
      }
    if (checked.length) this.seal(checked);
    return checked.length;
  }
  /** An empty block (time passes, heights move). */
  tick(n = 1) {
    for (let i = 0; i < n; i++) this.seal([]);
  }
  route(method, url, body) {
    const u = new URL(url, "http://x"),
      p = u.pathname,
      q = (k, d) => (u.searchParams.has(k) ? Number(u.searchParams.get(k)) : d);
    if (method === "GET" && p === "/protocol") return [200, { statementVersion: 5, chainId: this.chainId, height: this.height, rootWindow: this.genesis.rootWindow }];
    if (method === "GET" && p === "/headers") {
      const from = q("from", 1), limit = Math.min(q("limit", 16), 512);
      return [200, this.blocks.slice(from - 1, from - 1 + limit).map((b) => b.header)];
    }
    if (method === "GET" && p === "/effects") {
      const from = q("from", 1), limit = Math.min(q("limit", 16), 64);
      return [200, this.blocks.slice(from - 1, from - 1 + limit).map((b) => b.effects)];
    }
    if (method === "GET" && p === "/tape") {
      const after = q("after", 0), limit = Math.min(q("limit", 512), 512), page = this.tape.filter((e) => e.seq > after).slice(0, limit);
      return [200, { trades: page, more: this.tape.filter((e) => e.seq > after).length > page.length }];
    }
    if (method === "GET" && p === "/pools") return [200, { pools: [...this.pools.values()] }];
    const m = /^\/pools\/([0-9a-f]{64})$/.exec(p);
    if (method === "GET" && m) return this.pools.has(m[1]) ? [200, this.pools.get(m[1])] : [404, { error: "Unknown pool" }];
    if (method === "POST" && p === "/transactions") {
      try {
        const r = this.submit(body);
        if (this.dropNextAnswer) {
          this.dropNextAnswer = false;
          return [599, null];
        }
        return [200, r];
      } catch (e) {
        return [400, { error: e.message }];
      }
    }
    return [404, { error: "Not found" }];
  }
  /** An in-process fetch (no socket). */
  fetch = async (url, init = {}) => {
    const [status, data] = this.route(init.method ?? "GET", url, init.body ? JSON.parse(init.body) : undefined);
    if (status === 599) throw new TypeError("Failed to fetch");
    const text = data === null ? "" : JSON.stringify(data);
    return { status, ok: status >= 200 && status < 300, text: async () => text, json: async () => data };
  };
  /** Real HTTP on loopback, with CORS for the listed browser origins (browser tests). */
  listen(port = 0, { allowOrigins = [] } = {}) {
    const server = http.createServer(async (req, res) => {
      const origin = req.headers.origin,
        cors = origin && allowOrigins.includes(origin) ? { "Access-Control-Allow-Origin": origin, Vary: "Origin" } : {};
      if (req.method === "OPTIONS") {
        res.writeHead(cors["Access-Control-Allow-Origin"] ? 204 : 403, { ...cors, "Access-Control-Allow-Methods": "GET, POST", "Access-Control-Allow-Headers": "Content-Type", "Access-Control-Max-Age": "60" });
        return res.end();
      }
      const chunks = [];
      for await (const c of req) chunks.push(c);
      let body;
      try {
        body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : undefined;
      } catch {
        body = undefined;
      }
      const [status, data] = this.route(req.method, req.url, body);
      if (status === 599) return req.socket.destroy();
      res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", ...cors });
      res.end(JSON.stringify(data));
    });
    return new Promise((resolve) => server.listen(port, "127.0.0.1", () => resolve(server)));
  }
}
import { statementDomain } from "../../js/v5-codec.mjs";
function decodeDomain(chainId, gHash) {
  return statementDomain(chainId, gHash);
}
export { decodeJournal, isCanonicalDigest };
