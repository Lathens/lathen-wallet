// Glue between the store (js/store/store.mjs) and the statement-v4 ledger.
// This is the ONLY store file that knows the v4 block and journal layout; the
// exact calls a ledger makes are listed in docs/chain/storage-and-sync.md.
//
// Nothing here verifies a proof. deriveBatchV4() is for a block the ledger has
// ALREADY verified (or, in reverifyStoreV4, is about to verify again).
import fs from "node:fs";
import { KIND, KIND_NAMES } from "../v4-codec.mjs";
import { genesisHashV4 } from "../v4-genesis.mjs";
import { suiteOf } from "../statement-suite.mjs";
import { suiteOfMeta } from "./store.mjs";
import {
  LedgerV4,
  genesisTipV4,
  transactionRulesV4,
  blockCommitmentV4,
  registryRootV4,
} from "../v4-ledger.mjs";
import { ValidatorSetTracker } from "../consensus-types.mjs";
import { StoreError } from "./files.mjs";

const HEX32 = /^[0-9a-f]{64}$/;
const jsonCopy = (value) => JSON.parse(JSON.stringify(value));

/** openStore() options for a v4 or v5 genesis; `market` is the market module or null. */
export function storeOptionsV4(genesis, market = null) {
  const suite = suiteOf(genesis),
    genesisHash = suite.genesisHash(genesis),
    options = {
      chainId: genesis.chainId,
      genesisHash,
      domain: suite.genesisDomain(genesis),
      ...(suite.version === 5 ? { statementVersion: 5 } : {}),
      genesisTip: genesisTipV4(genesis.chainId, genesisHash),
      envelopeBytes: genesis.envelopeBytes,
      rootWindowCapacity: genesis.rootWindow + 1,
      market: null,
    },
    leaves = suite.genesisLeaves(genesis);
  // The XLH genesis notes: the first leaves of the tree at height 0 (js/v4-native.mjs).
  if (leaves.length) options.genesisLeaves = leaves;
  if (genesis.market.enabled) {
    if (!market) throw new StoreError("This genesis enables markets: a market module is required");
    options.market = market;
    // Exactly the state LedgerV4 starts from.
    options.initialMarket = market.createMarketState({
      ...genesis.market.parameters,
      maxIntentTtl: genesis.market.maxIntentTtl,
      ...(genesis.market.launchFee.amount !== "0" ? { launchFee: { ...genesis.market.launchFee } } : {}),
    });
  }
  return options;
}

/**
 * The store batch of one VERIFIED block: what LedgerV4 computes in its stage,
 * derived again from the block and the store's own state before the block.
 * A ledger that still holds its stage can fill the batch from it instead
 * (same fields; see the document).
 */
export function deriveBatchV4(block, store) {
  const { transactions: containers, ...header } = block,
    S = suiteOfMeta(store.meta),
    api = store.marketApi,
    batch = { header, transactions: [], tape: [], launches: [], assets: [], fees: [], launched: [] };
  let market = store.market,
    position = store.frontier.size;
  for (const container of containers) {
    const statements = container.journals.map((j) => S.decodeJournal(j)),
      first = statements[0],
      id = S.transactionId(container.journals),
      leaves = statements.flatMap((s) => s.outputs),
      ctx = { height: header.height, time: header.time, chainId: store.meta.chainId, domain: store.meta.domain, txId: id },
      { trade } = transactionRulesV4(statements),
      tx = {
        id,
        kind: first.kind,
        proofs: container.proofs,
        journals: container.journals,
        envelopes: container.envelopes,
        nullifiers: statements.flatMap((s) => s.nullifiers),
        firstPosition: position,
      };
    if (container.launch !== undefined) tx.launch = container.launch;
    if (first.kind === KIND.ISSUANCE) batch.assets.push({ asset: first.issuance_asset, capCommitment: first.issuance_cap });
    else if (first.kind === KIND.LAUNCH) {
      const result = api.applyLaunch(market, { journal: S.market.journal(first, api, market), ctx, params: container.launch }),
        record = jsonCopy(result.public),
        token = typeof record.tokenAsset === "string" && HEX32.test(record.tokenAsset) ? S.market.tokenAsset(record) : null;
      market = result.state;
      tx.marketOp = "launch";
      batch.launches.push({ height: header.height, time: header.time, id, launch: record, ...(S.version === 4 ? {} : { asset: token }) });
      if (token !== null) batch.launched.push(token);
      if (first.value_amount !== "0") batch.fees.push({ asset: first.value_asset, amount: first.value_amount, id });
    } else if (first.kind === KIND.POOL_BUY || first.kind === KIND.POOL_SELL) {
      const result = api.applyPoolIntent(market, {
          journal: S.market.journal(first, api, market),
          ctx: { ...ctx, anchorHeight: store.window.heightOf(first.root) },
        }),
        amount = BigInt(String(result.output.amount)),
        asset = S.market.assetOf(result.output.asset, result.tape),
        commitment = S.ledgerLeaf(asset, amount, first.recipient_binding);
      market = result.state;
      tx.marketOp = "pool";
      leaves.push(commitment);
      batch.tape.push({
        kind: "pool-trade",
        height: header.height,
        time: header.time,
        id,
        trade: jsonCopy(result.tape),
        output: { asset, amount: amount.toString(10), commitment, position: position + 2 },
      });
    }
    if (trade) batch.tape.push({ kind: "exchange", height: header.height, time: header.time, id, trade });
    tx.leaves = leaves;
    position += leaves.length;
    batch.transactions.push(tx);
  }
  if (api) batch.market = market;
  return batch;
}

/** `GET /effects` from the store, identical to LedgerV4.effects(height) per block. */
export function storeEffectsV4(store, from, limit, maxBytes) {
  return store.effects(from, limit, {
    ...(maxBytes ? { maxBytes } : {}),
    decorate(tx, journals) {
      const S = suiteOfMeta(store.meta),
        statements = journals.map((j) => S.decodeJournal(j));
      return { ...tx, kind: KIND_NAMES[tx.kind], anchors: statements.map((s) => s.root), expires: statements[0].expires };
    },
  });
}

/** Applies to `store` every block the ledger has and the store has not. */
export function mirrorLedgerV4(ledger, store) {
  for (let h = store.height + 1; h <= ledger.height; h++) store.applyBlock(deriveBatchV4(ledger.block(h), store));
  return store.height;
}

/** For importSnapshot({ headerCommitment }) and store.audit({ verifyHeader }). */
export const headerCommitmentV4 = (header) => blockCommitmentV4(header);
/**
 * Header verifier for a chain with commit certificates (js/consensus-types.mjs):
 * the commitment must recompute and the certificate must be valid for the
 * validator set in force at the header's height. The verifier starts from the
 * genesis set and follows the quorum-signed set updates it sees in headers
 * verified IN ASCENDING ORDER; a header above a set change it has not seen is
 * refused (fail closed). (Changed by the consensus work when the single block
 * signature was replaced; snapshot import across a validator-set change needs
 * the set carried in the snapshot's `consensus` value - not done yet.)
 */
export const headerVerifierV4 = (genesis) => {
  const sets = new ValidatorSetTracker({
    chainId: genesis.chainId,
    genesisHash: genesisHashV4(genesis),
    validators: genesis.consensus.validators,
    setUpdateDelay: genesis.consensus.params.setUpdateDelay,
  });
  let seen = 0;
  return (header) => {
    try {
      if (blockCommitmentV4(header) !== header.commitment) return false;
      if (header.validatorSetHash !== sets.at(header.height).binding.setHash) return false;
      sets.verifyCertificate(header.certificate, { height: header.height, blockId: header.commitment });
      if (header.setUpdate && header.height > seen && !sets.pendingAt(header.height)) sets.apply(header.setUpdate, header.height);
      seen = Math.max(seen, header.height);
      return true;
    } catch {
      return false;
    }
  };
};

/**
 * Compares the state a restarted ledger would adopt from the store with a
 * live LedgerV4. Returns the list of differing fields (empty = identical).
 */
export function compareWithLedgerV4(store, ledger) {
  const s = store.ledgerState(),
    differ = [],
    same = (name, a, b) => {
      if (JSON.stringify(a) !== JSON.stringify(b)) differ.push(name);
    };
  same("height", s.height, ledger.height);
  same("tip", s.tip, ledger.tip());
  same("tipTime", s.tipTime ?? ledger.genesis.time.genesisTime, ledger.tipTime());
  same("frontier", s.frontier.toJSON(), ledger.frontier.toJSON());
  same("rootWindow", s.rootWindow.toJSON(), ledger.rootWindow.toJSON());
  same("nullifierDigest", s.nullifierDigest.toString("hex"), ledger.nullifierDigest.toString("hex"));
  same("nullifierCount", s.nullifierCount, ledger.nullifiers.size);
  same("noteCount", s.noteCount, ledger.frontier.size);
  same("registryRoot", registryRootV4(s.registry), registryRootV4(ledger.registry));
  same("marketRoot", store.state().marketRoot, ledger.marketRoot());
  same(
    "market",
    store.marketApi ? store.marketApi.serializeMarketState(s.market) : null,
    ledger.marketApi ? ledger.marketApi.serializeMarketState(ledger.market) : null,
  );
  same("assets", [...s.assets.values()], ledger.issuedAssets());
  same("launchedAssets", [...s.launchedAssets].sort(), [...ledger.launchedAssets].sort());
  same(
    "launchFees",
    [...s.launchFees].map(([a, v]) => [a, v.toString()]).sort(),
    [...ledger.launchFees].map(([a, v]) => [a, v.toString()]).sort(),
  );
  same("tapeCount", s.tapeCount, ledger.tape.length);
  same("launchCount", s.launchCount, ledger.launches.length);
  return differ;
}

/**
 * `--reverify`: replays EVERY block of the store through a fresh LedgerV4 in
 * the empty directory `directory`, verifying every proof with `verifier`,
 * and requires the result to equal the store's state. Needs an archive store
 * that starts at genesis (no pruned proofs, no snapshot start).
 */
export async function reverifyStoreV4(store, { genesis, verifier, market = null, directory, onProgress = null }) {
  if (store.base !== 0 || store.prunedBelow > 1)
    throw new StoreError(
      "Full re-verification needs every proof since genesis; this node pruned proofs or started from a snapshot. Fetch the missing blocks from an archive node first.",
    );
  if (fs.existsSync(directory) && fs.readdirSync(directory).length)
    throw new StoreError("Re-verification needs an empty working directory");
  const ledger = await new LedgerV4(genesis, directory, { verifier, market, sync: false }).load();
  try {
    let proofs = 0;
    for (let h = 1; h <= store.height; h++) {
      const block = store.getBlock(h);
      await ledger.apply(block);
      for (const t of block.transactions) proofs += t.proofs.length;
      if (onProgress) onProgress(h, store.height);
    }
    const differ = compareWithLedgerV4(store, ledger);
    if (differ.length) throw new StoreError(`Re-verification reached a different state: ${differ.join(", ")}`);
    return { height: ledger.height, proofs, tip: ledger.tip() };
  } finally {
    ledger.close();
  }
}
