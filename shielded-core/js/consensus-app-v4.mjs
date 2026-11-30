// Adapter: a loaded LedgerV4 as the "app" of js/consensus-node.mjs.
//
// Every consensus decision about validity is the
// ledger's: a validator prevotes for a proposal only after
// ledger.validateBlock() - header, deterministic order, every proof through
// the injected verifier, market settlement, roots, evidence, set update.
import { blockCommitmentV4, isVerifierFailureV4 } from "./v4-ledger.mjs";
import { P2PError } from "./p2p-wire.mjs";

export function consensusAppV4(ledger, { maxSyncBytes = 64 * 1024 * 1024 } = {}) {
  return {
    chainId: ledger.chainId,
    genesisHash: ledger.genesisHash,
    params: ledger.consensusParams,
    limits: {
      maxTransactionsPerBlock: ledger.limits.maxTransactionsPerBlock,
      maxBlockBytes: ledger.limits.maxBlockBytes,
    },
    height: () => ledger.height,
    /** True when a write to the ledger's storage failed: nothing more can be committed before a restart. */
    halted: () => ledger.halted === true,
    validatorSet: (height) => ledger.validatorSetAt(height),
    precheck(transaction) {
      let checked;
      try {
        checked = ledger.container(transaction);
      } catch (error) {
        throw Object.assign(error, { malformed: true });
      }
      return { id: ledger.prevalidate(transaction).id, bytes: checked.bytes };
    },
    async verify(transaction) {
      try {
        await ledger.checkTransaction(transaction);
      } catch (error) {
        if (isVerifierFailureV4(error)) error.verifier = true;
        throw error;
      }
    },
    recheck: (transaction) => ledger.prevalidate(transaction),
    buildBlock: (transactions, extra) => ledger.buildBlock(transactions, extra),
    validateBlock: (block) => ledger.validateBlock(block),
    commit: (block, certificate) => ledger.commitDecided(block, certificate),
    applyCertified: (block) => ledger.apply(block),
    verifyCertified(block) {
      try {
        if (blockCommitmentV4(block) !== block.commitment || block.height > ledger.height + 1) return false;
        ledger.sets.verifyCertificate(block.certificate, { height: block.height, blockId: block.commitment });
        return true;
      } catch {
        return false;
      }
    },
    /**
     * Certified full blocks for a peer that is catching up. A node that pruned
     * the proofs of that range, or started from a snapshot above it, answers
     * with an ERROR (the requester then asks another peer): never with an empty
     * or shifted list, which would look like a peer serving a wrong chain.
     */
    blocks(from, limit) {
      const unavailable = () =>
        new P2PError("EPRUNED", "This node does not hold full blocks (with proofs) for that range; ask an archive node");
      if (from <= ledger.height && from <= ledger.base) throw unavailable();
      try {
        return ledger.blocks(from, limit, maxSyncBytes);
      } catch (error) {
        if (error?.name === "PrunedError") throw unavailable();
        throw error;
      }
    },
    transactionsOf: (block) => block.transactions,
    // The ledger's statement suite: v4 or v5 transaction ids (Lathen/v4|v5/transaction).
    transactionIds: (block) => block.transactions.map((t) => ledger.suite.transactionId(t.journals)),
    checkEvidence: (evidence) => ledger.checkEvidence(evidence),
    checkSetUpdate: (update) => ledger.checkSetUpdate(update),
  };
}
