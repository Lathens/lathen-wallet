// Entry point of the isomorphic wallet core. Zero Node-only imports: the web wallet loads this
// file (and everything it imports) unchanged in a Web Worker; the Node wallet imports it too.
//
//   const session = await unlockWallet({ phrase, genesis, storage, random, http, prover, nodeUrl })
//   session.wallet          the WalletCore (sync, pay, exchange, launch, pool trades, …)
//   session.lock()          wipes the key bytes held by this session
import { phraseSeed, generatePhrase, phraseToEntropy, entropyToPhrase, isValidPhrase, completions, isWord, PhraseError } from "./phrase.mjs";
import { deriveKeys, wipeKeys, deriveDigest, LABELS } from "./keys.mjs";
import { WalletCore, mergeRecords, DISCLOSURES, DEFAULT_SLIPPAGE_BPS, MAX_SLIPPAGE_BPS } from "./wallet.mjs";
import { makeReceivingKey } from "./note.mjs";
import { platformRandom } from "./crypto.mjs";

export * as phrase from "./phrase.mjs";
export * as vault from "./vault.mjs";
export * as note from "./note.mjs";
export * as address from "./address.mjs";
export * as receiveKey from "./receive-key.mjs";
export * as invoices from "./invoices.mjs";
export * as market from "./market.mjs";
export * as amount from "./amount.mjs";
export * as chain from "./chain.mjs";
export { makeHttp } from "./net.mjs";
export { createProverAdapter, TEST_ONLY_STUB_PROVER, isStubProof, STUB_LABEL } from "./prover.mjs";
export { checkWitness } from "./relation.mjs";
export { WitnessSet, Frontier } from "./tree.mjs";
export { WalletCore, mergeRecords, DISCLOSURES, DEFAULT_SLIPPAGE_BPS, MAX_SLIPPAGE_BPS, deriveKeys, wipeKeys, deriveDigest, LABELS, platformRandom };
export { phraseSeed, generatePhrase, phraseToEntropy, entropyToPhrase, isValidPhrase, completions, isWord, PhraseError };

/** Keys of a phrase (async: the BIP-39 seed function is PBKDF2). */
export async function keysFromPhrase(phraseText) {
  const seed = await phraseSeed(phraseText);
  try {
    return deriveKeys(seed);
  } finally {
    seed.fill(0);
  }
}
/** Public receiving data (owner + KEM public key) for a genesis allocation. Chain-independent. */
export async function receivingKeyFromPhrase(phraseText) {
  const k = await keysFromPhrase(phraseText);
  try {
    return makeReceivingKey(k.owner, k.kemPublic);
  } finally {
    wipeKeys(k);
  }
}
/** In-memory storage (tests, and a wallet that is never written anywhere). */
export function memoryStorage(initial = {}) {
  const m = new Map(Object.entries(initial).map(([k, v]) => [k, JSON.stringify(v)]));
  return {
    get: async (k) => (m.has(k) ? JSON.parse(m.get(k)) : undefined),
    put: async (k, v) => void m.set(k, JSON.stringify(v)),
    del: async (k) => void m.delete(k),
    dump: () => Object.fromEntries(m),
  };
}
/** Opens the wallet of `phrase` on `genesis`, with injected storage, randomness, HTTP and prover. */
export async function unlockWallet({ phrase: words, genesis, storage, random = platformRandom, http, prover, nodeUrl, name, sleep, records, syncBatch }) {
  const keys = await keysFromPhrase(words);
  const wallet = await WalletCore.open({ genesis, keys, storage, random, http, prover, nodeUrl, name, sleep, records, syncBatch });
  return {
    wallet,
    walletId: keys.walletId,
    lock() {
      wipeKeys(keys);
      wallet.keys = null;
    },
  };
}
