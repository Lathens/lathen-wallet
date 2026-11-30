// Test harness for the v5 wallet core: N wallets with fresh phrases, a genesis allocating XLH to
// some of them, the in-process fake node (TEST DOUBLE) and the TEST-ONLY stub prover.
import { generatePhrase, keysFromPhrase, memoryStorage, unlockWallet, makeHttp, createProverAdapter, TEST_ONLY_STUB_PROVER, platformRandom } from "../../js/wallet-core/index.mjs";
import { makeReceivingKey } from "../../js/wallet-core/note.mjs";
import { makeGenesis, FakeNodeV5 } from "./v5-fake-node.mjs";

export const XLH = 100_000_000n;
export const stubProver = () => createProverAdapter(TEST_ONLY_STUB_PROVER);

export async function makeWorld({ names = ["alice", "bob"], funded = { alice: 1000n * XLH }, validators = 1, seed = String(Math.random()), launchFee = null } = {}) {
  const phrases = Object.fromEntries(names.map((n) => [n, generatePhrase(platformRandom)]));
  const allocations = [];
  for (const [n, amount] of Object.entries(funded)) {
    const k = await keysFromPhrase(phrases[n]);
    allocations.push({ to: makeReceivingKey(k.owner, k.kemPublic), amount: String(amount) });
  }
  const { genesis, secretKeys } = makeGenesis({ validators, allocations, seed, launchFee });
  const node = new FakeNodeV5({ genesis, secretKeys });
  const world = { genesis, node, phrases, storages: {}, wallets: {} };
  world.open = async (name, { storage, nodeFetch = node.fetch } = {}) => {
    world.storages[name] = storage ?? world.storages[name] ?? memoryStorage();
    const s = await unlockWallet({ phrase: phrases[name], genesis, storage: world.storages[name], http: makeHttp(nodeFetch), prover: stubProver(), nodeUrl: "http://fake-node", name, sleep: async () => {} });
    world.wallets[name] = s.wallet;
    return s.wallet;
  };
  for (const n of names) await world.open(n);
  world.syncAll = () => Promise.all(Object.values(world.wallets).map((w) => w.sync()));
  return world;
}
export const avail = (w, asset) => BigInt(w.balances().find((b) => b.asset === asset)?.available ?? "0");
