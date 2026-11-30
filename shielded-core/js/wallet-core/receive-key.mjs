// Receive-only key: lets a server see and verify payments to ONE address, and nothing else.
//
//   holds     owner (public) and the 64-byte seed of the address's ML-KEM-1024 key
//   can       decrypt the notes sent to the address, check each against the chain, read references
//   cannot    spend (needs ask and nk), see when or where a note is spent (needs nk), or derive any
//             other key: the seed is one HKDF output of the phrase, independent of every other
//   does see  change that the address pays back to itself, so use an address of its own for business
import { hkdf512, ml_kem1024 } from "./crypto.mjs";
import { ownerOf, addressCheck } from "../v5-codec.mjs";
import { KDF_SALT, LABELS, walletIdOf } from "./keys.mjs";
import { utf8, fromUtf8, b64urlEncode, b64urlDecode, bytesToBase64, base64ToBytes, isHex } from "./bytes.mjs";

export const RECEIVE_KEY_TYPE = "Lathen/receive-only-key/v5", RECEIVE_KEY_PREFIX = "lathen-receive-only-v5.";
const kemSeedOf = (seed, index) => hkdf512(seed, KDF_SALT, LABELS.kem.replace(/0$/, String(index)), 64);

/** The receive-only key of address `index` as text. `keys` are that address's deriveKeys() result. */
export function exportReceiveKey({ seed, index, keys, chainId, genesisHash }) {
  const kemSeed = kemSeedOf(seed, index);
  try {
    const value = { type: RECEIVE_KEY_TYPE, chainId, genesisHash, owner: keys.owner, kemSeed: bytesToBase64(kemSeed), check: addressCheck(chainId, 0, keys.owner, keys.kemPublic) };
    return RECEIVE_KEY_PREFIX + b64urlEncode(utf8(JSON.stringify(value)));
  } finally {
    kemSeed.fill(0);
  }
}
/** Keys for a watch-only WalletCore. There is no ask and no nk in them. */
export function importReceiveKey(text, { chainId } = {}) {
  const t = String(text ?? "").trim();
  let v = null;
  try {
    if (t.startsWith(RECEIVE_KEY_PREFIX)) v = JSON.parse(fromUtf8(b64urlDecode(t.slice(RECEIVE_KEY_PREFIX.length))));
  } catch {
    v = null;
  }
  if (!v || Object.keys(v).sort().join() !== "chainId,check,genesisHash,kemSeed,owner,type" || v.type !== RECEIVE_KEY_TYPE || !isHex(v.owner) || !isHex(v.chainId)) throw Error("This is not a receive-only key");
  if (chainId && v.chainId !== chainId) throw Error("This receive-only key is for another chain");
  const kemSeed = base64ToBytes(v.kemSeed);
  if (kemSeed.length !== 64) throw Error("This is not a receive-only key");
  const kem = ml_kem1024.keygen(kemSeed), storageKey = hkdf512(kemSeed, KDF_SALT, "Lathen/v5/receive-only/storage-key", 32);
  kemSeed.fill(0);
  if (addressCheck(v.chainId, 0, v.owner, kem.publicKey) !== v.check) throw Error("This receive-only key is damaged");
  return { watchOnly: true, ask: null, nk: null, owner: v.owner, kemPublic: kem.publicKey, kemSecret: kem.secretKey, storageKey, walletId: walletIdOf(v.owner, kem.publicKey), chainId: v.chainId, genesisHash: v.genesisHash };
}
export { ownerOf };
