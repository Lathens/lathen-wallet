// The XLH genesis allocation of a statement-v5 chain: PUBLIC receiving data in, genesis notes
// out. This is the hook the v5 wallet tooling plugs into; nothing here knows a wallet format.
//
//   makeGenesisAllocationV5({ chainId, recipients, sealNote })
//     chainId     the v5 chain id the genesis will carry (a canonical Digest, 64 hex)
//     recipients  [{ owner: Digest hex, kemPublic: base64, amounts: ["base units", ...] }]
//     sealNote    ({ chainId, note: { asset, amount, owner, salt }, kemPublic, envelopeBytes })
//                   -> base64 envelope of exactly envelopeBytes bytes, header "LNR1" ‖ chainId.
//                 SUPPLIED BY THE WALLET TOOLING (its note-plaintext format and KEM); required.
//   -> { allocation: [{ amount, binding, envelope }], summary: [{ owner, notes, amount }] }
//
// Per note a FRESH salt is drawn as a uniformly random canonical Digest (randomDigest), the
// binding is H_2(chain ‖ owner ‖ salt), and the opening is sealed to the recipient by sealNote.
// The creator knows (owner, salt) like any payer, never `ask` or `nk`. Salts are not returned.
// The genesis leaf is H_3(binding ‖ NATIVE_ASSET_ID ‖ amt(amount)) (js/v5-native.mjs); the
// whole allocation is validated again by validateGenesisV5 when the genesis is built.
import { noteBinding, randomDigest, isCanonicalDigest } from "./v5-codec.mjs";
import { NATIVE_ASSET_ID, NATIVE_TOTAL_SUPPLY, MAX_GENESIS_NOTES, DEFAULT_GENESIS_NOTES, splitEqualV5 } from "./v5-native.mjs";
import { GENESIS_DEFAULTS_V4 } from "./v4-genesis.mjs";

const HEX32 = /^[0-9a-f]{64}$/;

export function makeGenesisAllocationV5({ chainId, recipients, sealNote, envelopeBytes = GENESIS_DEFAULTS_V4.envelopeBytes, salt = () => randomDigest() }) {
  if (typeof chainId !== "string" || !HEX32.test(chainId) || !isCanonicalDigest(chainId)) throw Error("Genesis allocation: a canonical v5 chain id is required");
  if (typeof sealNote !== "function") throw Error("Genesis allocation: sealNote (from the v5 wallet tooling) is required");
  if (!Array.isArray(recipients) || recipients.length < 1) throw Error("Genesis allocation: at least one recipient");
  const allocation = [],
    summary = [];
  let total = 0n;
  for (const r of recipients) {
    if (!r || typeof r.owner !== "string" || !HEX32.test(r.owner) || !isCanonicalDigest(r.owner))
      throw Error("Genesis allocation: recipient owner must be a canonical digest (64 lowercase hex)");
    if (typeof r.kemPublic !== "string" || !r.kemPublic) throw Error("Genesis allocation: recipient kemPublic is required");
    if (!Array.isArray(r.amounts) || r.amounts.length < 1) throw Error("Genesis allocation: each recipient needs at least one amount");
    let sub = 0n;
    for (const text of r.amounts) {
      if (typeof text !== "string" || !/^[1-9][0-9]*$/.test(text)) throw Error("Genesis allocation: amounts are positive base-unit decimal strings");
      const amount = BigInt(text),
        noteSalt = salt();
      if (!isCanonicalDigest(noteSalt)) throw Error("Genesis allocation: salt is not a canonical digest");
      const note = { asset: NATIVE_ASSET_ID, amount: amount.toString(10), owner: r.owner, salt: noteSalt },
        envelope = sealNote({ chainId, note: { ...note }, kemPublic: r.kemPublic, envelopeBytes });
      if (typeof envelope !== "string") throw Error("Genesis allocation: sealNote must return a base64 envelope");
      allocation.push({ amount: note.amount, binding: noteBinding(chainId, r.owner, noteSalt), envelope });
      sub += amount;
    }
    total += sub;
    summary.push({ owner: r.owner, notes: r.amounts.length, amount: sub.toString(10) });
  }
  if (allocation.length > MAX_GENESIS_NOTES) throw Error(`Genesis allocation: at most ${MAX_GENESIS_NOTES} notes`);
  if (total !== NATIVE_TOTAL_SUPPLY)
    throw Error(`Genesis allocation: the amounts sum to ${total} base units, not exactly ${NATIVE_TOTAL_SUPPLY} (1,000,000,000 XLH)`);
  return { allocation, summary };
}

/** Everything to ONE treasury (its public receiving data), in `notes` equal notes (+ remainder). */
export const treasuryRecipientV5 = ({ owner, kemPublic }, notes = DEFAULT_GENESIS_NOTES) => ({
  owner,
  kemPublic,
  amounts: splitEqualV5(NATIVE_TOTAL_SUPPLY, notes),
});
