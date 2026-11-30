// Compact block for wallets: everything a wallet needs to follow the chain
// privately (every leaf, every nullifier, every envelope, in order) and
// nothing else. No proofs, no journals, no signatures.
//
//   "LNCB" | u8 version=1 | 3 zero bytes | u64 height | u64 time |
//   commitment(32) | noteRoot(32) | u64 noteCount |
//   nullifierDigest(32) | u64 nullifierCount | u32 envelopeBytes | u32 txCount |
//   per transaction:
//     id(32) | u8 kind | u8 leaves | u8 nullifiers | u8 envelopes | u64 firstPosition |
//     leaves (32 each) | nullifiers (32 each) | envelopes (envelopeBytes each)
//
// envelopes[i] belongs to leaves[i]. A wallet checks the block by itself:
// appending the leaves to its own frontier must give `noteRoot`, and folding
// the nullifiers into its own running digest must give `nullifierDigest`;
// both values are in the signed header.
export const COMPACT_MAGIC = "LNCB";
export const COMPACT_HEADER_BYTES = 136;
export const COMPACT_TX_HEADER_BYTES = 44;

export function encodeCompactBlock(header, txs, envelopeBytes) {
  const head = Buffer.alloc(COMPACT_HEADER_BYTES);
  head.write(COMPACT_MAGIC, 0, 4, "latin1");
  head[4] = 1;
  head.writeBigUInt64LE(BigInt(header.height), 8);
  head.writeBigUInt64LE(BigInt(header.time), 16);
  Buffer.from(header.commitment, "hex").copy(head, 24);
  Buffer.from(header.noteRoot, "hex").copy(head, 56);
  head.writeBigUInt64LE(BigInt(header.noteCount), 88);
  Buffer.from(header.nullifierDigest, "hex").copy(head, 96);
  head.writeBigUInt64LE(BigInt(header.nullifierCount), 128);
  const counts = Buffer.alloc(8);
  counts.writeUInt32LE(envelopeBytes, 0);
  counts.writeUInt32LE(txs.length, 4);
  const parts = [head, counts];
  for (const tx of txs) {
    const h = Buffer.alloc(COMPACT_TX_HEADER_BYTES);
    Buffer.from(tx.id, "hex").copy(h, 0);
    h[32] = tx.kind;
    h[33] = tx.leaves.length / 32;
    h[34] = tx.nullifiers.length / 32;
    h[35] = tx.envelopes.length / envelopeBytes;
    h.writeBigUInt64LE(BigInt(tx.firstPosition), 36);
    parts.push(h, tx.leaves, tx.nullifiers, tx.envelopes);
  }
  return Buffer.concat(parts);
}

/** Strict inverse of encodeCompactBlock. Throws on any malformed or trailing byte. */
export function decodeCompactBlock(buffer) {
  const bad = () => {
    throw Error("Malformed compact block");
  };
  if (!Buffer.isBuffer(buffer)) buffer = Buffer.from(buffer);
  if (buffer.length < COMPACT_HEADER_BYTES + 8 || buffer.toString("latin1", 0, 4) !== COMPACT_MAGIC || buffer[4] !== 1)
    bad();
  const hex = (at) => buffer.toString("hex", at, at + 32),
    u64 = (at) => {
      const v = buffer.readBigUInt64LE(at);
      if (v > BigInt(Number.MAX_SAFE_INTEGER)) bad();
      return Number(v);
    };
  const envelopeBytes = buffer.readUInt32LE(136),
    count = buffer.readUInt32LE(140),
    out = {
      height: u64(8),
      time: u64(16),
      commitment: hex(24),
      noteRoot: hex(56),
      noteCount: u64(88),
      nullifierDigest: hex(96),
      nullifierCount: u64(128),
      envelopeBytes,
      transactions: [],
    };
  let at = 144;
  for (let i = 0; i < count; i++) {
    if (at + COMPACT_TX_HEADER_BYTES > buffer.length) bad();
    const nl = buffer[at + 33],
      nn = buffer[at + 34],
      ne = buffer[at + 35],
      tx = { id: hex(at), kind: buffer[at + 32], firstPosition: u64(at + 36), leaves: [], nullifiers: [], envelopes: [] };
    at += COMPACT_TX_HEADER_BYTES;
    if (at + 32 * (nl + nn) + ne * envelopeBytes > buffer.length) bad();
    for (let k = 0; k < nl; k++, at += 32) tx.leaves.push(buffer.subarray(at, at + 32));
    for (let k = 0; k < nn; k++, at += 32) tx.nullifiers.push(buffer.subarray(at, at + 32));
    for (let k = 0; k < ne; k++, at += envelopeBytes) tx.envelopes.push(buffer.subarray(at, at + envelopeBytes));
    out.transactions.push(tx);
  }
  if (at !== buffer.length) bad();
  return out;
}
