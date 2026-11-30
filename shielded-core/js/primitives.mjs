import { createHash, createHmac, randomBytes } from "node:crypto";
export function noteSecret(master, chain, note) {
  return createHmac("sha512", bytes(master))
    .update("Lathen/note-spend-key/v2")
    .update(bytes(chain))
    .update(bytes(note.asset))
    .update(bytes(note.salt))
    .digest()
    .subarray(0, 32);
}
export const DEPTH = 8,
  CAPACITY = 1 << DEPTH,
  ZERO = Buffer.alloc(32),
  DOMAIN = "Lathen/shielded-dev/v1";
export const hex = (x) => Buffer.from(x).toString("hex");
export function bytes(x, n = 32) {
  if (typeof x === "string" && new RegExp(`^[0-9a-f]{${n * 2}}$`).test(x))
    return Buffer.from(x, "hex");
  if (x instanceof Uint8Array || Array.isArray(x)) {
    if (
      x.length === n &&
      [...x].every((v) => Number.isInteger(v) && v >= 0 && v <= 255)
    )
      return Buffer.from(x);
  }
  throw Error("Invalid fixed-size byte string");
}
export function hash(...parts) {
  return createHash("sha256")
    .update(
      Buffer.concat(
        parts.map((p) =>
          typeof p === "string" ? Buffer.from(p) : Buffer.from(p),
        ),
      ),
    )
    .digest();
}
export const hash512 = (x) => createHash("sha512").update(x).digest("hex");
export function u64(value) {
  if (typeof value !== "bigint" || value < 0n || value > 0xffffffffffffffffn)
    throw Error("Expected a u64 bigint");
  const out = Buffer.alloc(8);
  out.writeBigUInt64LE(value);
  return out;
}
export const owner = (secret) => hash("Lathen/owner/v1", bytes(secret));
export function commitment(chain, note) {
  return hash(
    "Lathen/note/v1",
    bytes(chain),
    bytes(note.asset),
    u64(BigInt(note.amount)),
    bytes(note.owner),
    bytes(note.salt),
  );
}
export const nullifier = (chain, secret, note) =>
  hash(
    "Lathen/nullifier/v1",
    bytes(chain),
    bytes(secret),
    commitment(chain, note),
  );
export const parent = (left, right) =>
  hash("Lathen/tree/v1", bytes(left), bytes(right));
export function tree(leaves) {
  if (leaves.length > CAPACITY)
    throw Error("Development note tree capacity exceeded");
  let level = Array.from({ length: CAPACITY }, (_, i) =>
    i < leaves.length ? bytes(leaves[i]) : Buffer.alloc(32),
  );
  const levels = [level];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2)
      next.push(parent(level[i], level[i + 1]));
    levels.push(next);
    level = next;
  }
  return {
    root: hex(level[0]),
    path(index) {
      if (!Number.isInteger(index) || index < 0 || index >= leaves.length)
        throw Error("Invalid leaf index");
      return levels
        .slice(0, -1)
        .map((row, depth) => [...row[(index >> depth) ^ 1]]);
    },
  };
}
export function dummy() {
  const secret = randomBytes(32);
  return {
    note: {
      asset: [...ZERO],
      amount: 0,
      owner: [...owner(secret)],
      salt: [...randomBytes(32)],
    },
    secret: [...secret],
    index: 0,
    path: Array.from({ length: DEPTH }, () => [...ZERO]),
  };
}
export function makeNote(asset, amount, ownership) {
  if (!Number.isSafeInteger(amount) || amount < 0)
    throw Error("Amount must be an exact nonnegative integer");
  return {
    asset: [...bytes(asset)],
    amount,
    owner: [...bytes(ownership)],
    salt: [...randomBytes(32)],
  };
}
export function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  return (
    "{" +
    Object.keys(value)
      .sort()
      .map((k) => JSON.stringify(k) + ":" + canonical(value[k]))
      .join(",") +
    "}"
  );
}
