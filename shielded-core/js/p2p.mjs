// Lathen P2P: public entry point.
//
//   createP2P({ identity, listen: { host, port }, seeds, chainId, genesisHash, limits, storeDir })
//     node.start() / node.stop() / node.peers()
//     node.subscribe(topic, handler(msg, peerId)) / node.publish(topic, bytes)
//     node.request(peerId, method, params, { timeout }) / node.handle(method, handler(params, peerId))
//   createMemoryNetwork()  ->  { createP2P(sameOptions), ... }   deterministic, no sockets
//
// The transport is a custom post-quantum channel, specified in
// docs/chain/p2p.md.
import fs from "node:fs";
import path from "node:path";
import { createCore } from "./p2p-core.mjs";
import { createTcpTransport } from "./p2p-tcp.mjs";
import { checkIdentity, generateIdentity } from "./p2p-crypto.mjs";
import { chainBytes, peerIdOf, validatorKeyIdOf } from "./p2p-wire.mjs";
import { mergeLimits } from "./p2p-core.mjs";

export { createMemoryNetwork, createVirtualClock, seededRng } from "./p2p-memory.mjs";
export { P2P_DEFAULTS, PENALTY } from "./p2p-core.mjs";
export { P2PError, PROTOCOL_VERSION, peerIdOf, validatorKeyIdOf, messageId } from "./p2p-wire.mjs";
export { generateIdentity } from "./p2p-crypto.mjs";
export { attachSync, syncBlocks, fetchSnapshot, SYNC_DEFAULTS } from "./p2p-sync.mjs";
export { createRpcGateway, RPC_DEFAULTS, PUBLIC_ROUTES } from "./p2p-rpc.mjs";

/**
 * A Lathen P2P node over TCP.
 *
 * @param options.identity     ML-DSA-87 key pair { publicKey, secretKey }; optionally
 *                             `validator: { publicKey, secretKey }` to prove control of a
 *                             validator consensus key to peers (peers() then reports its id).
 * @param options.listen       { host = "127.0.0.1", port = 0 }; omit for an outbound-only node.
 *                             A non-loopback host needs `allowNonLoopback: true` (here or in `listen`).
 * @param options.seeds        ["host:port" | "<peerId>@host:port"]; a pinned id must match.
 * @param options.chainId      hex or bytes; bound into the handshake.
 * @param options.genesisHash  hex or bytes; bound into the handshake.
 * @param options.limits       overrides for P2P_DEFAULTS (per-topic sizes under `topics`).
 * @param options.storeDir     directory for the address book (and bans); omit for none.
 * @param options.log          optional (level, message, fields) => void. Never receives message ids.
 * @param options.protectPeer  optional (peer) => boolean; protected peers are never evicted.
 */
export function createP2P({
  identity,
  listen = null,
  seeds = [],
  chainId,
  genesisHash,
  limits,
  storeDir = null,
  allowNonLoopback = false,
  log = null,
  protectPeer = null,
  validatorIdOf = validatorKeyIdOf,
} = {}) {
  checkIdentity(identity);
  chainBytes(chainId, "chainId");
  chainBytes(genesisHash, "genesisHash");
  const transport = createTcpTransport({
    identity,
    listen,
    chainId,
    genesisHash,
    limits: mergeLimits(limits),
    allowNonLoopback,
    validatorIdOf,
  });
  return createCore({ id: peerIdOf(identity.publicKey), transport, seeds, limits, storeDir, log, protectPeer });
}

/**
 * Load the node identity from `<storeDir>/p2p-identity.json`, creating it on
 * first use. The file holds the node's ML-DSA-87 secret key in the clear; it
 * authenticates this node to its peers and nothing else (it is not a wallet
 * or validator key). File modes are requested but are not effective on NTFS.
 */
export function loadOrCreateIdentity(storeDir) {
  const file = path.join(storeDir, "p2p-identity.json");
  if (fs.existsSync(file)) {
    const data = JSON.parse(fs.readFileSync(file, "utf8"));
    const identity = {
      publicKey: new Uint8Array(Buffer.from(data.publicKey, "base64")),
      secretKey: new Uint8Array(Buffer.from(data.secretKey, "base64")),
    };
    checkIdentity(identity, "stored identity");
    return identity;
  }
  const identity = generateIdentity();
  fs.mkdirSync(storeDir, { recursive: true });
  fs.writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      algorithm: "ML-DSA-87",
      peerId: peerIdOf(identity.publicKey),
      publicKey: Buffer.from(identity.publicKey).toString("base64"),
      secretKey: Buffer.from(identity.secretKey).toString("base64"),
    }),
    { mode: 0o600, flag: "wx" },
  );
  return identity;
}
