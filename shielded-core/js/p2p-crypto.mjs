// Lathen P2P secure channel: handshake and record layer as pure state machines
// (bytes in, bytes out, no sockets), so every failure can be tested directly.
//
// The Lathen post-quantum channel.
// It is built only from primitives already in this tree (ML-KEM-1024,
// ML-DSA-87, HKDF-SHA-512, AES-256-GCM) in a
// composition of its own. The specification is
// docs/chain/p2p.md section 3; keep the two in step.
//
// Shape (initiator I, responder R):
//   I -> R  HELLO    magic, version, chainId, genesisHash, nonceI, ephemeral ML-KEM-1024 key
//   R -> I  ACCEPT   version, nonceR, ML-KEM ciphertext          (or REJECT code)
//   R -> I  AUTH_R   AEAD{ R static key, signature over transcript, listen port, [validator key + signature] }
//   I -> R  AUTH_I   AEAD{ I static key, signature over transcript, listen port, [validator key + signature] }
// then AES-256-GCM records in both directions under keys derived from the
// KEM secret and the hash of everything above.
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { PROTOCOL_VERSION, chainBytes, peerIdOf, sha512, validatorKeyIdOf } from "./p2p-wire.mjs";

export const SIZES = Object.freeze({
  dsaPublicKey: 2592,
  dsaSecretKey: 4896,
  dsaSignature: 4627,
  kemPublicKey: 1568,
  kemCiphertext: 1568,
  nonce: 32,
  tag: 16,
});
export const HANDSHAKE_MAX_FRAME = 16 * 1024;
export const HS = Object.freeze({ HELLO: 1, ACCEPT: 2, AUTH_R: 3, AUTH_I: 4, REJECT: 15 });
export const REJECT = Object.freeze({ version: 1, chain: 2, genesis: 3, busy: 4 });
const REJECT_REASON = { 1: "version-mismatch", 2: "chain-mismatch", 3: "genesis-mismatch", 4: "busy" };
export const RECORD = Object.freeze({ DATA: 1, KEY_UPDATE: 2, CLOSE: 3 });
export const FLAG_FIN = 1;
export const CHANNELS = 3;
export const RECORD_HEADER = 3; // type, channel, flags
export const MAX_RECORDS_PER_KEY = 2 ** 32 - 1;

const MAGIC = Buffer.from("LATHEN-P2P", "ascii");
const enc = (s) => Buffer.from(s, "ascii");
const CTX = {
  transcript: enc("Lathen/p2p/v1/transcript"),
  hsInitiator: enc("Lathen/p2p/v1/handshake/initiator"),
  hsResponder: enc("Lathen/p2p/v1/handshake/responder"),
  trafficInitiator: enc("Lathen/p2p/v1/traffic/initiator"),
  trafficResponder: enc("Lathen/p2p/v1/traffic/responder"),
  rekey: enc("Lathen/p2p/v1/rekey"),
  sigInitiator: enc("Lathen/p2p/v1/auth/initiator"),
  sigResponder: enc("Lathen/p2p/v1/auth/responder"),
  sigValidator: enc("Lathen/p2p/validator-binding/v1"),
};
const ZERO_NONCE = Buffer.alloc(12);

export class HandshakeError extends Error {
  // `reply`: a REJECT frame body the responder may send before hanging up.
  constructor(reason, reply = null) {
    super(reason);
    this.name = "HandshakeError";
    this.code = "EHANDSHAKE";
    this.reason = reason;
    this.reply = reply;
  }
}
export class RecordError extends Error {
  constructor(reason) {
    super(reason);
    this.name = "RecordError";
    this.code = "ERECORD";
    this.reason = reason;
  }
}

export function generateIdentity() {
  const { publicKey, secretKey } = ml_dsa87.keygen();
  return { publicKey, secretKey };
}
export function checkIdentity(identity, label = "identity") {
  if (
    !(identity?.publicKey instanceof Uint8Array) ||
    identity.publicKey.length !== SIZES.dsaPublicKey ||
    !(identity?.secretKey instanceof Uint8Array) ||
    identity.secretKey.length !== SIZES.dsaSecretKey
  )
    throw new TypeError(`${label} must be an ML-DSA-87 key pair { publicKey, secretKey }`);
}

const u16 = (v) => {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(v);
  return b;
};
const u32 = (v) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(v);
  return b;
};
const hkdf = (ikm, salt, info) => Buffer.from(hkdfSync("sha512", ikm, salt, info, 32));

function aeadSeal(key, nonce, aad, plaintext) {
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(aad);
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}
function aeadOpen(key, nonce, aad, sealed) {
  if (sealed.length < SIZES.tag) return null;
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(sealed.subarray(sealed.length - SIZES.tag));
  try {
    return Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - SIZES.tag)), decipher.final()]);
  } catch {
    return null;
  }
}

// What a static key signs: the transcript hash so far plus every field of its
// own AUTH message other than the signatures.
function authPreimage(transcript, listenPort, flags, validatorKey) {
  return Buffer.concat([transcript, u16(listenPort), Buffer.from([flags]), validatorKey ? sha512(validatorKey) : Buffer.alloc(64)]);
}
function buildAuth({ identity, sigContext, transcript, listenPort }) {
  const validator = identity.validator ?? null,
    flags = validator ? 1 : 0,
    preimage = authPreimage(transcript, listenPort, flags, validator?.publicKey),
    parts = [
      Buffer.from(identity.publicKey),
      Buffer.from(ml_dsa87.sign(preimage, identity.secretKey, { context: sigContext })),
      u16(listenPort),
      Buffer.from([flags]),
    ];
  if (validator) {
    // The validator key signs the transcript and the node key it is vouching
    // for, so the binding cannot be replayed on another connection or node.
    const binding = Buffer.concat([transcript, sha512(identity.publicKey)]);
    parts.push(Buffer.from(validator.publicKey), Buffer.from(ml_dsa87.sign(binding, validator.secretKey, { context: CTX.sigValidator })));
  }
  return Buffer.concat(parts);
}
function verifyAuth(plain, { sigContext, transcript, validatorIdOf }) {
  const base = SIZES.dsaPublicKey + SIZES.dsaSignature + 3,
    extra = SIZES.dsaPublicKey + SIZES.dsaSignature;
  if (plain.length !== base && plain.length !== base + extra) throw new HandshakeError("malformed-handshake");
  let at = 0;
  const take = (n) => plain.subarray(at, (at += n));
  const publicKey = take(SIZES.dsaPublicKey),
    signature = take(SIZES.dsaSignature),
    listenPort = take(2).readUInt16BE(0),
    flags = take(1)[0];
  if (flags > 1 || (flags === 1) !== (plain.length === base + extra)) throw new HandshakeError("malformed-handshake");
  const validatorKey = flags ? take(SIZES.dsaPublicKey) : null,
    validatorSig = flags ? take(SIZES.dsaSignature) : null;
  const verify = (sig, message, key, context) => {
    try {
      return ml_dsa87.verify(sig, message, key, { context });
    } catch {
      return false;
    }
  };
  if (!verify(signature, authPreimage(transcript, listenPort, flags, validatorKey), publicKey, sigContext))
    throw new HandshakeError("bad-signature");
  if (validatorKey && !verify(validatorSig, Buffer.concat([transcript, sha512(publicKey)]), validatorKey, CTX.sigValidator))
    throw new HandshakeError("bad-validator-signature");
  return {
    publicKey: Buffer.from(publicKey),
    peerId: peerIdOf(publicKey),
    listenPort,
    validatorKeyId: validatorKey ? validatorIdOf(validatorKey) : null,
  };
}

// One side of one handshake. `start()` gives the initiator's first frame body;
// `receive(body)` consumes one frame body and returns
//   { send: [bodies] }                         more to do
//   { send: [bodies], done: { sendKey, recvKey, remote, transcript } }
// or throws HandshakeError.
export function createHandshake({
  role,
  identity,
  chainId,
  genesisHash,
  listenPort = 0,
  version = PROTOCOL_VERSION,
  expectedPeerId = null,
  validatorIdOf = validatorKeyIdOf,
}) {
  checkIdentity(identity);
  if (identity.validator) checkIdentity(identity.validator, "identity.validator");
  const chain = chainBytes(chainId, "chainId"),
    genesis = chainBytes(genesisHash, "genesisHash"),
    initiator = role === "initiator";
  let state = initiator ? "start" : "hello",
    kem = null,
    hello = null,
    shared = null,
    transcript = null;
  const wipe = () => {
    kem?.secretKey.fill(0);
    shared?.fill(0);
    kem = shared = null;
  };
  const fail = (reason, reply = null) => {
    state = "failed";
    wipe();
    throw new HandshakeError(reason, reply);
  };
  const finish = (remote) => {
    const keyI = hkdf(shared, transcript, CTX.trafficInitiator),
      keyR = hkdf(shared, transcript, CTX.trafficResponder);
    wipe();
    state = "done";
    return { sendKey: initiator ? keyI : keyR, recvKey: initiator ? keyR : keyI, remote, transcript };
  };

  return {
    get state() {
      return state;
    },
    start() {
      if (state !== "start") throw new Error("Handshake already started");
      kem = ml_kem1024.keygen(); // ephemeral: used for this connection only
      hello = Buffer.concat([
        Buffer.from([HS.HELLO]),
        MAGIC,
        u16(version),
        Buffer.from([chain.length]),
        chain,
        Buffer.from([genesis.length]),
        genesis,
        randomBytes(SIZES.nonce),
        Buffer.from(kem.publicKey),
      ]);
      state = "accept";
      return hello;
    },
    receive(body) {
      if (!Buffer.isBuffer(body) || body.length === 0) fail("malformed-handshake");
      const type = body[0];
      if (!initiator && state === "hello") {
        // ---- responder: HELLO in, ACCEPT + AUTH_R out
        if (type !== HS.HELLO) fail("unexpected-message");
        let at = 1;
        const need = (n) => {
          if (at + n > body.length) fail("malformed-handshake");
          return body.subarray(at, (at += n));
        };
        if (!need(MAGIC.length).equals(MAGIC)) fail("bad-magic");
        // Cheap public checks come first: no key generation, encapsulation or
        // signature is done for a caller on another chain or version.
        if (need(2).readUInt16BE(0) !== version) fail("version-mismatch", Buffer.from([HS.REJECT, REJECT.version]));
        const theirChain = need(need(1)[0]),
          theirGenesis = need(need(1)[0]);
        need(SIZES.nonce);
        const kemPublicKey = need(SIZES.kemPublicKey);
        if (at !== body.length) fail("malformed-handshake");
        if (!theirChain.equals(chain)) fail("chain-mismatch", Buffer.from([HS.REJECT, REJECT.chain]));
        if (!theirGenesis.equals(genesis)) fail("genesis-mismatch", Buffer.from([HS.REJECT, REJECT.genesis]));
        let encapsulated;
        try {
          encapsulated = ml_kem1024.encapsulate(kemPublicKey);
        } catch {
          fail("malformed-handshake");
        }
        shared = Buffer.from(encapsulated.sharedSecret);
        encapsulated.sharedSecret.fill(0);
        const accept = Buffer.concat([Buffer.from([HS.ACCEPT]), u16(version), randomBytes(SIZES.nonce), Buffer.from(encapsulated.cipherText)]);
        transcript = sha512(CTX.transcript, u32(body.length), body, u32(accept.length), accept);
        const auth = buildAuth({ identity, sigContext: CTX.sigResponder, transcript, listenPort }),
          authFrame = Buffer.concat([
            Buffer.from([HS.AUTH_R]),
            aeadSeal(hkdf(shared, transcript, CTX.hsResponder), ZERO_NONCE, transcript, auth),
          ]);
        transcript = sha512(transcript, authFrame);
        state = "auth";
        return { send: [accept, authFrame] };
      }
      if (!initiator && state === "auth") {
        // ---- responder: AUTH_I in, done
        if (type !== HS.AUTH_I) fail("unexpected-message");
        const plain = aeadOpen(hkdf(shared, transcript, CTX.hsInitiator), ZERO_NONCE, transcript, body.subarray(1));
        if (!plain) fail("auth-failed");
        let remote;
        try {
          remote = verifyAuth(plain, { sigContext: CTX.sigInitiator, transcript, validatorIdOf });
        } catch (error) {
          fail(error.reason ?? "malformed-handshake");
        }
        transcript = sha512(transcript, body);
        return { send: [], done: finish(remote) };
      }
      if (initiator && state === "accept") {
        // ---- initiator: ACCEPT (or REJECT) in
        if (type === HS.REJECT) fail(REJECT_REASON[body[1]] && body.length === 2 ? REJECT_REASON[body[1]] : "rejected");
        if (type !== HS.ACCEPT) fail("unexpected-message");
        if (body.length !== 3 + SIZES.nonce + SIZES.kemCiphertext) fail("malformed-handshake");
        if (body.readUInt16BE(1) !== version) fail("version-mismatch");
        try {
          shared = Buffer.from(ml_kem1024.decapsulate(body.subarray(3 + SIZES.nonce), kem.secretKey));
        } catch {
          fail("malformed-handshake");
        }
        kem.secretKey.fill(0);
        transcript = sha512(CTX.transcript, u32(hello.length), hello, u32(body.length), body);
        state = "auth";
        return { send: [] };
      }
      if (initiator && state === "auth") {
        // ---- initiator: AUTH_R in, AUTH_I out, done
        if (type !== HS.AUTH_R) fail("unexpected-message");
        const plain = aeadOpen(hkdf(shared, transcript, CTX.hsResponder), ZERO_NONCE, transcript, body.subarray(1));
        if (!plain) fail("auth-failed");
        let remote;
        try {
          remote = verifyAuth(plain, { sigContext: CTX.sigResponder, transcript, validatorIdOf });
        } catch (error) {
          fail(error.reason ?? "malformed-handshake");
        }
        if (expectedPeerId && remote.peerId !== expectedPeerId) fail("peer-id-mismatch");
        transcript = sha512(transcript, body);
        const auth = buildAuth({ identity, sigContext: CTX.sigInitiator, transcript, listenPort }),
          authFrame = Buffer.concat([
            Buffer.from([HS.AUTH_I]),
            aeadSeal(hkdf(shared, transcript, CTX.hsInitiator), ZERO_NONCE, transcript, auth),
          ]);
        transcript = sha512(transcript, authFrame);
        return { send: [authFrame], done: finish(remote) };
      }
      return fail("unexpected-message");
    },
  };
}

// ----------------------------------------------------------------- records
// Frame body = AES-256-GCM(key, nonce = epoch(4) || counter(8), aad = u32(body
// length), plaintext = type || channel || flags || data) || tag. Each direction
// has its own key, epoch and counter. KEY_UPDATE moves a direction to
// key' = HKDF(key, "rekey"), epoch + 1, counter 0.
function recordNonce(epoch, counter) {
  const nonce = Buffer.alloc(12);
  nonce.writeUInt32BE(epoch, 0);
  nonce.writeBigUInt64BE(BigInt(counter), 4);
  return nonce;
}
const nextKey = (key) => {
  const next = hkdf(key, Buffer.alloc(64), CTX.rekey);
  key.fill(0);
  return next;
};

export class RecordSealer {
  constructor(key, { rekeyAfterRecords = 2 ** 22, rekeyAfterBytes = 2 ** 32, rekeyAfterMs = 3_600_000 } = {}, now = Date.now()) {
    this.key = Buffer.from(key);
    this.limits = { rekeyAfterRecords: Math.min(rekeyAfterRecords, MAX_RECORDS_PER_KEY - 1), rekeyAfterBytes, rekeyAfterMs };
    this.epoch = 0;
    this.counter = 0;
    this.bytes = 0;
    this.since = now;
  }
  seal(type, channel, flags, data = Buffer.alloc(0)) {
    const plaintext = Buffer.concat([Buffer.from([type, channel, flags]), data]),
      length = plaintext.length + SIZES.tag,
      body = aeadSeal(this.key, recordNonce(this.epoch, this.counter), u32(length), plaintext);
    this.counter++;
    this.bytes += length;
    return body;
  }
  needsRekey(now = Date.now()) {
    return (
      this.counter >= this.limits.rekeyAfterRecords ||
      this.bytes >= this.limits.rekeyAfterBytes ||
      (this.counter > 0 && now - this.since >= this.limits.rekeyAfterMs)
    );
  }
  // Returns the KEY_UPDATE frame body (sealed under the old key), then moves on.
  rekey(now = Date.now()) {
    const body = this.seal(RECORD.KEY_UPDATE, 0, 0);
    this.key = nextKey(this.key);
    this.epoch++;
    this.counter = 0;
    this.bytes = 0;
    this.since = now;
    return body;
  }
}
export class RecordOpener {
  constructor(key) {
    this.key = Buffer.from(key);
    this.epoch = 0;
    this.counter = 0;
  }
  // Throws RecordError on any record that does not authenticate at exactly the
  // expected position: tampering, replay, reordering and deletion all fail.
  open(body) {
    if (this.counter >= MAX_RECORDS_PER_KEY) throw new RecordError("key-exhausted");
    if (body.length < SIZES.tag + RECORD_HEADER) throw new RecordError("bad-record");
    const plain = aeadOpen(this.key, recordNonce(this.epoch, this.counter), u32(body.length), body);
    if (!plain) throw new RecordError("bad-record");
    this.counter++;
    const type = plain[0],
      channel = plain[1],
      flags = plain[2],
      data = plain.subarray(RECORD_HEADER);
    if (type === RECORD.KEY_UPDATE) {
      if (data.length || channel || flags) throw new RecordError("bad-record");
      this.key = nextKey(this.key);
      this.epoch++;
      this.counter = 0;
    } else if (type === RECORD.DATA) {
      if (channel >= CHANNELS || flags > FLAG_FIN) throw new RecordError("bad-record");
    } else if (type !== RECORD.CLOSE) throw new RecordError("bad-record");
    return { type, channel, flags, data };
  }
}
