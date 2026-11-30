// Lathen P2P wire formats shared by the real TCP transport and the in-memory
// test network. Everything here is pure byte encoding with strict bounds: a
// decoder either returns a fully validated message or throws WireError.
//
// See docs/chain/p2p.md.
import { createHash } from "node:crypto";

export const PROTOCOL_VERSION = 1;
export const MESSAGE_ID_BYTES = 32;
export const MAX_NAME_BYTES = 48; // topic and method names
export const MAX_IDS_PER_ANNOUNCE = 64;
export const MAX_TIP_BYTES = 64;

export const KIND = Object.freeze({
  HAVE: 1, // topic, message ids      "I hold these"
  WANT: 2, // topic, message ids      "send me these"
  MSG: 3, // topic, payload           gossip body
  REQ: 4, // id, method, value        request
  RES: 5, // id, status, value        response
  STEM: 6, // topic, length, payload, padding   Dandelion stem hop
  PING: 7, // 8-byte nonce
  PONG: 8, // 8-byte nonce
  STATUS: 9, // height, tip           tip announcement
});
export const RES_OK = 0,
  RES_ERROR = 1,
  RES_BUSY = 2;

export class WireError extends Error {
  constructor(message) {
    super(message);
    this.name = "WireError";
    this.code = "EWIRE";
  }
}
export class P2PError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "P2PError";
    this.code = code;
  }
}

const NAME = /^[a-z0-9][a-z0-9._/-]*$/;
export function checkName(name) {
  if (typeof name !== "string" || name.length === 0 || name.length > MAX_NAME_BYTES || !NAME.test(name))
    throw new WireError("Invalid topic or method name");
  return name;
}

export const toBytes = (x) =>
  Buffer.isBuffer(x) ? x : Buffer.from(x.buffer, x.byteOffset, x.byteLength);
export const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};
export const sha512 = (...parts) => {
  const h = createHash("sha512");
  for (const p of parts) h.update(p);
  return h.digest();
};
export function messageId(topic, payload) {
  return sha256("Lathen/p2p/message-id/v1", Buffer.from([topic.length]), topic, payload);
}
export function peerIdOf(publicKey) {
  return sha256("Lathen/p2p/peer-id/v1", publicKey).toString("hex");
}
// docs/chain/consensus.md 4.2: id = H("Lathen/validator-id/v1" || consensusKey).
// H is SHA-512 here (the project's 64-byte commitment hash); the consensus
// engine may pass its own `validatorIdOf` if it settles on something else.
export function validatorKeyIdOf(publicKey) {
  return sha512("Lathen/validator-id/v1", publicKey).toString("hex");
}

class Reader {
  constructor(buf) {
    this.buf = buf;
    this.at = 0;
  }
  need(n) {
    if (n < 0 || this.at + n > this.buf.length) throw new WireError("Truncated message");
  }
  u8() {
    this.need(1);
    return this.buf[this.at++];
  }
  u16() {
    this.need(2);
    const v = this.buf.readUInt16BE(this.at);
    this.at += 2;
    return v;
  }
  u32() {
    this.need(4);
    const v = this.buf.readUInt32BE(this.at);
    this.at += 4;
    return v;
  }
  u64() {
    this.need(8);
    const v = this.buf.readBigUInt64BE(this.at);
    this.at += 8;
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new WireError("Integer out of range");
    return Number(v);
  }
  bytes(n) {
    this.need(n);
    const v = this.buf.subarray(this.at, this.at + n);
    this.at += n;
    return v;
  }
  name() {
    const n = this.u8();
    return checkName(this.bytes(n).toString("latin1"));
  }
  rest() {
    const v = this.buf.subarray(this.at);
    this.at = this.buf.length;
    return v;
  }
  end() {
    if (this.at !== this.buf.length) throw new WireError("Trailing bytes");
  }
}

const u8 = (v) => Buffer.from([v]);
function u16(v) {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(v);
  return b;
}
function u32(v) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(v >>> 0);
  return b;
}
function u64(v) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(v));
  return b;
}
const name = (s) => {
  checkName(s);
  return Buffer.concat([u8(s.length), Buffer.from(s, "latin1")]);
};

function ids(kind, topic, list) {
  if (list.length === 0 || list.length > MAX_IDS_PER_ANNOUNCE) throw new WireError("Bad id count");
  for (const id of list) if (id.length !== MESSAGE_ID_BYTES) throw new WireError("Bad message id");
  return Buffer.concat([u8(kind), name(topic), u16(list.length), ...list]);
}
export const encodeHave = (topic, list) => ids(KIND.HAVE, topic, list);
export const encodeWant = (topic, list) => ids(KIND.WANT, topic, list);
export const encodeMsg = (topic, payload) => Buffer.concat([u8(KIND.MSG), name(topic), payload]);
export const encodeReq = (id, method, body) =>
  Buffer.concat([u8(KIND.REQ), u32(id), name(method), body]);
export const encodeRes = (id, status, body) =>
  Buffer.concat([u8(KIND.RES), u32(id), u8(status), body]);
// A stem hop. `pad` > 0 rounds the frame body up to a multiple of `pad` bytes
// with zeros so that every stem message of a class has the same length.
export function encodeStem(topic, payload, pad = 0) {
  const head = Buffer.concat([u8(KIND.STEM), name(topic), u32(payload.length)]),
    used = head.length + payload.length,
    total = pad > 0 ? Math.ceil(used / pad) * pad : used;
  return Buffer.concat([head, payload, Buffer.alloc(total - used)]);
}
export const encodePing = (nonce) => Buffer.concat([u8(KIND.PING), nonce]);
export const encodePong = (nonce) => Buffer.concat([u8(KIND.PONG), nonce]);
export function encodeStatus(height, tip = Buffer.alloc(0)) {
  if (!Number.isSafeInteger(height) || height < 0) throw new WireError("Bad height");
  if (tip.length > MAX_TIP_BYTES) throw new WireError("Bad tip");
  return Buffer.concat([u8(KIND.STATUS), u64(height), u8(tip.length), tip]);
}

export function decode(buf) {
  const r = new Reader(toBytes(buf)),
    kind = r.u8();
  switch (kind) {
    case KIND.HAVE:
    case KIND.WANT: {
      const topic = r.name(),
        count = r.u16();
      if (count === 0 || count > MAX_IDS_PER_ANNOUNCE) throw new WireError("Bad id count");
      const list = [];
      for (let i = 0; i < count; i++) list.push(r.bytes(MESSAGE_ID_BYTES));
      r.end();
      return { kind, topic, ids: list };
    }
    case KIND.MSG:
      return { kind, topic: r.name(), payload: r.rest() };
    case KIND.REQ:
      return { kind, id: r.u32(), method: r.name(), body: r.rest() };
    case KIND.RES: {
      const id = r.u32(),
        status = r.u8();
      if (status > RES_BUSY) throw new WireError("Bad response status");
      return { kind, id, status, body: r.rest() };
    }
    case KIND.STEM: {
      const topic = r.name(),
        length = r.u32(),
        payload = r.bytes(length),
        padding = r.rest();
      for (const b of padding) if (b !== 0) throw new WireError("Non-zero padding");
      return { kind, topic, payload };
    }
    case KIND.PING:
    case KIND.PONG: {
      const nonce = r.bytes(8);
      r.end();
      return { kind, nonce };
    }
    case KIND.STATUS: {
      const height = r.u64(),
        n = r.u8();
      if (n > MAX_TIP_BYTES) throw new WireError("Bad tip");
      const tip = r.bytes(n);
      r.end();
      return { kind, height, tip };
    }
    default:
      throw new WireError("Unknown message kind");
  }
}

// Request parameters and results: raw bytes, JSON, or nothing.
export function encodeValue(value) {
  if (value === undefined) return u8(2);
  if (value instanceof Uint8Array) return Buffer.concat([u8(0), toBytes(value)]);
  let text;
  try {
    text = JSON.stringify(value);
  } catch {
    throw new P2PError("EENCODE", "Value is not JSON-serialisable");
  }
  if (text === undefined) throw new P2PError("EENCODE", "Value is not JSON-serialisable");
  return Buffer.concat([u8(1), Buffer.from(text, "utf8")]);
}
export function decodeValue(buf) {
  if (buf.length === 0) throw new WireError("Empty value");
  const body = buf.subarray(1);
  if (buf[0] === 0) return new Uint8Array(body); // a copy the receiver owns
  if (buf[0] === 2) {
    if (body.length) throw new WireError("Trailing bytes");
    return undefined;
  }
  if (buf[0] !== 1) throw new WireError("Unknown value tag");
  try {
    return JSON.parse(body.toString("utf8"));
  } catch {
    throw new WireError("Malformed JSON value");
  }
}

// Length-prefixed framing used on the socket: u32 big-endian body length, then
// the body. The limit is checked on the 4 length bytes alone, before any body
// byte is buffered.
export class FrameDecoder {
  constructor(maxBody) {
    this.max = maxBody;
    this.chunks = [];
    this.size = 0;
  }
  setMax(maxBody) {
    this.max = maxBody;
  }
  get buffered() {
    return this.size;
  }
  push(chunk) {
    this.chunks.push(chunk);
    this.size += chunk.length;
  }
  // One complete frame body, or null when more bytes are needed. Called in a
  // loop so the caller can change the limit between frames.
  next() {
    if (this.size < 4) return null;
    if (this.chunks[0].length < 4) this.chunks = [Buffer.concat(this.chunks)];
    const length = this.chunks[0].readUInt32BE(0);
    if (length === 0) throw new WireError("Empty frame");
    if (length > this.max) throw new WireError("Oversized frame");
    if (this.size < 4 + length) return null;
    const all = this.chunks.length === 1 ? this.chunks[0] : Buffer.concat(this.chunks),
      body = all.subarray(4, 4 + length),
      rest = all.subarray(4 + length);
    this.chunks = rest.length ? [rest] : [];
    this.size = rest.length;
    return body;
  }
}
// Chain id and genesis hash as bytes: hex text, raw bytes, or any other text.
export function chainBytes(value, label = "chain binding") {
  let out;
  if (value instanceof Uint8Array) out = Buffer.from(value);
  else if (typeof value === "string" && value.length > 0)
    out = /^([0-9a-fA-F]{2})+$/.test(value) ? Buffer.from(value, "hex") : Buffer.from(value, "utf8");
  else throw new TypeError(`${label} is required`);
  if (out.length === 0 || out.length > 64) throw new TypeError(`${label} must be 1-64 bytes`);
  return out;
}
export function frame(body) {
  const head = Buffer.alloc(4);
  head.writeUInt32BE(body.length);
  return Buffer.concat([head, body]);
}
