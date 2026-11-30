// Lathen P2P transport over TCP (node:net only): persistent connections, the
// handshake and record layer of js/p2p-crypto.mjs, strict framing, three
// prioritised send channels with fragmentation, backpressure, slow-peer and
// oversized-message handling.
//
// See docs/chain/p2p.md.
import net from "node:net";
import { FrameDecoder, P2PError, WireError, frame } from "./p2p-wire.mjs";
import {
  CHANNELS,
  FLAG_FIN,
  HANDSHAKE_MAX_FRAME,
  HandshakeError,
  RECORD,
  RECORD_HEADER,
  RecordError,
  RecordOpener,
  RecordSealer,
  SIZES,
  createHandshake,
} from "./p2p-crypto.mjs";
import { formatAddr, isLoopback, normalizeIp } from "./p2p-peers.mjs";
import { maxMessageBytes } from "./p2p-core.mjs";

// A non-final fragment smaller than this is a protocol violation: it stops a
// peer from making reassembly expensive with a stream of tiny records.
export const MIN_FRAGMENT_BYTES = 1024;
const CLOSE_LINGER_MS = 1_000;
// Bytes handed to the kernel/socket buffer before waiting for it to drain.
const SOCKET_BUFFER_BYTES = 256 * 1024;

export function createTcpTransport({ identity, listen = null, chainId, genesisHash, limits, allowNonLoopback = false, validatorIdOf, version }) {
  const maxMessage = maxMessageBytes(limits),
    recordBytes = Math.min(64 * 1024, Math.max(MIN_FRAGMENT_BYTES, limits.recordBytes)),
    // What this node accepts in one record, whatever fragment size the sender chose.
    maxRecordFrame = 64 * 1024 + RECORD_HEADER + SIZES.tag,
    conns = new Set();
  let server = null,
    address = null,
    pendingInbound = 0;

  const transport = {
    gate: null,
    onLink: null,
    async listen() {
      if (!listen) return null;
      const host = listen.host ?? "127.0.0.1";
      if (!isLoopback(host) && !(allowNonLoopback || listen.allowNonLoopback))
        throw new P2PError("EBIND", "Refusing a non-loopback P2P bind address without allowNonLoopback");
      server = net.createServer({ noDelay: true, keepAlive: true }, (socket) => {
        const ip = normalizeIp(socket.remoteAddress ?? "");
        // Refused before a single byte is read or any cryptography is done.
        if (pendingInbound >= limits.maxPendingHandshakes || !transport.gate?.admit(ip)) return socket.destroy();
        connection(socket, "inbound", { ip, port: socket.remotePort });
      });
      server.maxConnections = limits.maxInbound + limits.maxPendingHandshakes + limits.maxOutbound;
      await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen({ host, port: listen.port ?? 0, exclusive: true }, () => {
          server.off("error", reject);
          resolve();
        });
      });
      server.on("error", () => {});
      address = { host, port: server.address().port };
      return address;
    },
    dial({ host, port, expectedId }) {
      return new Promise((resolve, reject) => {
        const socket = net.connect({ host, port, noDelay: true, keepAlive: true });
        connection(socket, "outbound", { ip: host, port, dialAddr: formatAddr(host, port), expectedId, resolve, reject });
      });
    },
    async close() {
      for (const conn of [...conns]) conn.shutdown("stopped");
      const s = server;
      server = null;
      address = null;
      if (s) await new Promise((resolve) => s.close(() => resolve()));
    },
    // For tests that need to speak raw bytes to a listening node.
    _connections: conns,
  };

  function connection(socket, direction, info) {
    const inbound = direction === "inbound",
      decoder = new FrameDecoder(HANDSHAKE_MAX_FRAME),
      queues = Array.from({ length: CHANNELS }, () => []),
      partial = Array.from({ length: CHANNELS }, () => ({ chunks: [], size: 0 })),
      handshake = createHandshake({
        role: inbound ? "responder" : "initiator",
        identity,
        chainId,
        genesisHash,
        listenPort: address?.port ?? 0,
        expectedPeerId: info.expectedId ?? null,
        validatorIdOf,
        ...(version === undefined ? {} : { version }),
      });
    let state = "handshake", // -> "open" -> "closed"
      sealer = null,
      opener = null,
      link = null,
      queued = 0,
      lastProgress = Date.now(),
      stallTimer = null,
      settled = false;
    if (inbound) pendingInbound++;
    const handshakeTimer = setTimeout(() => fail("handshake-timeout", true), limits.handshakeTimeoutMs);
    handshakeTimer.unref?.();
    socket.setTimeout(2 * (limits.pingIntervalMs + limits.pingTimeoutMs), () => fail("idle", false));

    const conn = {
      shutdown(reason) {
        close(reason);
      },
    };
    conns.add(conn);

    function leaveHandshake() {
      clearTimeout(handshakeTimer);
      if (inbound) pendingInbound--;
    }
    // Tear down. `remoteFault` means the other side broke the protocol.
    function fail(reason, remoteFault, reply = null) {
      if (state === "closed") return;
      const was = state;
      state = "closed";
      conns.delete(conn);
      clearInterval(stallTimer);
      if (was === "handshake") {
        leaveHandshake();
        if (reply && !socket.destroyed) socket.end(frame(reply));
        else socket.destroy();
        const linger = setTimeout(() => socket.destroy(), CLOSE_LINGER_MS);
        linger.unref?.();
        if (remoteFault && inbound) transport.gate?.strike(info.ip, reason);
        if (!settled && info.reject) {
          settled = true;
          info.reject(new P2PError(remoteFault ? "EHANDSHAKE" : "ECONNECT", reason));
        }
        return;
      }
      socket.destroy();
      if (remoteFault) transport.gate?.strike(info.ip, reason);
      link.closed = true;
      link.onClose?.(reason, remoteFault);
    }
    // Orderly local close: tell the peer, flush, then drop the socket.
    function close(reason) {
      if (state === "closed") return;
      if (state === "handshake") return fail(reason, false);
      state = "closed";
      conns.delete(conn);
      clearInterval(stallTimer);
      link.closed = true;
      try {
        socket.end(frame(sealer.seal(RECORD.CLOSE, 0, 0, Buffer.from(String(reason).slice(0, 64), "utf8"))));
      } catch {
        /* socket already gone */
      }
      const linger = setTimeout(() => socket.destroy(), CLOSE_LINGER_MS);
      linger.unref?.();
      link.onClose?.(reason, false);
    }

    function open(done) {
      leaveHandshake();
      state = "open";
      decoder.setMax(maxRecordFrame);
      sealer = new RecordSealer(done.sendKey, limits);
      opener = new RecordOpener(done.recvKey);
      done.sendKey.fill(0);
      done.recvKey.fill(0);
      link = {
        peerId: done.remote.peerId,
        publicKey: done.remote.publicKey,
        validatorKeyId: done.remote.validatorKeyId,
        direction,
        ip: normalizeIp(socket.remoteAddress ?? info.ip),
        port: socket.remotePort ?? info.port,
        dialAddr: info.dialAddr ?? null,
        listenPort: done.remote.listenPort,
        onMessage: null,
        onClose: null,
        closed: false,
        get queuedBytes() {
          return queued;
        },
        // false = not queued (link closed or the peer is not draining fast enough).
        send(bytes, priority = 1) {
          if (state !== "open") return false;
          if (bytes.length === 0 || bytes.length > maxMessage) return false;
          if (queued + bytes.length > limits.maxSendQueueBytes) return false;
          if (queued === 0) lastProgress = Date.now();
          queues[Math.min(CHANNELS - 1, Math.max(0, priority))].push({ bytes, at: 0 });
          queued += bytes.length;
          pump();
          return true;
        },
        close(reason = "closed") {
          close(reason);
        },
        // Test hooks: force a key update now; read the current key epochs.
        _rekey: () => socket.write(frame(sealer.rekey())),
        _epochs: () => ({ send: sealer.epoch, recv: opener.epoch }),
        _socket: socket,
      };
      // A peer that stops reading is disconnected, not waited for.
      stallTimer = setInterval(() => {
        if (queued > 0 && Date.now() - lastProgress > limits.stallMs) fail("slow-peer", false);
      }, Math.max(50, Math.floor(limits.stallMs / 4)));
      stallTimer.unref?.();
      transport.onLink?.(link);
      if (!settled && info.resolve) {
        settled = true;
        info.resolve(link);
      }
    }

    // Highest-priority channel first; one record at a time so that a control
    // message never waits behind more than one fragment of a bulk transfer.
    function pump() {
      if (state !== "open" || socket.writableLength >= SOCKET_BUFFER_BYTES) return;
      // Records produced in one pass leave in one write to the kernel.
      socket.cork();
      try {
        fill();
      } finally {
        socket.uncork();
      }
    }
    function fill() {
      while (state === "open" && socket.writableLength < SOCKET_BUFFER_BYTES) {
        const channel = queues.findIndex((q) => q.length > 0);
        if (channel < 0) return;
        const head = queues[channel][0],
          end = Math.min(head.bytes.length, head.at + recordBytes),
          fin = end === head.bytes.length;
        if (sealer.needsRekey()) socket.write(frame(sealer.rekey()));
        const body = sealer.seal(RECORD.DATA, channel, fin ? FLAG_FIN : 0, head.bytes.subarray(head.at, end));
        queued -= end - head.at;
        head.at = end;
        if (fin) queues[channel].shift();
        socket.write(frame(body), () => {
          lastProgress = Date.now();
        });
      }
    }

    function onFrame(body) {
      if (state === "handshake") {
        const step = handshake.receive(body);
        for (const out of step.send) socket.write(frame(out));
        if (step.done) open(step.done);
        return;
      }
      const record = opener.open(body);
      if (record.type === RECORD.KEY_UPDATE) return;
      if (record.type === RECORD.CLOSE) {
        state = "closed";
        conns.delete(conn);
        clearInterval(stallTimer);
        socket.destroy();
        link.closed = true;
        return void link.onClose?.("closed", false);
      }
      const slot = partial[record.channel],
        fin = (record.flags & FLAG_FIN) !== 0;
      if (!fin && record.data.length < MIN_FRAGMENT_BYTES) throw new RecordError("short-fragment");
      if (record.data.length === 0) throw new RecordError("empty-fragment");
      slot.size += record.data.length;
      if (slot.size > maxMessage) throw new RecordError("oversized-message");
      slot.chunks.push(record.data);
      if (!fin) return;
      const message = slot.chunks.length === 1 ? slot.chunks[0] : Buffer.concat(slot.chunks, slot.size);
      slot.chunks = [];
      slot.size = 0;
      link.onMessage?.(message);
    }

    socket.on("connect", () => {
      if (state !== "handshake" || inbound) return;
      socket.write(frame(handshake.start()));
    });
    socket.on("data", (chunk) => {
      if (state === "closed") return;
      try {
        decoder.push(chunk);
        for (let body; state !== "closed" && (body = decoder.next()) !== null; ) onFrame(body);
      } catch (error) {
        if (error instanceof HandshakeError) return fail(error.reason, true, inbound ? error.reply : null);
        if (error instanceof RecordError) return fail(error.reason, true);
        if (error instanceof WireError) return fail(state === "handshake" ? "bad-handshake-frame" : "bad-frame", true);
        fail("internal-error", false);
        throw error;
      }
    });
    socket.on("drain", pump);
    socket.on("error", () => {});
    socket.on("close", () => {
      // A connection that ends without an authenticated CLOSE record was cut
      // (or truncated by someone on the path); mid-frame is always an error.
      if (state === "handshake") fail(decoder.buffered > 0 ? "truncated-handshake" : "connection-closed", decoder.buffered > 0);
      else if (state === "open") fail(decoder.buffered > 0 ? "truncated-frame" : "connection-lost", false);
    });
    return conn;
  }
  return transport;
}
