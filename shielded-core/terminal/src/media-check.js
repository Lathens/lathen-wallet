/*
 * Strict still-image check for token images (docs/protocol/token-metadata.md).
 *
 * ONE implementation, two users: the launch form runs it in the browser before
 * uploading, and shielded-core/media/media-server.mjs runs the very same code
 * on every upload (the server never trusts the browser's check or header).
 *
 * Accepted: PNG, JPEG, WebP. Still images only, at most MAX_SIDE x MAX_SIDE
 * pixels and MAX_BYTES bytes, with a fixed chunk/marker allow-list, so an
 * accepted file has no metadata (EXIF, XMP, text, colour profiles), no
 * animation, no trailing bytes and no second payload. Anything the checker
 * cannot positively validate is refused, not repaired.
 *
 * check(bytes: Uint8Array) -> { ok: true, mediaType, width, height }
 *                           | { ok: false, reason }
 */
(function (T) {
  "use strict";

  const MAX_BYTES = 512000;
  const MAX_SIDE = 1024;
  const TYPES = Object.freeze(["image/png", "image/jpeg", "image/webp"]);

  const no = (reason) => ({ ok: false, reason });
  const be32 = (b, i) => ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
  const le32 = (b, i) => (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0;
  const le16 = (b, i) => b[i] | (b[i + 1] << 8);
  const ascii = (b, i, n) => String.fromCharCode(...b.subarray(i, i + n));

  let crcTable = null;
  function crc32(b, start, end) {
    if (!crcTable) {
      crcTable = new Uint32Array(256);
      for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
        crcTable[n] = c >>> 0;
      }
    }
    let c = 0xffffffff;
    for (let i = start; i < end; i++) c = crcTable[(c ^ b[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  }

  function dims(mediaType, width, height) {
    if (!(width >= 1 && height >= 1)) return no("the image has no size");
    if (width > MAX_SIDE || height > MAX_SIDE) return no("the image is larger than " + MAX_SIDE + " x " + MAX_SIDE + " pixels");
    return { ok: true, mediaType, width, height };
  }

  /* ---- PNG ------------------------------------------------------------- */
  const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  // Critical chunks plus transparency, gamma, chromaticity, sRGB and pixel size. No text, time, profile or EXIF chunk.
  const PNG_OK = new Set(["IHDR", "PLTE", "IDAT", "IEND", "tRNS", "gAMA", "cHRM", "sRGB", "pHYs"]);

  function png(b) {
    let i = 8;
    let width = 0, height = 0, idat = 0, first = true, ended = false;
    while (i < b.length) {
      if (ended) return no("data after the end of the PNG");
      if (i + 12 > b.length) return no("truncated PNG");
      const len = be32(b, i);
      const type = ascii(b, i + 4, 4);
      if (len > 0x7fffffff || i + 12 + len > b.length) return no("truncated PNG");
      if (!PNG_OK.has(type)) return no("the PNG has a chunk that is not allowed (" + (/^[A-Za-z]{4}$/.test(type) ? type : "unknown") + ")");
      if (be32(b, i + 8 + len) !== crc32(b, i + 4, i + 8 + len)) return no("the PNG is corrupt (checksum)");
      if (first) {
        if (type !== "IHDR" || len !== 13) return no("the PNG does not start with a header");
        width = be32(b, i + 8);
        height = be32(b, i + 12);
        if (b[i + 18] !== 0) return no("the PNG uses an unsupported compression method");
        if (b[i + 19] !== 0) return no("the PNG uses an unsupported filter method");
        if (b[i + 20] > 1) return no("the PNG uses an unsupported interlace method");
        first = false;
      } else if (type === "IHDR") return no("the PNG has two headers");
      if (type === "IDAT") idat++;
      if (type === "IEND") {
        if (len !== 0 || !idat) return no("the PNG has no image data");
        ended = true;
      }
      i += 12 + len;
    }
    if (!ended) return no("the PNG has no end marker");
    return dims("image/png", width, height);
  }

  /* ---- JPEG ------------------------------------------------------------ */
  function jpeg(b) {
    let i = 2;
    let width = 0, height = 0, sof = false, scans = 0;
    for (;;) {
      if (i + 2 > b.length || b[i] !== 0xff) return no("the JPEG has a broken segment");
      const m = b[i + 1];
      if (m === 0xd9) {
        if (!sof || !scans) return no("the JPEG has no image data");
        if (i + 2 !== b.length) return no("data after the end of the JPEG");
        return dims("image/jpeg", width, height);
      }
      if (i + 4 > b.length) return no("truncated JPEG");
      const len = (b[i + 2] << 8) | b[i + 3];
      if (len < 2 || i + 2 + len > b.length) return no("truncated JPEG");
      const body = i + 4;
      if (m === 0xc0 || m === 0xc1 || m === 0xc2) {
        if (sof || len < 8) return no("the JPEG has a broken frame header");
        sof = true;
        height = (b[body + 1] << 8) | b[body + 2];
        width = (b[body + 3] << 8) | b[body + 4];
      } else if (m === 0xc4 || m === 0xdb || m === 0xdd) {
        /* Huffman tables, quantization tables, restart interval */
      } else if (m === 0xe0) {
        if (ascii(b, body, Math.min(4, len - 2)) !== "JFIF") return no("the JPEG has an unrecognised application segment");
      } else if (m === 0xee) {
        if (ascii(b, body, Math.min(5, len - 2)) !== "Adobe") return no("the JPEG has an unrecognised application segment");
      } else if (m === 0xda) {
        if (!sof) return no("the JPEG scan comes before its frame header");
        scans++;
        i += 2 + len;
        // Entropy-coded data: runs until the next real marker.
        for (;;) {
          if (i >= b.length) return no("truncated JPEG");
          if (b[i] !== 0xff) {
            i++;
            continue;
          }
          const n = b[i + 1];
          if (n === undefined) return no("truncated JPEG");
          if (n === 0 || (n >= 0xd0 && n <= 0xd7)) i += 2;
          else if (n === 0xff) i++;
          else break;
        }
        continue;
      } else {
        return no("the JPEG has a segment that is not allowed (metadata, notes or an unsupported coding)");
      }
      i += 2 + len;
    }
  }

  /* ---- WebP ------------------------------------------------------------ */
  function webp(b) {
    if (le32(b, 4) + 8 !== b.length) return no("the WebP size field does not match the file");
    let i = 12;
    let canvas = null, alpha = 0, bitstream = null;
    let n = 0;
    while (i < b.length) {
      if (i + 8 > b.length) return no("truncated WebP");
      const type = ascii(b, i, 4);
      const len = le32(b, i + 4);
      const end = i + 8 + len;
      if (end > b.length) return no("truncated WebP");
      const d = i + 8;
      if (type === "VP8X") {
        if (n !== 0 || len !== 10) return no("the WebP extended header is broken");
        if (b[d] & ~0x10) return no("the WebP is animated or carries metadata or a colour profile");
        canvas = { w: (b[d + 4] | (b[d + 5] << 8) | (b[d + 6] << 16)) + 1, h: (b[d + 7] | (b[d + 8] << 8) | (b[d + 9] << 16)) + 1 };
      } else if (type === "ALPH") {
        if (!canvas || bitstream || alpha++) return no("the WebP chunks are out of order");
      } else if (type === "VP8 ") {
        if (bitstream || len < 10 || (b[d] & 1) !== 0 || b[d + 3] !== 0x9d || b[d + 4] !== 0x01 || b[d + 5] !== 0x2a) return no("the WebP image data is not a lossy key frame");
        bitstream = { w: le16(b, d + 6) & 0x3fff, h: le16(b, d + 8) & 0x3fff };
      } else if (type === "VP8L") {
        if (bitstream || len < 5 || b[d] !== 0x2f) return no("the WebP image data is not valid lossless data");
        const bits = le32(b, d + 1);
        bitstream = { w: (bits & 0x3fff) + 1, h: ((bits >>> 14) & 0x3fff) + 1 };
      } else return no("the WebP has a chunk that is not allowed");
      n++;
      i = end + (len & 1);
    }
    if (i !== b.length || !bitstream) return no("the WebP has no image data");
    if (canvas && (canvas.w !== bitstream.w || canvas.h !== bitstream.h)) return no("the WebP canvas does not match its image");
    return dims("image/webp", bitstream.w, bitstream.h);
  }

  function check(bytes) {
    if (!(bytes instanceof Uint8Array)) return no("not bytes");
    if (bytes.length < 16) return no("the file is too small to be an image");
    if (bytes.length > MAX_BYTES) return no("the image is larger than " + MAX_BYTES + " bytes");
    if (PNG_SIG.every((v, k) => bytes[k] === v)) return png(bytes);
    if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return jpeg(bytes);
    if (ascii(bytes, 0, 4) === "RIFF" && ascii(bytes, 8, 4) === "WEBP") return webp(bytes);
    return no("only PNG, JPEG and WebP images are accepted");
  }

  async function sha256Hex(bytes) {
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest), (x) => x.toString(16).padStart(2, "0")).join("");
  }

  T.mediaCheck = Object.freeze({ check, sha256Hex, MAX_BYTES, MAX_SIDE, TYPES });
})((globalThis.XLHT = globalThis.XLHT || {}));
