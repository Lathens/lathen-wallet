// Settings of the app itself (not secret): how the network is reached and how the window behaves.
// Until the person has finished the setup (`configured`), the app connects to nothing.
import fs from "node:fs";
import path from "node:path";

export const MODES = Object.freeze(["own", "remote", "offline"]);
export const ROUTES = Object.freeze(["tor", "proxy", "direct"]);
export const DEFAULTS = Object.freeze({ configured: false, mode: "offline", route: "tor", nodeUrl: "", proxy: "", nodeDir: "", autoConnect: false, blockCapture: true, lockOnMinimize: false, lastWallet: "" });

export function checkNodeUrl(v) {
  if (v === "") return "";
  let u;
  try {
    u = new URL(String(v));
  } catch {
    throw Error("That is not a node address");
  }
  const loop = ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);
  if (u.username || u.password || u.search || u.hash || !(u.protocol === "https:" || (u.protocol === "http:" && (loop || u.hostname.endsWith(".onion"))))) throw Error("Use an https address, or http for a node on this computer or an .onion node");
  return u.href.replace(/\/+$/, "");
}
export function checkProxy(v) {
  if (v === "") return "";
  const m = /^(?:socks5:\/\/)?([a-z0-9.-]+):(\d{1,5})$/i.exec(String(v).trim());
  if (!m || Number(m[2]) < 1 || Number(m[2]) > 65535) throw Error("Use a SOCKS5 proxy such as 127.0.0.1:9050");
  return `socks5://${m[1]}:${Number(m[2])}`;
}
const oneOf = (list) => (v) => {
  if (!list.includes(v)) throw Error("Unknown choice");
  return v;
};
const flag = (v) => v === true;
const CHECK = {
  configured: flag, mode: oneOf(MODES), route: oneOf(ROUTES), nodeUrl: checkNodeUrl, proxy: checkProxy, autoConnect: flag, blockCapture: flag, lockOnMinimize: flag,
  nodeDir: (v) => {
    if (v !== "" && !path.isAbsolute(String(v))) throw Error("Choose a folder");
    return String(v);
  },
  lastWallet: (v) => (/^[A-Za-z0-9_-]{0,64}$/.test(String(v)) ? String(v) : ""),
};
function validate(s) {
  if (s.mode !== "offline" && s.route === "proxy" && !s.proxy) throw Error("Enter the proxy address");
  if (s.route !== "tor" && s.route !== "proxy" && /\.onion(:|\/|$)/.test(s.nodeUrl)) throw Error("An .onion node needs Tor");
  return s;
}

export function createSettings(dir) {
  const file = path.join(dir, "desktop.json");
  let value = { ...DEFAULTS };
  try {
    const j = JSON.parse(fs.readFileSync(file, "utf8")), next = { ...DEFAULTS };
    for (const k of Object.keys(CHECK)) if (j[k] !== undefined) next[k] = CHECK[k](j[k]);
    value = validate(next);
  } catch {
    // Missing or damaged: back to "not set up", which connects to nothing. A proxy is never silently dropped.
    value = { ...DEFAULTS };
  }
  return {
    get: () => ({ ...value }),
    set(patch) {
      const next = { ...value };
      for (const [k, v] of Object.entries(patch ?? {})) {
        if (!Object.hasOwn(CHECK, k)) throw Error("Unknown setting");
        next[k] = CHECK[k](v);
      }
      validate(next);
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(file + ".tmp", JSON.stringify(next, null, 1));
      fs.renameSync(file + ".tmp", file);
      value = next;
      return { ...value };
    },
  };
}

/** Which upstream a /net/<service>/<path> request goes to, or null if it is not allowed. */
export function upstream(pathname, search, method, { nodeUrl, mediaUrl }) {
  const m = /^\/net\/(node|media)(\/[A-Za-z0-9/_.-]*)$/.exec(pathname);
  if (!m || m[2].includes("..") || m[2].includes("//")) return null;
  const [, service, rest] = m;
  if (service === "node" && !["GET", "POST"].includes(method)) return null;
  if (service === "media" && !(/^\/(media|cards)(\/[0-9a-f]{64})?$/.test(rest) && ["GET", "PUT"].includes(method))) return null;
  const base = service === "node" ? nodeUrl : mediaUrl;
  return base ? base.replace(/\/+$/, "") + rest + search : null;
}
