// Lathen Wallet for the desktop.
//
// The window is sandboxed, shows only pinned files (lib/release.mjs) from the app's own lathen://
// origin, and cannot reach the network itself: every request goes through /net/... below, and only
// while `link` is up. Nothing is contacted before the person has chosen how to connect (setup), and
// nothing after "Disconnect". Keys exist only in the window's key worker while a wallet is unlocked.
import { app, BrowserWindow, Menu, dialog, ipcMain, powerMonitor, protocol, safeStorage, session, shell, utilityProcess } from "electron";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { loadRelease } from "./lib/release.mjs";
import { createWallets } from "./lib/wallets.mjs";
import { createSettings, upstream } from "./lib/settings.mjs";
import { createTor } from "./lib/tor.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEV = !app.isPackaged;
const ORIGIN = "lathen://wallet";
const TEST = DEV && process.env.LATHEN_DESKTOP_TEST ? JSON.parse(fs.readFileSync(process.env.LATHEN_DESKTOP_TEST, "utf8")) : {};
const STAGED = !DEV || TEST.staged === true;
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json", ".svg": "image/svg+xml", ".wasm": "application/wasm" };
const CSP = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'; img-src 'self' blob:; style-src 'self'; font-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const MAX_REQUEST = 48 * 1024 * 1024;

// A debugger attached to the window could read keys: the packaged app does not start with one.
if (!DEV && ["remote-debugging-port", "remote-debugging-pipe", "inspect", "inspect-brk", "js-flags", "load-extension", "disable-web-security", "no-sandbox"].some((s) => app.commandLine.hasSwitch(s))) app.exit(1);
if (TEST.userData) app.setPath("userData", TEST.userData);
if (!app.requestSingleInstanceLock()) app.exit(0);
app.enableSandbox();
// Chromium's own background traffic (update pings, field trials, DNS prefetch) has no place here.
for (const s of ["disable-background-networking", "disable-component-update", "disable-domain-reliability", "no-pings"]) app.commandLine.appendSwitch(s);
protocol.registerSchemesAsPrivileged([{ scheme: "lathen", privileges: { standard: true, secure: true, supportFetchAPI: true, codeCache: true } }]);

let win = null, files = null, releaseHash = "", pin = {}, wallets = null, current = null, settings = null, netSession = null, operator = null, genesisText = "", genesis = null, tor = null;

// ---- log: what the app did, never what the person did -----------------------------------------
const logLines = [];
function log(text) {
  logLines.push({ at: Date.now(), text: String(text).slice(0, 300) });
  if (logLines.length > 1000) logLines.shift();
  send("log", logLines.at(-1));
}
const send = (event, data) => win && !win.isDestroyed() && win.webContents.send("lathen:event", event, data);

// ---- connection -------------------------------------------------------------------------------
// state: offline | tor | starting | connecting | online | error
const link = { want: false, state: "offline", error: "", peer: 0, ms: 0, since: 0, epoch: 0 };
const ownNode = { child: null, state: "off", height: 0, source: 0, error: "", port: 0, wanted: false, restarts: 0, retry: null };
const source = () => settings.get().nodeUrl || operator.nodeUrl;
function linkView() {
  const s = settings.get();
  return { want: link.want, state: link.state, error: link.error, peer: link.peer, ms: link.ms, mode: s.mode, route: s.route, source: source(), tor: tor.view(), node: { state: ownNode.state, height: ownNode.height, source: ownNode.source, error: ownNode.error } };
}
const report = () => send("link", linkView());
function setLink(state, error = "") {
  if (link.state !== state || link.error !== error) log(error ? `Connection: ${state} (${error})` : `Connection: ${state}`);
  link.state = state;
  link.error = error;
  report();
}
let health = null;
async function connect() {
  const s = settings.get();
  if (!s.configured) throw Error("Finish the setup first");
  if (s.mode === "offline") throw Error("This wallet is set to stay offline. Change it in Settings, Node");
  if (link.want) return;
  link.want = true;
  const epoch = ++link.epoch, still = () => link.want && link.epoch === epoch;
  link.peer = 0;
  try {
    if (s.route === "tor") {
      setLink("tor");
      await tor.start();
      for (let i = 0; !tor.port; i++) {
        if (!still()) return;
        if (tor.view().state === "error") throw Error(tor.view().error);
        if (i > 1200) throw Error("Tor did not connect. Your network may block it");
        await new Promise((r) => setTimeout(r, 150));
      }
    }
    if (!still()) return;
    const rules = s.route === "tor" ? `socks5://127.0.0.1:${tor.port}` : s.route === "proxy" ? s.proxy : null;
    // With a proxy there is no direct fallback, and a node on this computer is reached directly.
    await netSession.setProxy(rules ? { mode: "fixed_servers", proxyRules: rules, proxyBypassRules: "127.0.0.1,localhost,[::1]" } : { mode: "direct" });
    await netSession.closeAllConnections();
    if (!still()) return;
    if (s.mode === "own") startOwnNode();
    setLink("connecting");
    await check(epoch);
    clearInterval(health);
    health = setInterval(() => check(epoch), 15000);
  } catch (e) {
    if (still()) {
      link.want = false;
      setLink("error", e.message);
      await teardown();
    }
  }
}
async function check(epoch) {
  if (!link.want || link.epoch !== epoch) return;
  try {
    const t = Date.now(), res = await outside(source() + "/headers?from=1&limit=1", { method: "GET" }), page = await res.json();
    if (!link.want || link.epoch !== epoch) return;
    if (!res.ok || !Array.isArray(page)) throw Error("That address does not answer like a Lathen node");
    if (page[0] && page[0].chain !== genesis.chainId) throw Error("That node is on another chain");
    link.peer = Number(res.headers.get("x-lathen-height")) || 0;
    link.ms = Date.now() - t;
    setLink("online");
  } catch (e) {
    if (link.want && link.epoch === epoch) setLink("connecting", /another chain|does not answer/.test(e.message) ? e.message : "No answer yet, retrying");
  }
}
async function teardown() {
  clearInterval(health);
  await stopOwnNode();
  await netSession.closeAllConnections();
  // Anything that still tried to connect would now have nowhere to go.
  await netSession.setProxy({ mode: "fixed_servers", proxyRules: "socks5://127.0.0.1:9", proxyBypassRules: "<-loopback>" });
  await tor.stop();
}
async function disconnect() {
  link.want = false;
  link.epoch++;
  await teardown();
  setLink("offline");
}
function outside(url, init) {
  if (!link.want) throw Error("Not connected");
  return netSession.fetch(url, { ...init, credentials: "omit", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer", bypassCustomProtocolHandlers: true, signal: AbortSignal.timeout(60000) });
}

// ---- own node -----------------------------------------------------------------------------------
// A full node in its own process: downloads blocks, verifies every certificate and every proof, and
// answers the wallet's reads. It listens on 127.0.0.1 only and opens no connection itself.
const nodeDir = () => settings.get().nodeDir || path.join(app.getPath("userData"), "node");
function startOwnNode() {
  ownNode.wanted = true;
  if (ownNode.child) return;
  Object.assign(ownNode, { state: "starting", error: "", port: 0 });
  log("Node: starting");
  const child = utilityProcess.fork(path.join(HERE, "lib", "node-process.mjs"), [], { serviceName: "Lathen node", stdio: "ignore" });
  ownNode.child = child;
  child.on("message", async (m) => {
    if (m.type === "fetch") {
      try {
        const res = await outside(source() + `/blocks?from=${Number(m.from)}&limit=${Number(m.limit)}`, { method: "GET" });
        const body = new Uint8Array(await res.arrayBuffer());
        child.postMessage({ type: "fetched", id: m.id, status: res.status, height: res.headers.get("x-lathen-height"), body });
      } catch {
        child.postMessage({ type: "fetched", id: m.id, status: 0 });
      }
    } else if (m.type === "status") {
      if (m.state !== ownNode.state) log(`Node: ${m.state}${m.error ? " (" + m.error + ")" : ""}`);
      if ((m.height ?? 0) > ownNode.height && m.height) log(`Node: verified to block ${m.height}`);
      Object.assign(ownNode, { state: m.state, height: m.height ?? ownNode.height, source: m.source ?? ownNode.source, error: m.error ?? "", port: m.port ?? ownNode.port });
      if (m.state === "ready") ownNode.restarts = 0;
      report();
    }
  });
  child.on("exit", () => {
    if (ownNode.child !== child) return;
    ownNode.child = null;
    ownNode.port = 0;
    if (ownNode.wanted && ownNode.restarts++ < 3) ownNode.retry = setTimeout(() => ownNode.wanted && startOwnNode(), 3000);
    else ownNode.state = ownNode.wanted ? "error" : "off";
    report();
  });
  const base = STAGED ? path.join(HERE, "app") : path.join(HERE, "..");
  child.postMessage({
    type: "start", core: STAGED ? path.join(base, "node", "shielded-core", "js") : path.join(base, "shielded-core", "js"),
    module: path.join(base, STAGED ? "wallet" : "wallet-web", "vendor", "lathen-v5", "js", "lathen-v5.mjs"), stateDir: nodeDir(), genesis: genesisText,
  });
}
function stopOwnNode() {
  ownNode.wanted = false;
  clearTimeout(ownNode.retry);
  const child = ownNode.child;
  if (!child) return Promise.resolve();
  return new Promise((resolve) => {
    const t = setTimeout(() => (child.kill(), resolve()), 8000);
    child.once("exit", () => (clearTimeout(t), (ownNode.state = "off"), resolve()));
    child.postMessage({ type: "stop" });
  });
}

// ---- what the window may fetch --------------------------------------------------------------------
const answer = (status, error) => new Response(JSON.stringify({ error }), { status, headers: { "Content-Type": "application/json" } });
async function network(req, url) {
  if (!link.want) return answer(503, "Not connected");
  const target = upstream(url.pathname, url.search, req.method, { nodeUrl: source(), mediaUrl: operator.mediaUrl });
  if (!target) return answer(404, "Not found");
  try {
    const body = ["POST", "PUT"].includes(req.method) ? await req.arrayBuffer() : undefined;
    if (body && body.byteLength > MAX_REQUEST) return answer(413, "Too large");
    const type = req.headers.get("content-type"), usesOwn = settings.get().mode === "own" && url.pathname.startsWith("/net/node/");
    let res;
    if (usesOwn && req.method === "GET") {
      // With the own node, reads never fall back to someone else's.
      if (ownNode.state !== "ready" || !ownNode.port) return answer(503, "Your node is still verifying");
      res = await fetch(`http://127.0.0.1:${ownNode.port}` + url.pathname.slice("/net/node".length) + url.search, { redirect: "error" });
    } else res = await outside(target, { method: req.method, body, headers: type ? { "Content-Type": type } : {} });
    if (usesOwn && req.method === "POST") ownNode.child?.postMessage({ type: "catch-up" });
    return new Response(res.body, { status: res.status, headers: { "Content-Type": res.headers.get("content-type") ?? "application/octet-stream", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });
  } catch {
    return answer(502, "The network could not be reached");
  }
}
async function serve(req) {
  const url = new URL(req.url);
  if (url.host !== "wallet") return answer(404, "Not found");
  if (url.pathname.startsWith("/net/")) return network(req, url);
  if (req.method !== "GET") return answer(405, "Not allowed");
  const name = url.pathname === "/" ? "desktop/index.html" : url.pathname.slice(1);
  const body = name === "config/operator.json" ? Buffer.from(JSON.stringify(pageConfig())) : name === "config/genesis.json" ? Buffer.from(genesisText) : /^(index|embed|popup)\.html$|^src\/(app|embed)\.js$/.test(name) ? null : files.get(name);
  if (!body) return answer(404, "Not found");
  return new Response(new Uint8Array(body), { headers: { "Content-Type": TYPES[path.extname(name)] ?? "application/octet-stream", "Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store", "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin" } });
}
const pageConfig = () => ({ ...operator, desktop: true, walletOrigin: ORIGIN, siteOrigins: [], nodeUrl: ORIGIN + "/net/node", mediaUrl: operator.mediaUrl ? ORIGIN + "/net/media" : null, indexerUrl: null, kdfIterations: TEST.kdfIterations ?? 2_000_000, allowLoopbackNode: false });

// ---- window -------------------------------------------------------------------------------------
const trusted = (e) => e.senderFrame && e.senderFrame === win?.webContents.mainFrame && e.senderFrame.url.startsWith(ORIGIN + "/");
function handle(name, fn) {
  ipcMain.handle("lathen:" + name, (e, ...args) => {
    if (!trusted(e)) throw Error("Refused");
    return fn(...args);
  });
}
const cipher = {
  // On Linux without a keyring Electron would "encrypt" with a fixed key: that is not protection.
  available: () => safeStorage.isEncryptionAvailable() && (process.platform !== "linux" || safeStorage.getSelectedStorageBackend() !== "basic_text"),
  encrypt: (text) => safeStorage.encryptString(text),
  decrypt: (bytes) => safeStorage.decryptString(bytes),
};
const need = () => {
  if (!current) throw Error("No wallet is open");
  return current.store;
};
const folderSize = (dir) => {
  let n = 0;
  try {
    for (const e of fs.readdirSync(dir, { withFileTypes: true, recursive: true })) if (e.isFile()) n += fs.statSync(path.join(e.parentPath, e.name)).size;
  } catch {
    /* not there yet */
  }
  return n;
};
const listening = (port) => new Promise((resolve) => {
  const s = net.connect({ host: "127.0.0.1", port });
  const done = (v) => (s.destroy(), resolve(v));
  s.setTimeout(400, () => done(false));
  s.once("connect", () => done(true));
  s.once("error", () => done(false));
});
function ipc() {
  handle("get", (key) => need().get(key));
  handle("put", (key, value) => need().put(key, value));
  handle("del", (key) => need().del(key));
  handle("wallets", () => wallets.list());
  handle("createWallet", (name) => {
    const id = wallets.create(name);
    current = { id, store: wallets.open(id) };
    return id;
  });
  handle("openWallet", (id) => {
    current = { id, store: wallets.open(id) };
    wallets.touch(id);
    settings.set({ lastWallet: id });
    return { id, name: wallets.name(id) };
  });
  handle("renameWallet", (name) => (wallets.rename(current.id, name), wallets.name(current.id)));
  handle("closeWallet", () => {
    if (current) wallets.discard(current.id);
    current = null;
  });
  handle("settings", () => ({ ...settings.get(), defaultNode: operator.nodeUrl, keychain: cipher.available(), version: app.getVersion() }));
  handle("set", async (patch) => {
    const before = settings.get(), s = settings.set(patch);
    if (win) win.setContentProtection(s.blockCapture);
    // A changed route or node never takes effect half way: the old connection is closed first.
    if (["mode", "route", "nodeUrl", "proxy", "nodeDir"].some((k) => before[k] !== s[k]) && link.want) {
      await disconnect();
      if (s.mode !== "offline") connect();
    } else report();
    return { ...s, defaultNode: operator.nodeUrl, keychain: cipher.available(), version: app.getVersion() };
  });
  handle("link", () => linkView());
  handle("connect", () => {
    connect();
  });
  handle("disconnect", () => disconnect());
  handle("findTor", async () => {
    // Looks on this computer only; contacts nothing outside.
    for (const port of [9050, 9150]) if (await listening(port)) return port;
    return 0;
  });
  handle("log", () => logLines.slice());
  handle("info", () => ({
    version: app.getVersion(), electron: process.versions.electron, release: releaseHash, data: app.getPath("userData"), wallets: wallets.dir, nodeDir: nodeDir(), nodeBytes: folderSize(nodeDir()),
    chainId: genesis.chainId, circuit: genesis.circuitId, validators: genesis.consensus?.validators?.length ?? 0, keychain: cipher.available(), tor: tor.available(), torVersion: pin.torVersion ?? "", platform: `${process.platform} ${process.arch}`,
  }));
  handle("chooseFolder", async () => {
    const r = await dialog.showOpenDialog(win, { properties: ["openDirectory", "createDirectory"], title: "Choose a folder for the blockchain" });
    return r.canceled ? "" : path.join(r.filePaths[0], "lathen-node");
  });
  handle("saveText", async (name, text) => {
    const r = await dialog.showSaveDialog(win, { defaultPath: path.join(app.getPath("documents"), path.basename(String(name))), title: "Save" });
    if (r.canceled || !r.filePath) return false;
    fs.writeFileSync(r.filePath, String(text), { mode: 0o600 });
    return true;
  });
  handle("saveConnector", async () => {
    const zip = DEV ? path.join(HERE, "..", "wallet-business", "dist", "lathen-connector.zip") : path.join(process.resourcesPath, "lathen-connector.zip");
    const r = await dialog.showSaveDialog(win, { defaultPath: path.join(app.getPath("downloads"), "lathen-connector.zip"), title: "Save the connector" });
    if (r.canceled || !r.filePath) return false;
    fs.copyFileSync(zip, r.filePath);
    return true;
  });
  handle("openFolder", (what) => shell.openPath(what === "wallets" ? wallets.dir : what === "node" ? nodeDir() : app.getPath("userData")));
  handle("deleteChain", async () => {
    const was = link.want;
    if (was) await disconnect();
    fs.rmSync(path.join(nodeDir(), String(genesis.chainId).slice(0, 16)), { recursive: true, force: true });
    Object.assign(ownNode, { height: 0, source: 0 });
    log("Node: local blockchain deleted");
    if (was) connect();
    else report();
  });
}
function createWindow() {
  win = new BrowserWindow({
    width: 1220, height: 820, minWidth: 940, minHeight: 640, show: false, backgroundColor: "#050505", title: "Lathen Wallet", autoHideMenuBar: true, icon: path.join(HERE, "build", "icon.png"),
    webPreferences: { preload: path.join(HERE, "preload.cjs"), partition: "wallet", sandbox: true, contextIsolation: true, nodeIntegration: false, webviewTag: false, spellcheck: false, devTools: DEV, navigateOnDragDrop: false },
  });
  win.setContentProtection(settings.get().blockCapture);
  win.webContents.on("will-navigate", (e, to) => {
    if (!String(to).startsWith(ORIGIN + "/")) e.preventDefault();
  });
  win.webContents.on("will-attach-webview", (e) => e.preventDefault());
  win.on("minimize", () => settings.get().lockOnMinimize && send("lock"));
  win.once("ready-to-show", () => win.show());
  win.on("closed", () => (win = null));
  win.loadURL(ORIGIN + "/");
}
/** The app's own pages (ui/), pinned like the wallet files. */
function loadUi(dir, hashes) {
  for (const name of fs.readdirSync(dir)) {
    const data = fs.readFileSync(path.join(dir, name));
    if (hashes && hashes[name] !== createHash("sha256").update(data).digest("hex")) throw Error(`${name} was changed`);
    files.set("desktop/" + name, data);
  }
}
async function start() {
  pin = STAGED ? JSON.parse(fs.readFileSync(path.join(HERE, "release-pin.json"), "utf8")) : {};
  const release = loadRelease(STAGED ? path.join(HERE, "app", "wallet") : path.join(HERE, "..", "wallet-web"), pin.releaseHash ?? null);
  files = release.files;
  releaseHash = release.releaseHash;
  loadUi(STAGED ? path.join(HERE, "app", "ui") : path.join(HERE, "ui"), pin.ui ?? null);
  operator = { ...JSON.parse(files.get("config/operator.json").toString("utf8")), ...TEST.operator };
  genesisText = TEST.genesis ? fs.readFileSync(TEST.genesis, "utf8") : files.get("config/genesis.json").toString("utf8");
  genesis = JSON.parse(genesisText);
  const data = app.getPath("userData");
  settings = createSettings(data);
  wallets = createWallets(data, cipher);
  wallets.sweep();
  const torName = process.platform === "win32" ? "tor.exe" : "tor";
  tor = createTor({ exe: DEV ? path.join(HERE, "vendor-tor", torName) : path.join(process.resourcesPath, "tor", torName), sha256: pin.torSha256, dataDir: path.join(data, "tor"), log, onChange: report });
  netSession = session.fromPartition("net");
  await netSession.setProxy({ mode: "fixed_servers", proxyRules: "socks5://127.0.0.1:9", proxyBypassRules: "<-loopback>" });

  const ui = session.fromPartition("wallet");
  ui.protocol.handle("lathen", serve);
  ui.setPermissionRequestHandler((wc, permission, done) => done(permission === "clipboard-sanitized-write"));
  ui.setPermissionCheckHandler((wc, permission) => permission === "clipboard-sanitized-write");
  ui.webRequest.onBeforeRequest((d, done) => done({ cancel: !/^(lathen:|blob:lathen:|devtools:)/.test(d.url) }));
  session.defaultSession.webRequest.onBeforeRequest((d, done) => done({ cancel: true }));
  ui.on("will-download", (e, item) => {
    if (!item.getURL().startsWith("blob:" + ORIGIN + "/")) e.preventDefault();
  });
  ipc();
  for (const ev of ["suspend", "lock-screen", "shutdown"]) powerMonitor.on(ev, () => send("lock"));
  Menu.setApplicationMenu(process.platform === "darwin" ? Menu.buildFromTemplate([{ role: "appMenu" }, { role: "editMenu" }, { role: "windowMenu" }]) : null);
  log(`Lathen Wallet ${app.getVersion()} started${settings.get().configured ? "" : "; not set up, not connected"}`);
  createWindow();
  const s = settings.get();
  if (s.configured && s.autoConnect && s.mode !== "offline") connect();
}

app.on("second-instance", () => win && (win.isMinimized() && win.restore(), win.focus()));
app.on("window-all-closed", () => app.quit());
app.on("web-contents-created", (e, wc) => wc.setWindowOpenHandler(() => ({ action: "deny" })));
let quitting = false;
app.on("before-quit", (e) => {
  if (quitting || !settings) return;
  e.preventDefault();
  quitting = true;
  link.want = false;
  clearInterval(health);
  Promise.allSettled([stopOwnNode(), tor?.stop()]).finally(() => app.quit());
});
app.whenReady().then(start).catch((error) => {
  if (TEST.userData) console.error(error);
  dialog.showErrorBox("Lathen Wallet did not start", `${error.message}.\n\nThe installed files do not match the released wallet. Install it again from the official site. Your wallet data was not touched.`);
  app.exit(1);
});
