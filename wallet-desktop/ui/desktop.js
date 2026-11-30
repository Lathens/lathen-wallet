// The desktop wallet's window: setup, wallets, and the main pages. Keys live in the key worker
// (wallet-web/src/key-worker.js); the network belongs to the main process and is off until asked for.
import { el, icon, busy, shortId, money, parseUnits, formatUnits, groupThousands, copyText, secretInput, field } from "/src/ui.js";
import { loadConfig, startWallet } from "/src/client.js";
import { createWalletUI } from "/src/wallet-ui.js";
import { connectionForm, choice, MODE_TEXT, ROUTE_TEXT } from "./connection.js";
import { qrSvg } from "./qr.js";
import { businessPage } from "./business.js";

const D = globalThis.lathenDesktop, root = document.getElementById("app"), NATIVE = "XLH";
let config, genesis, app, link, wallet = null, ui = null, view = null, settings = {}, walletName = "", page = "overview", stab = "wallet", unlocked = false, walletOnline = null, setup = null;


// ---- small parts ---------------------------------------------------------------------------
const btn = (text, onclick, { primary, id, small, ghost, ic, wide } = {}) => el("button", { type: "button", id, class: ["btn", primary && "primary", small && "small", ghost && "ghost", wide && "wide"].filter(Boolean).join(" "), onclick }, ic ? icon(ic) : null, el("span", { text }));
const row = (...c) => el("div", { class: "row" }, ...c), card = (...c) => el("section", { class: "card" }, ...c), muted = (t, cls = "") => el("p", { class: "muted small " + cls, text: t });
const kv = (...pairs) => el("dl", { class: "kv" }, pairs.filter(Boolean).flatMap(([k, v, id]) => [el("dt", { text: k }), el("dd", { id }, v)]));
const when = (ms) => (ms ? new Date(Number(ms)).toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "");
const shortAddress = (a) => (a && a.length > 24 ? a.slice(0, 12) + "…" + a.slice(-8) : a ?? "");
const hidden = () => settings.hideBalances === true, mask = (t) => (hidden() ? "••••" : t);
const brief = (units, decimals, places = 4) => {
  const [i, f = ""] = formatUnits(units, decimals).split("."), c = f.slice(0, places).replace(/0+$/, "");
  return i === "0" && !c && BigInt(units) > 0n ? "<0." + "0".repeat(places - 1) + "1" : groupThousands(c ? `${i}.${c}` : i);
};
let toastTimer = null;
function say(text, kind = "ok") {
  const box = document.getElementById("d-toast");
  if (!box) return;
  clearTimeout(toastTimer);
  box.replaceChildren(text ? el("p", { class: "notice toast " + kind, role: kind === "error" ? "alert" : "status" }, el("span", { text }), el("button", { type: "button", class: "icon-btn", "aria-label": "Dismiss", onclick: () => box.replaceChildren() }, icon("close"))) : "");
  if (text) toastTimer = setTimeout(() => box.replaceChildren(), kind === "error" ? 12000 : 5000);
}
const plain = (e) => String(e?.message ?? e).replace(/^Error invoking remote method '[^']+': (Error: )?/, "");
async function act(fn, done) {
  try {
    const r = await fn();
    if (done) say(done);
    return r ?? true;
  } catch (e) {
    say(plain(e), "error");
    return null;
  }
}
function confirmBox(title, text, action) {
  return new Promise((resolve) => {
    const end = (v) => (box.close(), box.remove(), resolve(v));
    const box = el("dialog", { class: "ask" }, el("h2", { text: title }), el("p", { class: "muted", text }), row(btn("Cancel", () => end(false)), btn(action, () => end(true), { primary: true, id: "confirm-yes" })));
    box.addEventListener("cancel", () => end(false));
    document.body.append(box);
    box.showModal();
  });
}
const saveSettings = () => D.store.put("settings", settings);

// ---- setup (first start) and adding wallets ---------------------------------------------------
// Steps: how to connect -> its details -> new or existing wallet -> words -> password -> summary.
// Nothing is contacted in any of them; the connection starts after the summary, if at all.

const PRESETS = {
  private: ["Most private", "My own node, through Tor", { mode: "own", route: "tor" }],
  own: ["Independent", "My own node, connected directly", { mode: "own", route: "direct" }],
  quick: ["Quick start", "A remote node through Tor. Nothing to download", { mode: "remote", route: "tor" }],
  offline: ["Cold storage", "Never connects", { mode: "offline", route: "tor" }],
};
function beginSetup({ network }) {
  setup = { network, step: network ? "welcome" : "start", net: { mode: "own", route: "tor", nodeUrl: "", proxy: "", nodeDir: "", autoConnect: true, ...(network && app.configured ? app : {}) }, preset: "private", name: "", action: "", phrase: "", backup: "", backupPassword: "", words: null, at: [], advanced: false };
  drawSetup();
}
function setupFrame(title, lead, body, { back, next, nextText = "Continue", nextId = "setup-next", aside } = {}) {
  const stage = ["welcome", "connect"].includes(setup.step) ? 0 : setup.step === "summary" ? 2 : 1;
  root.replaceChildren(el("div", { class: "setup" },
    el("aside", { class: "setup-side" }, el("div", { class: "brand" }, el("span", { class: "mark", "aria-hidden": "true" }), el("span", { text: "Lathen Wallet" })),
      el("ol", { class: "steps" }, (setup.network ? ["Connection", "Wallet", "Summary"] : ["Wallet", "Summary"]).map((t, i) => {
        const n = setup.network ? i : i + 1;
        return el("li", { class: n === stage ? "on" : n < stage ? "past" : null, text: t });
      })),
      el("p", { class: "offline-badge", id: "offline-badge" }, el("i", { "aria-hidden": "true" }), el("span", { text: link.want ? "Connected" : "Not connected" })),
      muted(aside ?? (link.want ? "" : "Nothing connects until you finish."))),
    el("main", { class: "setup-main", id: "setup-" + setup.step }, el("div", { id: "d-toast", class: "toast-box" }), el("div", { class: "setup-body" }, el("h1", { text: title }), lead ? el("p", { class: "lead", text: lead }) : null, ...body),
      el("footer", { class: "setup-foot" }, back ? btn("Back", back, { ghost: true, id: "setup-back" }) : el("span"), next ? btn(nextText, next, { primary: true, id: nextId }) : el("span")))));
}
const to = (step) => {
  setup.step = step;
  drawSetup();
};
async function leaveWallet() {
  wallet?.terminate();
  wallet = ui = view = null;
  unlocked = false;
  walletOnline = null;
  await D.closeWallet();
}
async function newWorker(name) {
  await leaveWallet();
  await D.createWallet(name);
  settings = {};
  await makeWorker();
}
function drawSetup() {
  const s = setup;
  if (s.step === "welcome")
    return setupFrame("Welcome", "First choose how this wallet reaches the network. You can change it later.", [
      el("div", { class: "choice-list", role: "radiogroup" }, Object.entries(PRESETS).map(([k, [name, text]]) => {
        const input = el("input", { type: "radio", name: "preset", id: "preset-" + k, value: k });
        input.checked = s.preset === k;
        input.addEventListener("change", () => (s.preset = k));
        return el("label", { class: "choice big", for: input.id }, input, el("span", { class: "op-main" }, el("span", { class: "op-name", text: name }), el("span", { class: "muted small", text })));
      })),
      el("button", { type: "button", class: "link", id: "setup-custom", text: "Set it up in detail", onclick: () => {
        Object.assign(s.net, PRESETS[s.preset][2]);
        to("connect");
      } })], { back: app.configured ? () => drawStart() : null, next: () => {
      Object.assign(s.net, PRESETS[s.preset][2], { autoConnect: s.preset !== "offline" });
      afterNetwork();
    } });
  if (s.step === "connect") return setupFrame("Connection", "", [connectionForm(s.net, D, { defaultNode: app.defaultNode })], { back: () => to("welcome"), next: afterNetwork });
  if (s.step === "start") {
    const name = el("input", { id: "wallet-name", maxlength: "40", autocomplete: "off", value: s.name, placeholder: "My wallet" });
    name.addEventListener("input", () => (s.name = name.value));
    const pick = async (action) => {
      s.name = name.value.trim() || "My wallet";
      s.action = action;
      if (!(await act(() => newWorker(s.name)))) return;
      if (action === "create") {
        const r = await act(() => wallet.rpc("newPhrase"));
        if (!r) return;
        s.words = r.words;
        return to("words");
      }
      to(action);
    };
    return setupFrame("Your wallet", "", [card(field("Wallet name", name, "Only shown on this computer.")),
      el("div", { class: "choice-list" }, [["create", "Create a new wallet", "Makes 24 new words.", "launch"], ["restore", "Restore from 24 words", "Brings back every address that received something.", "refresh"], ["backup", "Open an encrypted backup", "A file saved from a Lathen wallet.", "file"]].map(([k, t, d, ic]) => el("button", { type: "button", class: "menu boxed", id: "new-" + k, onclick: () => pick(k) }, el("span", { class: "op-ic" }, icon(ic)), el("span", { class: "op-main" }, el("span", { class: "op-name", text: t }), el("span", { class: "muted small", text: d })), icon("next"))))],
    { back: s.network ? () => to("welcome") : () => drawStart() });
  }
  if (s.step === "words") {
    const grid = el("ol", { class: "words veiled", id: "phrase-words" }, s.words.map((w, i) => el("li", { class: "word" }, el("span", { class: "n", text: String(i + 1) }), el("span", { class: "w", text: w }))));
    const show = btn("Show the words", () => (grid.classList.remove("veiled"), show.remove()), { id: "show-words" });
    return setupFrame("Your 24 words", "Write them on paper, in order. They are the only way to restore this wallet.", [card(grid, row(show))], { back: () => to("start"), next: () => {
      const at = new Set();
      while (at.size < 4) at.add(crypto.getRandomValues(new Uint32Array(1))[0] % 24);
      s.at = [...at].sort((a, b) => a - b);
      to("confirm");
    }, nextText: "I wrote them down" });
  }
  if (s.step === "confirm") {
    const inputs = s.at.map((p) => el("input", { type: "text", autocomplete: "off", spellcheck: "false", autocapitalize: "off", "data-pos": String(p + 1) }));
    return setupFrame("Check your copy", "Type these words from your paper.", [card(el("div", { class: "confirm-grid" }, inputs.map((i) => field(`Word ${i.dataset.pos}`, i))))], { back: () => to("words"), next: () => {
      const wrong = inputs.find((i) => i.value.trim().toLowerCase() !== s.words[Number(i.dataset.pos) - 1]);
      if (wrong) return say(`Word ${wrong.dataset.pos} does not match.`, "error");
      to("password");
    } });
  }
  if (s.step === "restore") {
    const phrase = el("textarea", { id: "restore-phrase", rows: "4", spellcheck: "false", autocomplete: "off" });
    phrase.value = s.phrase;
    return setupFrame("Restore from 24 words", "", [card(field("Recovery phrase", phrase, "The 24 words in order, separated by spaces."))], { back: () => to("start"), next: () => {
      s.phrase = phrase.value.trim().toLowerCase().split(/\s+/).join(" ");
      if (s.phrase.split(" ").length !== 24) return say("Enter all 24 words.", "error");
      to("password");
    } });
  }
  if (s.step === "backup") {
    const text = el("textarea", { id: "backup-text", rows: "4", spellcheck: "false" }), pw = secretInput({ id: "backup-password" }), file = el("input", { type: "file", id: "backup-file", accept: ".txt,text/plain" });
    file.addEventListener("change", async () => (text.value = (await file.files[0]?.text()) ?? ""));
    return setupFrame("Open an encrypted backup", "", [card(field("Backup file", file), field("Or paste it", text), field("Backup password", pw))], { back: () => to("start"), next: () => {
      s.backup = text.value.trim();
      s.backupPassword = pw.value;
      if (!s.backup) return say("Choose the backup file.", "error");
      to("password");
    } });
  }
  if (s.step === "password") {
    const pw = secretInput({ id: "password", autocomplete: "new-password" }), pw2 = secretInput({ id: "password2", autocomplete: "new-password" }), meter = el("div", { class: "meter" }, el("i")), word = el("span", { class: "muted small", id: "strength" });
    pw.addEventListener("input", () => {
      const n = strength(pw.value);
      meter.dataset.level = n;
      word.textContent = pw.value ? ["Too short", "Weak", "Fair", "Good", "Strong"][n] : "";
    });
    return setupFrame("Password", "Encrypts this wallet on this computer. It is asked for whenever the wallet opens.", [card(field("Password", pw), meter, word, field("Repeat it", pw2))], { back: () => to(s.action === "create" ? "confirm" : s.action), next: () => {
      if (pw.value.length < 10) return say("Use at least 10 characters.", "error");
      if (pw.value !== pw2.value) return say("The two passwords differ.", "error");
      s.password = pw.value;
      to("summary");
    } });
  }
  if (s.step === "summary") {
    const n = s.network ? s.net : app;
    return setupFrame("Summary", "", [card(kv(["Wallet", s.name], ["From", { create: "New", restore: "24 words", backup: "Encrypted backup" }[s.action]], ["Node", MODE_TEXT[n.mode][0]], n.mode !== "offline" ? ["Connection", ROUTE_TEXT[n.route][0]] : null, n.mode !== "offline" ? ["Source", n.nodeUrl || app.defaultNode] : null, n.mode !== "offline" ? ["On start", n.autoConnect ? "Connect" : "Stay disconnected"] : null))],
      { back: () => to("password"), nextId: "setup-finish", nextText: "Open wallet", aside: n.mode === "offline" ? "This wallet will stay offline." : n.autoConnect ? "It connects once the wallet opens." : "It stays disconnected until you press Connect.", next: (e) => busy(e.currentTarget, "Opening…", finishSetup) });
  }
}
function strength(p) {
  if (p.length < 10) return 0;
  const kinds = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(p)).length, distinct = new Set(p).size;
  return Math.max(1, Math.min(4, (p.length >= 14) + (p.length >= 20) + (kinds >= 3) + (distinct >= 10) + (p.includes(" ") && p.length >= 18)));
}
async function afterNetwork() {
  // A choice that cannot work is refused here, before anything depends on it.
  if (setup.net.mode !== "offline" && setup.net.route === "proxy" && !setup.net.proxy) return say("Enter the proxy address, or choose Tor.", "error");
  if (setup.net.mode !== "offline" && setup.net.route === "tor" && !link.tor.available) return say("This build has no Tor included. Choose your own proxy.", "error");
  if ((await D.wallets()).length && !app.configured) {
    if (await act(async () => (app = await D.set({ ...pickNet(setup.net), configured: true })))) {
      setup = null;
      drawStart();
      if (app.autoConnect && app.mode !== "offline") D.connect();
    }
    return;
  }
  to("start");
}
const pickNet = ({ mode, route, nodeUrl, proxy, nodeDir, autoConnect }) => ({ mode, route, nodeUrl, proxy, nodeDir, autoConnect });
async function finishSetup() {
  const s = setup;
  const r = await act(() => s.action === "create" ? wallet.rpc("createFromPending", { password: s.password }) : s.action === "restore" ? wallet.rpc("restore", { phrase: s.phrase, password: s.password }) : wallet.rpc("importBackup", { text: s.backup, password: s.backupPassword, newPassword: s.password }));
  if (!r) return;
  if (s.network && !(await act(async () => (app = await D.set({ ...pickNet(s.net), configured: true }))))) return;
  const id = (await D.wallets()).find((w) => w.name === s.name)?.id;
  if (id) await D.set({ lastWallet: id });
  walletName = s.name;
  Object.assign(s, { words: null, phrase: "", password: "", backup: "", backupPassword: "" });
  setup = null;
  enter(r.view);
  if (app.autoConnect && app.mode !== "offline" && !link.want) D.connect();
}

// ---- start: which wallet -------------------------------------------------------------------------
async function drawStart() {
  await leaveWallet();
  setup = null;
  const list = await D.wallets();
  if (!list.length) return beginSetup({ network: !app.configured });
  root.replaceChildren(el("div", { class: "gate" }, el("div", { id: "d-toast", class: "toast-box" }), el("span", { class: "mark xl", "aria-hidden": "true" }), el("h1", { text: "Open a wallet" }),
    el("div", { class: "card flush" }, list.map((w) => el("button", { type: "button", class: "menu", "data-wallet": w.id, onclick: () => openWallet(w.id) }, el("span", { class: "op-ic" }, icon("home")), el("span", { class: "op-main" }, el("span", { class: "op-name", text: w.name }), el("span", { class: "muted small", text: w.openedAt ? `Last opened ${when(w.openedAt)}` : "Not opened yet" })), icon("next")))),
    row(btn("New or restored wallet", () => beginSetup({ network: false }), { id: "add-wallet" })), gateStatus()));
}
const gateStatus = () => el("p", { class: "gate-status", id: "gate-status" }, el("i", { class: "dot " + dotClass() }), el("span", { text: linkText() }));
async function openWallet(id) {
  const w = await act(() => D.openWallet(id));
  if (!w) return;
  walletName = w.name;
  wallet?.terminate();
  settings = (await D.store.get("settings")) ?? {};
  await makeWorker();
  drawLocked();
}
async function makeWorker() {
  const c = { ...config };
  if (settings.autoLockMinutes) c.autoLockMinutes = settings.autoLockMinutes;
  wallet = startWallet({ config: c, genesis, store: D.store, nodeUrl: c.nodeUrl });
  const mine = wallet;
  ui = createWalletUI({ wallet, config: c, store: D.store, settings, desktop: D, onGo: route });
  ui.root.classList.add("inside");
  wallet.on((event, data) => {
    if (mine !== wallet) return;
    if (event === "changed" && data) {
      view = unlocked ? data : view;
      ui.update(data);
      refresh();
    } else if (event === "batch") ui.batch(data);
    else if (event === "sync-ok") {
      ui.online(true);
      paintStatus();
    } else if (event === "sync-error") paintStatus();
    else if (event === "phase") wallet.call("view").then((v) => ((view = v), ui.update(v), refresh()), () => {});
    else if (event === "locked") {
      unlocked = false;
      view = null;
      walletOnline = null;
      ui.clear();
      if (data?.reason === "removed") drawStart();
      else if (!setup) drawLocked();
    }
  });
  await wallet.ready;
}
function drawLocked() {
  const pw = secretInput({ id: "unlock-password", autocomplete: "current-password" });
  const b = btn("Unlock", () => go(), { primary: true, id: "unlock", wide: true });
  const go = () => busy(b, "Unlocking…", async () => {
    const r = await act(() => wallet.rpc("unlock", { password: pw.value }));
    pw.value = "";
    if (r) enter(r.view);
    else pw.focus();
  });
  pw.addEventListener("keydown", (e) => e.key === "Enter" && go());
  root.replaceChildren(el("div", { class: "gate" }, el("div", { id: "d-toast", class: "toast-box" }), el("span", { class: "mark xl", "aria-hidden": "true" }), el("h1", { text: walletName }), el("div", { class: "gate-form" }, field("Password", pw), b), row(btn("Open another wallet", drawStart, { ghost: true, id: "other-wallet" })), gateStatus()));
  setTimeout(() => pw.focus());
}
function enter(v) {
  unlocked = true;
  view = v;
  page = "overview";
  walletOnline = null;
  ui.reset(v);
  drawShell();
  syncOnline();
}

// ---- connection state ----------------------------------------------------------------------------
const ready = () => link.want && (link.mode === "own" ? link.node.state === "ready" : link.state === "online");
function syncOnline() {
  if (!unlocked || walletOnline === ready()) return;
  walletOnline = ready();
  wallet.rpc("setOnline", { on: walletOnline }).catch(() => {});
}
const dotClass = () => (ready() ? "ok" : link.state === "error" ? "bad" : link.want ? "busy" : "off");
function linkText() {
  if (!link.want) return link.state === "error" ? `Not connected: ${link.error}` : link.mode === "offline" && app.configured ? "Offline wallet" : "Not connected";
  if (link.state === "tor") return `Starting Tor ${link.tor.progress}%`;
  if (link.state === "connecting") return link.error || "Connecting";
  return link.route === "tor" ? "Connected through Tor" : link.route === "proxy" ? "Connected through your proxy" : "Connected";
}
function bar(label, value, target, text, id) {
  const p = el("progress", { max: "100" });
  p.value = target > 0 ? Math.min(100, Math.round((value / target) * 100)) : 0;
  return el("div", { class: "sbar", id }, el("div", { class: "sbar-top" }, el("span", { text: label }), el("span", { class: "muted", text })), p);
}
function statusPanel() {
  const own = link.mode === "own", target = own ? link.node.source || link.node.height : link.peer, h = view?.height ?? 0;
  const nodeText = !link.want ? "Stopped" : link.node.state === "ready" ? `Block ${groupThousands(link.node.height)}` : link.node.state === "error" ? link.node.error || "Stopped" : link.node.source ? `${groupThousands(link.node.height)} of ${groupThousands(link.node.source)}` : link.node.state === "off" ? "Waiting" : "Starting";
  return el("div", { class: "status", id: "status" },
    link.want && link.state === "tor" ? bar("Tor", link.tor.progress, 100, `${link.tor.progress}%`, "bar-tor") : "",
    own ? bar("My node", link.node.height, target || 1, nodeText, "bar-node") : "",
    link.mode !== "offline" ? bar("Wallet", target ? h : 0, target || 1, !h && !target ? "Not synced" : target > h ? `${groupThousands(h)} of ${groupThousands(target)}` : `Block ${groupThousands(h)}`, "bar-wallet") : "",
    el("div", { class: "status-line" }, el("i", { class: "dot " + dotClass() }), el("span", { id: "link-text", text: linkText() })),
    link.mode === "offline" ? "" : btn(link.want ? "Disconnect" : "Connect", () => act(() => (link.want ? D.disconnect() : D.connect())), { small: true, id: link.want ? "disconnect" : "connect" }));
}
function paintStatus() {
  document.getElementById("status")?.replaceWith(statusPanel());
  document.getElementById("gate-status")?.replaceWith(gateStatus());
  if (page === "settings" && stab === "node") document.getElementById("node-live")?.replaceWith(nodeLive());
}

// ---- shell ---------------------------------------------------------------------------------------
const NAV = [["overview", "Overview", "home"], ["send", "Send", "send"], ["receive", "Receive", "receive"], ["history", "Transactions", "activity"], ["book", "Address book", "contacts"], ["swap", "Swap", "swap"], ["business", "Business", "shop"], ["tools", "Advanced", "tools"], ["settings", "Settings", "settings"]];
/** Where the shared screens want to go, in this window's pages. Returns true when handled. */
function route(tab) {
  const map = { home: "overview", receive: "receive", addresses: "receive", activity: "history", settings: "settings", contacts: "book", more: "tools" };
  if (!map[tab]) return false;
  show(map[tab]);
  return true;
}
function show(p) {
  if (p !== page) say("");
  page = p;
  drawShell();
}
/** The frame stays; only the page inside it changes, so a redraw never swallows a click. */
let shell = null, pressed = false;
addEventListener("pointerdown", () => (pressed = true), true);
addEventListener("pointerup", () => setTimeout(() => ((pressed = false), refresh()), 60), true);
function drawShell() {
  if (!unlocked || !view) return;
  if (!shell || !shell.isConnected) {
    shell = el("div", { class: "shell" }, el("aside", { class: "sidebar" },
      el("div", { class: "side-top" }, el("span", { class: "mark", "aria-hidden": "true" }), el("span", { class: "op-main" }, el("span", { class: "op-name", id: "wallet-title" }), el("span", { class: "muted small", id: "account-title" })), el("button", { type: "button", class: "icon-btn", id: "lock", title: "Lock", "aria-label": "Lock wallet", onclick: () => wallet.rpc("lock") }, icon("lock"))),
      el("div", { class: "side-bal", id: "side-bal" }),
      el("nav", { class: "side-nav", "aria-label": "Wallet" }, NAV.map(([k, name, ic]) => el("button", { type: "button", id: "nav-" + k, "data-page": k, onclick: () => show(k) }, icon(ic), el("span", { text: name })))),
      el("div", { id: "status" })), el("main", { class: "page" }, el("div", { id: "d-toast", class: "toast-box" }), el("div", { id: "page-body" })));
    root.replaceChildren(shell);
  }
  document.getElementById("wallet-title").textContent = walletName;
  document.getElementById("account-title").textContent = accountName();
  document.getElementById("side-bal").replaceChildren(...sideBalance().filter(Boolean));
  const at = ["coins", "exchange", "launch"].includes(page) ? "tools" : page;
  for (const b of shell.querySelectorAll(".side-nav button")) b.dataset.page === at ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current");
  document.getElementById("page-body").replaceChildren(el("div", { id: "page-" + page }, PAGES[page]()));
  paintStatus();
  shown = pageKey();
}
const accountName = (i = view.account) => view.accounts.find((a) => a.index === i)?.name ?? "";
const nativeOf = (a) => a.balances.find((b) => b.asset === view.native)?.amount ?? "0";
function sideBalance() {
  if (!view.height) return [el("span", { class: "muted small", text: "Balance" }), el("span", { class: "side-amt", id: "side-amt", text: "Not synced" })];
  const b = view.balances.find((x) => x.asset === view.native), amount = b?.amount ?? "0", avail = b?.available ?? "0";
  return [el("span", { class: "muted small", text: "Balance" }), el("span", { class: "side-amt", id: "side-amt", text: `${mask(brief(amount, 8))} ${NATIVE}` }), amount !== avail ? el("span", { class: "muted small", text: `${mask(brief(avail, 8))} available` }) : null];
}
let shown = "";
const pageKey = () => JSON.stringify([page, view.account, view.accounts, view.operations, view.received, !!view.height]);
function refresh() {
  if (!unlocked || !view) return;
  document.getElementById("side-bal")?.replaceChildren(...sideBalance().filter(Boolean));
  paintStatus();
  // Only pages that show live data redraw, and only when it changed and nobody is typing or pressing.
  const typing = document.activeElement && ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName);
  if (pageKey() !== shown && ["overview", "receive", "history", "coins", "business"].includes(page) && !typing && !pressed && !document.querySelector("dialog[open]")) drawShell();
}
const head = (title, ...right) => el("div", { class: "page-head" }, el("h1", { text: title }), el("div", { class: "row tight" }, ...right));
function embed(tab) {
  queueMicrotask(() => ui.go(tab));
  return el("div", { class: "embed-host narrow-page" }, ui.root);
}

// ---- pages ---------------------------------------------------------------------------------------
function overview() {
  const unsynced = !view.height, amountOf = (text) => (unsynced ? "Not synced" : mask(text));
  return el("div", { class: "stack" }, head("Overview", el("button", { type: "button", class: "icon-btn", id: "hide-balances", title: "Hide amounts", "aria-pressed": String(hidden()), onclick: () => {
    settings.hideBalances = !hidden();
    saveSettings();
    drawShell();
  } }, icon(hidden() ? "eyeOff" : "eye"))),
  unsynced && !link.want ? el("div", { class: "notice", id: "not-connected" }, el("b", { text: link.mode === "offline" ? "Offline wallet. " : "Not connected. " }), link.mode === "offline" ? "It never connects. Share its addresses from Receive." : "This wallet has contacted nothing yet. Press Connect when you are ready.") : "",
  el("div", { class: "cols" },
    card(el("div", { class: "card-head" }, el("h2", { text: "Addresses" }), el("button", { type: "button", class: "link", text: "Manage", onclick: () => show("receive") })),
      el("ul", { class: "balances", id: "accounts" }, view.accounts.map((a) => el("li", { class: "bal pick" + (a.index === view.account ? " on" : ""), "data-account": a.index, onclick: () => switchTo(a.index) }, el("span", { class: "avatar acct", text: String(a.index + 1) }), el("span", { class: "op-main" }, el("span", { class: "tk", text: a.name }), el("span", { class: "muted small", text: shortAddress(a.address) })), el("span", { class: "op-end" }, el("span", { class: "amt", text: amountOf(money(nativeOf(a), 8)) }), unsynced ? null : el("span", { class: "muted small", text: NATIVE })))))),
    card(el("h2", { text: `Assets in ${accountName()}` }), unsynced ? muted("Shown once the wallet has synced.") : view.balances.length ? el("ul", { class: "balances", id: "assets" }, view.balances.map((b) => {
      const m = ui.meta(b.asset), v = b.asset === view.native ? null : ui.worth(b.asset, b.amount);
      return el("li", { class: "bal", "data-asset": b.asset }, el("span", { class: "op-main" }, el("span", { class: "tk", text: m.ticker }), el("span", { class: "muted small", text: m.name ?? "Token" })), el("span", { class: "op-end" }, el("span", { class: "amt", text: mask(money(b.available, m.decimals)) }), v !== null ? el("span", { class: "muted small", text: `${mask(brief(v, 8))} ${NATIVE}` }) : null));
    })) : muted("Nothing here yet."))),
  recentCard());
}
function recentCard() {
  const box = el("div", { id: "recent" });
  if (!view.height) return "";
  wallet.call("history").then((h) => box.replaceChildren(historyTable(rowsOf(h).slice(0, 6), () => {})), () => {});
  return card(el("div", { class: "card-head" }, el("h2", { text: "Recent" }), el("button", { type: "button", class: "link", text: "All transactions", onclick: () => show("history") })), box);
}
async function switchTo(index) {
  const v = await act(() => wallet.call("setAccount", { index }));
  if (v) {
    view = v;
    ui.update(v);
    drawShell();
  }
}
function receive() {
  const a = view.accounts.find((x) => x.index === view.account), published = settings.published?.[a.address], state = el("p", { class: "muted small", id: "register-state" });
  const paint = () => (state.textContent = settings.published?.[a.address] ? "Registered: people can pay the short address." : "Registering lets people pay this short address. It sends the address's public key to the directory once; it shows no balance and no history.");
  paint();
  const reg = btn("Register address", (e) => busy(e.currentTarget, "Registering…", async () => {
    if (!link.want) return say("Connect first.", "error");
    if (!(await act(() => wallet.call("publishAddress"), "Address registered."))) return;
    settings.published = { ...settings.published, [a.address]: true };
    await saveSettings();
    drawShell();
  }), { id: "register", primary: !published });
  const name = el("input", { id: "acct-name", maxlength: "32", autocomplete: "off", placeholder: `Address ${view.accounts.length + 1}` }), full = el("textarea", { readonly: true, rows: "3", id: "receive-card", "aria-label": "Full receiving card" });
  wallet.call("receivingCard").then((r) => (full.value = r.text), () => {});
  return el("div", { class: "stack" }, head("Receive"), el("div", { class: "cols receive-cols" },
    card(el("h2", { text: a.name }), el("div", { class: "qr-box" }, qrSvg(a.address.toUpperCase())), el("p", { class: "address", id: "address", "data-address": a.address, text: a.address }),
      row(btn("Copy address", (e) => copyText(a.address, e.currentTarget.lastElementChild), { primary: !!published, id: "copy-address", ic: "copy" }), published ? null : reg), state,
      el("details", { class: "mini" }, el("summary", { text: "Full receiving card (works without the directory)" }), full, row(btn("Copy card", (e) => copyText(full.value, e.currentTarget.lastElementChild), { small: true }), btn("Save", () => D.saveText(`lathen-card-${a.name}.txt`, full.value + "\n"), { small: true })))),
    el("div", { class: "stack" }, card(el("h2", { text: "Addresses in this wallet" }), el("table", { class: "table", id: "account-list" }, el("thead", null, el("tr", null, ["#", "Name", "Address", "Balance", ""].map((t) => el("th", { text: t })))), el("tbody", null, view.accounts.map((x) => el("tr", { class: x.index === view.account ? "on" : null, "data-account": x.index, onclick: () => switchTo(x.index) }, el("td", { text: String(x.index + 1) }), el("td", { text: x.name }), el("td", { class: "mono", text: shortAddress(x.address) }), el("td", { class: "num", text: view.height ? mask(brief(nativeOf(x), 8)) : "" }), el("td", null, el("button", { type: "button", class: "icon-btn", title: "Rename", "aria-label": `Rename ${x.name}`, onclick: (e) => (e.stopPropagation(), rename(x)) }, icon("edit")))))))),
      view.accounts.length < view.maxAccounts ? card(el("h2", { text: "Add an address" }), el("div", { class: "inline" }, name, btn("Add", async () => {
        const v = await act(() => wallet.call("addAccount", { name: name.value }), "Address added.");
        if (v) {
          view = v;
          ui.update(v);
          name.blur();
          drawShell();
        }
      }, { id: "acct-add" }))) : muted(`A wallet holds up to ${view.maxAccounts} addresses.`))));
}
function prompt1(title, label, value) {
  return new Promise((resolve) => {
    const input = el("input", { id: "prompt-input", maxlength: "500", value, autocomplete: "off" }), end = (v) => (box.close(), box.remove(), resolve(v)), box = el("dialog", { class: "ask" }, el("h2", { text: title }), field(label, input), row(btn("Cancel", () => end(null)), btn("Save", () => end(input.value), { primary: true, id: "prompt-ok" })));
    input.addEventListener("keydown", (e) => e.key === "Enter" && end(input.value));
    box.addEventListener("cancel", () => end(null));
    document.body.append(box);
    box.showModal();
    input.select();
  });
}
async function rename(a) {
  const name = await prompt1("Rename address", "Name", a.name);
  if (name === null) return;
  const v = await act(() => wallet.call("renameAccount", { index: a.index, name }), "Renamed.");
  if (v) {
    view = v;
    drawShell();
  }
}
// transactions
const TYPE = { pay: "Sent", "pool-buy": "Swap", "pool-sell": "Swap", launch: "Launch", exchange: "Exchange", "exchange-accept": "Exchange", merge: "Combine", split: "Split", issue: "New asset" };
const STATE = { preparing: "Preparing", proving: "Proving", submitting: "Sending", submitted: "Confirming", included: "Confirmed", failed: "Failed", abandoned: "Cancelled", received: "Confirmed" };
function rowsOf(h) {
  return [...h.operations.map((o) => ({ ...o, type: TYPE[o.action] ?? o.action, at: Number(o.createdAt ?? 0), text: o.action === "pay" ? (o.toName || (o.to ? shortAddress(o.to) : "Payment")) : o.summary ?? "", amountText: o.amount ? `-${money(o.amount, ui.meta(o.asset).decimals)} ${ui.meta(o.asset).ticker}` : "" })),
    ...h.received.map((r) => ({ ...r, type: r.genesis ? "Allocation" : "Received", state: "received", at: Number(r.time ?? 0), text: r.genesis ? "Initial allocation" : "Received", amountText: `+${money(r.amount, r.decimals)} ${r.ticker ?? shortId(r.asset)}`, in: true }))].sort((a, b) => b.at - a.at);
}
function historyTable(rows, onOpen) {
  if (!rows.length) return muted("No transactions.");
  return el("table", { class: "table history" }, el("thead", null, el("tr", null, ["Date", "Type", "Details", "Amount", "Status"].map((t) => el("th", { text: t })))), el("tbody", null, rows.map((r) => el("tr", { "data-id": r.id, "data-state": r.state, "data-type": r.type, onclick: () => onOpen(r) }, el("td", { text: when(r.at) || `Block ${r.height}` }), el("td", { text: r.type }), el("td", null, el("span", { text: r.text }), r.note ? el("span", { class: "muted small note", text: r.note }) : null), el("td", { class: "num " + (r.in ? "in" : ""), text: mask(r.amountText) }), el("td", { class: "st", text: STATE[r.state] ?? r.state })))));
}
const filter = { text: "", type: "all", from: "", to: "" };
function history() {
  const list = el("div", { id: "history-list" }), q = el("input", { id: "h-search", placeholder: "Search", value: filter.text, autocomplete: "off" }), type = el("select", { id: "h-type" }, [["all", "All types"], ["in", "Received"], ["Sent", "Sent"], ["Swap", "Swaps"], ["other", "Other"]].map(([v, t]) => el("option", { value: v, text: t, selected: filter.type === v }))), from = el("input", { type: "date", id: "h-from", value: filter.from, "aria-label": "From date" }), upto = el("input", { type: "date", id: "h-to", value: filter.to, "aria-label": "To date" });
  let rows = [];
  const visible = () => rows.filter((r) => (filter.type === "all" || (filter.type === "in" ? r.in : filter.type === "other" ? !r.in && !["Sent", "Swap"].includes(r.type) : r.type === filter.type)) && (!filter.from || r.at >= new Date(filter.from + "T00:00").getTime()) && (!filter.to || r.at <= new Date(filter.to + "T23:59:59").getTime()) && (!filter.text || [r.text, r.note, r.reference, r.txId, r.to, r.amountText, r.type].some((v) => String(v ?? "").toLowerCase().includes(filter.text.toLowerCase()))));
  const draw = () => list.replaceChildren(historyTable(visible(), details), muted(`${visible().length} of ${rows.length}`));
  const load = () => wallet.call("history").then((h) => ((rows = rowsOf(h)), draw()), () => {});
  for (const [n, k] of [[q, "text"], [type, "type"], [from, "from"], [upto, "to"]]) n.addEventListener("input", () => ((filter[k] = n.value), draw()));
  async function details(r) {
    const note = el("textarea", { id: "tx-note", rows: "2", class: "prose", maxlength: "500", placeholder: "Private note" });
    note.value = r.note ?? "";
    const end = () => (box.close(), box.remove());
    const copyable = (t) => el("span", { class: "copyable" }, el("span", { class: "mono", text: t }), el("button", { type: "button", class: "icon-btn", "aria-label": "Copy", onclick: () => copyText(t).then((ok) => say(ok ? "Copied." : "Could not copy.", ok ? "ok" : "error")) }, icon("copy")));
    const box = el("dialog", { class: "ask wide-ask", id: "tx-details" }, el("h2", { text: r.type }), kv(r.amountText ? ["Amount", mask(r.amountText)] : null, ["Status", STATE[r.state] ?? r.state], r.reason ? ["Reason", r.reason] : null, ["Date", when(r.at) || "Unknown"], r.height ? ["Block", groupThousands(r.height)] : null, r.reference ? ["Reference", r.reference] : null, r.toName ? ["To", r.toName] : null, r.to ? ["Address", copyable(r.to)] : null, r.txId ? ["Transaction", copyable(r.txId)] : null, r.proofMs != null && r.provedReal ? ["Proof made in", `${r.proofMs} ms`] : null), field("Note", note), row(btn("Close", end), btn("Save note", async () => {
      if (await act(() => wallet.call("setNote", { id: r.id, text: note.value }), "Note saved.")) {
        end();
        load();
      }
    }, { primary: true, id: "note-save" })));
    box.addEventListener("cancel", end);
    document.body.append(box);
    box.showModal();
  }
  load();
  return el("div", { class: "stack" }, head("Transactions", btn("Export CSV", () => act(async () => {
    const safe = (v) => {
      const t = String(v ?? "");
      return `"${(/^[=+\-@\t]/.test(t) && !/^[+-][\d.,]+( |$)/.test(t) ? "'" + t : t).replace(/"/g, '""')}"`;
    };
    const csv = [["Date", "Type", "Details", "Amount", "Status", "Block", "Address", "Transaction", "Note"], ...visible().map((r) => [r.at ? new Date(r.at).toISOString() : "", r.type, r.text, r.amountText.replace(/,/g, ""), STATE[r.state], r.height ?? "", r.to ?? "", r.txId ?? "", r.note ?? ""])].map((l) => l.map(safe).join(",")).join("\r\n");
    if (await D.saveText(`lathen-${accountName()}.csv`, csv + "\r\n")) say("Saved.");
  }), { small: true, id: "csv" })), el("div", { class: "filters" }, q, type, from, upto), card(list));
}
// address book
function book() {
  const list = el("div"), name = el("input", { id: "c-name", maxlength: "64", autocomplete: "off" }), addr = el("textarea", { id: "c-card", rows: "2", spellcheck: "false", placeholder: "xlh1…" });
  const load = () => wallet.call("contactList").then((c) => list.replaceChildren(c.length ? el("table", { class: "table", id: "contacts" }, el("thead", null, el("tr", null, ["Name", "Address", ""].map((t) => el("th", { text: t })))), el("tbody", null, c.map((x) => el("tr", null, el("td", { text: x.name }), el("td", { class: "mono", text: shortAddress(x.address) }), el("td", { class: "actions" }, btn("Send", () => {
    show("send");
    setTimeout(() => {
      const f = document.getElementById("pay-to");
      if (f) {
        f.value = x.name;
        f.dispatchEvent(new Event("input"));
      }
    }, 60);
  }, { small: true }), btn("Copy", (e) => copyText(x.address, e.currentTarget.lastElementChild), { small: true, ghost: true }), btn("Remove", async () => ((await confirmBox("Remove contact", `Remove ${x.name} from the address book?`, "Remove")) && (await act(() => wallet.call("removeContact", { alias: x.name }), "Removed.")) ? load() : null), { small: true, ghost: true })))))) : muted("Save an address once and pay it by name.")), () => {});
  load();
  return el("div", { class: "stack" }, head("Address book"), card(list), card(el("h2", { text: "Add a contact" }), field("Name", name), field("Address or receiving card", addr), row(btn("Save", async () => {
    if (await act(() => wallet.call("importContact", { alias: name.value, card: addr.value }), "Contact saved.")) {
      name.value = addr.value = "";
      load();
    }
  }, { primary: true, id: "c-save" }))));
}
// advanced
function tools() {
  const item = (id, ic, t, d, fn) => el("button", { type: "button", class: "menu", id, onclick: fn }, el("span", { class: "op-ic" }, icon(ic)), el("span", { class: "op-main" }, el("span", { class: "op-name", text: t }), el("span", { class: "muted small", text: d })), icon("next"));
  return el("div", { class: "stack narrow-page" }, head("Advanced"), el("div", { class: "card flush" },
    item("tool-coins", "coins", "Coins", "See every coin, freeze or combine them", () => show("coins")),
    item("tool-exchange", "swap", "Direct exchange", "Trade with one person, publicly or privately", () => show("exchange")),
    item("tool-launch", "launch", "Launch a token", "Create a token with its own pool", () => show("launch")),
    item("tool-rescan", "refresh", "Rescan the blockchain", "Read the chain again from the start; names and notes stay", async () => {
      if (await confirmBox("Rescan", "The wallet forgets its balance and reads the chain again.", "Rescan")) await act(() => wallet.rpc("rescan"), link.want ? "Rescanning." : "It rescans when you connect.");
    })));
}
function coins() {
  const list = el("div", { id: "coin-list" });
  const load = () => wallet.call("coins").then((c) => {
    const byAsset = Map.groupBy(c, (x) => x.asset);
    list.replaceChildren(...(c.length ? [...byAsset].map(([asset, xs]) => card(el("div", { class: "card-head" }, el("h2", { text: `${ui.meta(asset).ticker} · ${xs.length} ${xs.length === 1 ? "coin" : "coins"}` }), xs.filter((x) => !x.frozen && !x.pending).length > 1 ? btn("Combine two largest", (e) => busy(e.currentTarget, "Combining…", () => act(() => wallet.call("merge", { asset }), "Combined.").then(load)), { small: true }) : null), el("table", { class: "table" }, el("thead", null, el("tr", null, ["Amount", "Block", "Status", ""].map((t) => el("th", { text: t })))), el("tbody", null, xs.map((x) => el("tr", { "data-coin": x.id }, el("td", { class: "num left", text: mask(money(x.amount, ui.meta(asset).decimals)) }), el("td", { text: String(x.height) }), el("td", { text: x.pending ? "In use" : x.frozen ? "Frozen" : "Available" }), el("td", { class: "actions" }, x.pending ? null : btn(x.frozen ? "Unfreeze" : "Freeze", () => act(() => wallet.call("freezeCoin", { id: x.id, on: !x.frozen })).then(load), { small: true, ghost: true })))))))) : [card(muted("No coins yet."))]));
  }, () => {});
  load();
  return el("div", { class: "stack narrow-page" }, head("Coins", btn("Back", () => show("tools"), { small: true, ghost: true })), muted("A frozen coin is never used to pay."), list);
}
// settings
function settingsPage() {
  const tabs = [["wallet", "Wallet"], ["security", "Security"], ["node", "Node"], ["log", "Log"], ["info", "Info"]];
  return el("div", { class: "stack narrow-page" }, head("Settings"), el("nav", { class: "subtabs", "aria-label": "Settings" }, tabs.map(([k, t]) => el("button", { type: "button", id: "tab-" + k, "aria-current": stab === k ? "page" : null, text: t, onclick: () => ((stab = k), drawShell()) }))), { wallet: setWallet, security: setSecurity, node: setNode, log: setLog, info: setInfo }[stab]());
}
function setWallet() {
  const name = el("input", { id: "w-name", maxlength: "40", value: walletName, autocomplete: "off" });
  return el("div", { class: "stack" }, card(el("h2", { text: "Name" }), el("div", { class: "inline" }, name, btn("Rename", async () => {
    const n = await act(() => D.renameWallet(name.value), "Renamed.");
    if (n) {
      walletName = n;
      name.blur();
      drawShell();
    }
  }))), el("div", { class: "card flush", id: "w-secrets" }, ...ui.security()), row(btn("Close wallet", drawStart, { id: "close-wallet" }), btn("Open wallet folder", () => D.openFolder("wallets"), { ghost: true })));
}
function setSecurity() {
  const toggle = (id, label, key, hint, looser) => {
    const box = el("input", { type: "checkbox", id });
    box.checked = app[key] === true;
    box.addEventListener("change", async () => {
      const on = box.checked;
      if (on === looser && !(await ui.askPassword("Confirm this change"))) return void (box.checked = !on);
      const s = await act(() => D.set({ [key]: on }), "Saved.");
      if (s) app = s;
    });
    return el("label", { class: "check" }, box, el("span", { class: "op-main" }, el("span", { text: label }), el("span", { class: "muted small", text: hint })));
  };
  return el("div", { class: "stack" }, card(el("div", null, ...ui.protections())), card(el("div", { class: "stack" }, toggle("set-capture", "Hide from screenshots and screen sharing", "blockCapture", "The window appears black to other apps.", false), toggle("set-minimize", "Lock when minimized", "lockOnMinimize", "It always locks when the computer sleeps or its screen locks.", false))), muted(app.keychain ? "Wallet files are also encrypted by this computer's keychain." : "This computer has no keychain the wallet can use; files are protected by your password only."));
}
function nodeLive() {
  return el("div", { id: "node-live" }, kv(["Status", linkText()], link.mode === "own" ? ["My node", link.node.state === "ready" ? `Verified to block ${groupThousands(link.node.height)}` : link.node.state] : null, link.want && link.peer ? ["Network height", groupThousands(Math.max(link.peer, link.node.source || 0))] : null, link.want && link.ms ? ["Answer time", `${link.ms} ms`] : null, link.route === "tor" && link.mode !== "offline" ? ["Tor", link.tor.state === "ready" ? "Running" : link.tor.state === "starting" ? `Starting ${link.tor.progress}%` : "Off"] : null));
}
function setNode() {
  const model = { ...pickNet(app) };
  return el("div", { class: "stack" }, card(el("h2", { text: "Now" }), nodeLive()), connectionForm(model, D, { defaultNode: app.defaultNode }),
    row(btn("Save", async () => {
      const s = await act(() => D.set(pickNet(model)), "Saved.");
      if (!s) return;
      app = s;
      syncOnline();
      paintStatus();
    }, { primary: true, id: "net-save" }), btn("Delete local blockchain", async () => {
      if (await confirmBox("Delete local blockchain", "Your wallet is not touched. The node downloads and verifies everything again.", "Delete")) await act(() => D.deleteChain(), "Deleted.");
    }, { ghost: true })));
}
function setLog() {
  const pre = el("pre", { class: "log", id: "log" });
  D.log().then((l) => (pre.textContent = l.map((x) => `${new Date(x.at).toLocaleTimeString()}  ${x.text}`).join("\n")));
  return card(el("div", { class: "card-head" }, el("h2", { text: "Log" }), btn("Copy", (e) => copyText(pre.textContent, e.currentTarget.lastElementChild), { small: true, ghost: true })), muted("What the app did. No addresses, amounts or notes."), pre);
}
function setInfo() {
  const box = card(muted("Loading…"));
  D.info().then((i) => box.replaceChildren(el("h2", { text: "About this wallet" }), kv(["Version", i.version], ["Wallet release", i.release.slice(0, 24)], ["Chain", shortId(i.chainId)], ["Proof circuit", shortId(i.circuit)], ["Validators", String(i.validators)], ["Keychain", i.keychain ? "In use" : "Not available"], ["Tor", i.tor ? `Included (${i.torVersion || "development"})` : "Not included"], ["Blockchain", `${(i.nodeBytes / 1048576).toFixed(1)} MB`], ["Blockchain folder", i.nodeDir], ["Data folder", i.data], ["System", `${i.platform}, Electron ${i.electron}`])));
  return el("div", { class: "stack" }, box, row(btn("Open data folder", () => D.openFolder("data"))));
}
const business = () => businessPage({ D, wallet, ui, act, say, btn, row, card, muted, kv, head, when, shortAddress, confirmBox, saveSettings, switchTo, redraw: drawShell, view: () => view, setView: (v) => ((view = v), ui.update(v)), settings: () => settings, link: () => link });
const PAGES = { overview, business, send: () => embed("pay"), receive, history, book, swap: () => embed("trade"), tools, coins, exchange: () => embed("exchange"), launch: () => embed("launch"), settings: settingsPage };

// ---- start ---------------------------------------------------------------------------------------
D.on((event, data) => {
  if (event === "link") {
    link = data;
    syncOnline();
    paintStatus();
    if (unlocked && page === "overview" && document.getElementById("not-connected") && link.want) drawShell();
  } else if (event === "lock") wallet?.rpc("lock");
  else if (event === "log") {
    const pre = document.getElementById("log");
    if (pre) pre.textContent += `\n${new Date(data.at).toLocaleTimeString()}  ${data.text}`;
  }
});
async function boot() {
  ({ config, genesis } = await loadConfig());
  app = await D.settings();
  link = await D.link();
  if (!app.configured) return beginSetup({ network: true });
  const list = await D.wallets(), last = list.find((w) => w.id === app.lastWallet) ?? (list.length === 1 ? list[0] : null);
  if (last) return openWallet(last.id);
  drawStart();
}
boot().catch((e) => root.replaceChildren(el("p", { class: "notice error", text: plain(e) })));
