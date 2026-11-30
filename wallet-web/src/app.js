// The web wallet application (top-level page). Keys live in the key worker; this page renders
// public views and passes the user's input to the worker.
import { el, $, icon, busy, shortId, secretInput, field } from "./ui.js";
import { openDb, kv, loadConfig, startWallet } from "./client.js";
import { createWalletUI } from "./wallet-ui.js";

const root = $("#app");
let wallet = null,
  config = null,
  ui = null,
  status = null,
  store = null,
  settings = {},
  releaseHash = "";
const notice = { text: "", kind: "" };


// Messages update only the notice line, so a form keeps what the user typed.
function say(text, kind = "info") {
  notice.text = text;
  notice.kind = kind;
  paintNotice();
}
function paintNotice() {
  const box = document.getElementById("notice-box");
  if (!box) return;
  box.replaceChildren(notice.text ? el("p", { class: "notice " + notice.kind, role: notice.kind === "error" ? "alert" : "status", id: "notice", text: notice.text }) : "");
}
async function act(fn, done) {
  notice.text = "";
  try {
    const r = await fn();
    if (done) say(typeof done === "function" ? done(r) : done, "ok");
    return r;
  } catch (e) {
    say(e.message, "error");
    return null;
  }
}
function frame(title, ...body) {
  return el("section", { class: "card", "aria-labelledby": "h-" + title.replace(/\W+/g, "") }, el("h2", { id: "h-" + title.replace(/\W+/g, ""), text: title }), ...body);
}

// ---- screens --------------------------------------------------------------------------------
function welcome() {
  return el("div", { class: "stack narrow onboarding" },
    el("div", { class: "hero" }, el("span", { class: "mark xl", "aria-hidden": "true" }), el("h1", { text: "Your Lathen wallet" }), el("p", { class: "lead", text: "Keys and proofs stay in this browser. Nothing to install." })),
    el("div", { class: "choices" },
      el("button", { type: "button", class: "btn primary big", id: "create", onclick: startCreate, text: "Create a new wallet" }),
      el("button", { type: "button", class: "btn big", id: "restore", onclick: () => go("restore"), text: "Restore from 24 words" }),
      el("button", { type: "button", class: "btn ghost", id: "import", onclick: () => go("import"), text: "Import an encrypted backup" })));
}
let createWords = null,
  confirmAt = [];
async function startCreate() {
  const r = await act(() => wallet.rpc("newPhrase"));
  if (!r) return;
  createWords = r.words;
  const pos = new Set();
  while (pos.size < 4) pos.add(Math.floor(crypto.getRandomValues(new Uint32Array(1))[0] / 2 ** 32 * 24));
  confirmAt = [...pos].sort((a, b) => a - b);
  go("show-phrase");
}
function showPhrase() {
  return el("div", { class: "stack narrow onboarding" },
    frame("Your recovery phrase",
      el("p", { text: "Write these 24 words on paper, in order, and keep them offline. They are the only way to restore this wallet, here or in the downloadable wallet." }),
      el("ol", { class: "words", id: "phrase-words" }, createWords.map((w, i) => el("li", { class: "word", "data-i": String(i + 1) }, el("span", { class: "n", text: String(i + 1) }), el("span", { class: "w", text: w })))),
      el("div", { class: "row" }, el("button", { type: "button", class: "btn primary", id: "phrase-done", onclick: () => go("confirm-phrase"), text: "I wrote them down" }))));
}
function confirmPhrase() {
  const inputs = confirmAt.map((p) => el("input", { type: "text", autocomplete: "off", spellcheck: "false", autocapitalize: "off", "data-pos": String(p + 1), inputmode: "latin" }));
  const pw = secretInput({ id: "password", autocomplete: "new-password", minlength: "10" }),
    pw2 = secretInput({ id: "password2", autocomplete: "new-password" });
  const go2 = async () => {
    const wrong = inputs.find((inp) => inp.value.trim().toLowerCase() !== createWords[Number(inp.dataset.pos) - 1]);
    if (wrong) return say(`Word ${wrong.dataset.pos} does not match. Check your paper copy.`, "error");
    if (pw.value.length < 10) return say("Choose a password of at least 10 characters.", "error");
    if (pw.value !== pw2.value) return say("The two passwords differ.", "error");
    const r = await act(() => wallet.rpc("createFromPending", { password: pw.value }));
    pw.value = pw2.value = "";
    if (r) {
      createWords = null;
      await enter(r.view);
    }
  };
  return el("div", { class: "stack narrow onboarding" },
    frame("Check your copy",
      el("p", { text: "Type these words from your paper copy." }),
      el("div", { class: "confirm-grid" }, inputs.map((inp) => field(`Word ${inp.dataset.pos}`, inp))),
      field("Password for this browser", pw, "Unlocks the wallet on this device. The 24 words restore it anywhere."),
      field("Repeat the password", pw2),
      el("div", { class: "row" }, el("button", { type: "button", class: "btn", onclick: () => go("show-phrase"), text: "Show the words again" }), el("button", { type: "button", class: "btn primary", id: "go", onclick: (e) => busy(e.currentTarget, "Creating your wallet…", go2), text: "Create wallet" }))));
}
function restoreScreen() {
  const phrase = el("textarea", { id: "restore-phrase", rows: "4", autocomplete: "off", spellcheck: "false", autocapitalize: "off", "aria-describedby": "restore-hint" });
  const pw = secretInput({ id: "password", autocomplete: "new-password" }),
    pw2 = secretInput({ id: "password2", autocomplete: "new-password" });
  return el("div", { class: "stack narrow onboarding" },
    frame("Restore from 24 words",
      field("Recovery phrase", phrase, "The 24 words in order, separated by spaces."),
      field("New password for this browser", pw),
      field("Repeat the password", pw2),
      el("div", { class: "row" },
        el("button", { type: "button", class: "btn", onclick: () => go("welcome"), text: "Back" }),
        el("button", { type: "button", class: "btn primary", id: "go", text: "Restore", onclick: (e) => busy(e.currentTarget, "Restoring…", async () => {
          if (pw.value.length < 10) return say("Choose a password of at least 10 characters.", "error");
          if (pw.value !== pw2.value) return say("The two passwords differ.", "error");
          const r = await act(() => wallet.rpc("restore", { phrase: phrase.value, password: pw.value }));
          if (r) phrase.value = "";
          pw.value = pw2.value = "";
          if (r) await enter(r.view);
        }) }))));
}
function importScreen() {
  const text = el("textarea", { id: "backup-text", rows: "4", autocomplete: "off", spellcheck: "false" }),
    bp = secretInput({ id: "backup-password" }),
    pw = secretInput({ id: "password", autocomplete: "new-password" });
  const file = el("input", { type: "file", accept: ".txt,text/plain", onchange: async () => (text.value = (await file.files[0]?.text()) ?? "") });
  return el("div", { class: "stack narrow onboarding" },
    frame("Import an encrypted backup",
      field("Backup file", file), field("Or paste the backup text", text), field("Backup password", bp), field("New password for this browser", pw),
      el("div", { class: "row" }, el("button", { type: "button", class: "btn", onclick: () => go("welcome"), text: "Back" }),
        el("button", { type: "button", class: "btn primary", id: "go", text: "Import", onclick: (e) => busy(e.currentTarget, "Importing…", async () => {
          const r = await act(() => wallet.rpc("importBackup", { text: text.value, password: bp.value, newPassword: pw.value }));
          bp.value = pw.value = "";
          if (r) await enter(r.view);
        }) }))));
}
function lockedScreen() {
  const pw = secretInput({ id: "unlock-password", autocomplete: "current-password" });
  const button = el("button", { type: "button", class: "btn primary wide", id: "unlock", onclick: () => unlock(), text: "Unlock" });
  const unlock = () => busy(button, "Unlocking…", async () => {
    const r = await act(() => wallet.rpc("unlock", { password: pw.value }));
    pw.value = "";
    if (r) await enter(r.view);
    else pw.focus();
  });
  setTimeout(() => pw.isConnected && pw.focus());
  pw.addEventListener("keydown", (e) => e.key === "Enter" && unlock());
  return el("div", { class: "stack narrow onboarding center-box" }, el("span", { class: "mark xl", "aria-hidden": "true" }), el("h1", { text: "Welcome back" }), el("p", { class: "muted small", text: `Wallet ${shortId(status?.walletId ?? "")}` }), field("Password", pw), button);
}

// ---- shell ----------------------------------------------------------------------------------
let screen = "loading";
function go(s) {
  screen = s;
  notice.text = "";
  render();
}
async function enter(v) {
  status = await wallet.rpc("status");
  screen = "main";
  notice.text = "";
  ui.reset(v);
  render();
}
function render() {
  const content =
    screen === "loading" ? el("p", { class: "muted", text: "Loading…" })
    : screen === "no-network" ? frame("Network", el("p", { text: "This wallet release has no network configured yet." }))
    : screen === "welcome" ? welcome()
    : screen === "show-phrase" ? showPhrase()
    : screen === "confirm-phrase" ? confirmPhrase()
    : screen === "restore" ? restoreScreen()
    : screen === "import" ? importScreen()
    : screen === "locked" ? lockedScreen()
    : ui.root;
  const head = el("header", { class: "top" }, el("a", { class: "brand", href: "./" }, el("span", { class: "mark", "aria-hidden": "true" }), el("span", { text: "Lathen Wallet" })),
    screen === "main" ? el("button", { type: "button", class: "icon-btn", "aria-label": "Lock wallet", title: "Lock wallet", onclick: () => wallet.rpc("lock") }, icon("lock")) : null);
  const active = document.activeElement?.id;
  root.replaceChildren(head, el("main", { id: "main" }, el("div", { id: "notice-box", "aria-live": "polite" }), content));
  paintNotice();
  if (active && document.getElementById(active)) document.getElementById(active).focus();
}

async function boot() {
  render();
  const loaded = await loadConfig().catch(() => null);
  if (!loaded?.genesis) return go("no-network");
  config = loaded.config;
  store = kv(await openDb());
  settings = (await store.get("settings")) ?? {};
  if (settings.autoLockMinutes) config.autoLockMinutes = settings.autoLockMinutes;
  wallet = startWallet({ config, genesis: loaded.genesis, store, nodeUrl: settings.nodeUrl || config.nodeUrl });
  ui = createWalletUI({ wallet, config, store, settings, releaseHash: () => releaseHash });
  wallet.on((event, data) => {
    if (event === "changed" && data) ui.update(data);
    else if (event === "batch") ui.batch(data);
    else if (event === "sync-ok" || event === "sync-error") ui.online(event === "sync-ok");
    else if (event === "locked") {
      ui.clear();
      go(data?.reason === "removed" ? "welcome" : "locked");
    } else if (event === "phase" && screen === "main") wallet.call("view").then((v) => ui.update(v), () => {});
  });
  status = await wallet.ready;
  go(status.vault ? "locked" : "welcome");
  fetch("release.json", { cache: "no-cache" }).then((r) => r.json()).then((r) => (releaseHash = r.releaseHash), () => {});
}
boot().catch((e) => say(e.message, "error"));
