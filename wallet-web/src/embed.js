// The wallet as seen from a project site: an embedded panel (embed.html, inside an iframe on an
// allow-listed site) or a top-level window (popup.html, opened by that site). Both speak the
// same narrow, versioned postMessage protocol (docs/wallet/v5-web-wallet.md section 6):
//
//   site -> wallet  { lathen: "wallet-embed", v: 1, id, method, params }
//   wallet -> site  { lathen: "wallet-embed", v: 1, re: id, ok, result | error }
//                   { lathen: "wallet-embed", v: 1, event, data }
//   methods: hello, connect, status, balances, quote, propose, proposals, disconnect
//
// Rules: a message is accepted only from the expected window (the parent frame or the opener),
// from an origin on the operator's allow-list, and - once a site said hello - from that same
// origin; replies go to that exact origin, never "*". A site can read what the user granted it
// (balances only with view_balances) and PROPOSE; every proposal is recomputed here and needs an
// interaction inside this wallet origin (press and hold for anything that moves value). Nothing
// a site sends is displayed as an amount or a label: the wallet shows what IT computed.
import { el, $, icon, busy, shortId, money, secretInput, field, holdButton } from "./ui.js";
import { openDb, kv, loadConfig, startWallet } from "./client.js";
import { createWalletUI } from "./wallet-ui.js";

const PROTO = "lathen-wallet-embed", V = 1;
const MODE = document.documentElement.dataset.mode === "popup" ? "popup" : "embed";
const peer = MODE === "embed" ? window.parent : window.opener;
const PERMISSIONS = ["view_balances", "propose_transactions"];
const ACTIONS = ["pay", "pool-buy", "pool-sell", "exchange-offer", "launch"];
const HOLD_MS = 1200, ENABLE_DELAY_MS = 700;
const root = $("#app");

let config = null, allowed = new Set(), site = null, wallet = null, status = null, view = null, store = null, ui = null;
let storageState = "checking"; // first-party | granted | partitioned | none
let screen = "loading", consent = null, error = "";
const proposals = new Map(); // id -> { id, action, params, status, review, createdAt }
const queue = []; // proposal ids waiting for the user
let visible = true, visibilitySupported = false;

// ---- protocol ---------------------------------------------------------------------------
const send = (msg) => site && peer && peer.postMessage({ lathen: PROTO, v: V, ...msg }, site);
const event = (name, data) => send({ event: name, data });
const siteOf = (origin) => {
  try {
    const u = new URL(origin), h = u.hostname;
    if (/^[0-9.]+$/.test(h) || h === "localhost" || !h.includes(".")) return `${u.protocol}//${h}`;
    return `${u.protocol}//${h.split(".").slice(-2).join(".")}`;
  } catch {
    return null;
  }
};
const crossSite = () => MODE === "embed" && !!site && siteOf(site) !== siteOf(location.origin);
const granted = () => (site && view ? (view.sites ?? []).find((s) => s.origin === site)?.permissions ?? null : null);
const has = (p) => (granted() ?? []).includes(p);
const publicState = () => ({ protocol: V, mode: MODE, storage: storageState, wallet: status?.vault ? (view ? "unlocked" : "locked") : "none", connected: !!granted(), permissions: granted() ?? [] });

function fail(message) {
  throw Object.assign(Error(message), { refusal: true });
}
const exact = (o, keys) => {
  if (!o || typeof o !== "object" || Array.isArray(o)) fail("params must be an object");
  // Unknown fields (labels, display amounts, a minimum the site would like) are DROPPED: the
  // wallet only ever uses its own computation.
  return Object.fromEntries(keys.filter((k) => o[k] !== undefined).map((k) => [k, o[k]]));
};
const hex64 = (v, n) => (typeof v === "string" && /^[0-9a-f]{64}$/.test(v) ? v : fail(`${n} must be 64 hex characters`));
const units = (v, n) => (typeof v === "string" && /^[1-9][0-9]{0,18}$/.test(v) ? v : fail(`${n} must be a positive decimal string`));
function proposalShape(action, params) {
  if (!ACTIONS.includes(action)) fail("Unknown action");
  if (action === "pool-buy" || action === "pool-sell") {
    const p = exact(params, ["poolId", "amountIn", "slippageBps"]), s = p.slippageBps ?? 50;
    if (!Number.isSafeInteger(s) || s < 0 || s > 2000) fail("slippageBps out of range");
    return { poolId: hex64(p.poolId, "poolId"), amountIn: units(p.amountIn, "amountIn"), slippageBps: s };
  }
  if (action === "pay") {
    if (params?.request !== undefined) return { request: String(params.request).slice(0, 16384) };
    const p = exact(params, ["to", "asset", "amount"]);
    return { to: String(p.to ?? "").slice(0, 8192), asset: hex64(p.asset, "asset"), amount: units(p.amount, "amount") };
  }
  if (action === "exchange-offer") {
    const p = exact(params, ["kind", "giveAsset", "giveAmount", "takeAsset", "takeAmount"]);
    if (!["public", "private"].includes(p.kind)) fail("kind must be public or private");
    return { kind: p.kind, giveAsset: hex64(p.giveAsset, "giveAsset"), giveAmount: units(p.giveAmount, "giveAmount"), takeAsset: hex64(p.takeAsset, "takeAsset"), takeAmount: units(p.takeAmount, "takeAmount") };
  }
  const p = exact(params, ["params"]);
  if (!p.params || typeof p.params !== "object" || JSON.stringify(p.params).length > 4096) fail("launch parameters missing or too large");
  return { params: JSON.parse(JSON.stringify(p.params)) };
}

const METHODS = {
  hello: () => publicState(),
  status: () => publicState(),
  async connect(params) {
    const wanted = Array.isArray(params?.permissions) ? params.permissions.filter((p) => PERMISSIONS.includes(p)) : ["propose_transactions"];
    if (granted() && wanted.every(has)) return { connected: true, permissions: granted() };
    return new Promise((resolve) => {
      consent = { wanted: [...new Set(wanted)], resolve, shownAt: performance.now() };
      show();
    });
  },
  balances() {
    if (!view) fail("The wallet is locked");
    if (!has("view_balances")) fail("Permission not granted");
    return view.balances.map((b) => ({ asset: b.asset, label: b.ticker ?? null, decimals: b.decimals, available: b.available }));
  },
  async quote(params) {
    if (!view) fail("The wallet is locked");
    if (!has("propose_transactions")) fail("Permission not granted");
    const p = exact(params, ["poolId", "side", "amountIn", "slippageBps"]);
    if (!["buy", "sell"].includes(p.side)) fail("side must be buy or sell");
    const q = await wallet.call("quote", { poolId: hex64(p.poolId, "poolId"), side: p.side, amountIn: units(p.amountIn, "amountIn"), slippageBps: p.slippageBps ?? 50 });
    return { poolId: q.poolId, side: q.side, amountIn: q.amountIn, amountOut: q.amountOut, minOut: q.minOut, priceImpactBps: q.priceImpactBps, slippageBps: q.slippageBps };
  },
  propose(params) {
    if (!has("propose_transactions")) fail("Permission not granted");
    if ([...proposals.values()].filter((p) => p.status === "pending").length >= 5) fail("Too many proposals are waiting");
    const action = params?.action,
      shaped = proposalShape(action, params?.params);
    const id = [...crypto.getRandomValues(new Uint8Array(12))].map((b) => b.toString(16).padStart(2, "0")).join("");
    proposals.set(id, { id, action, params: shaped, status: "pending", review: null, createdAt: Date.now() });
    queue.push(id);
    show();
    return { proposalId: id, status: "pending" };
  },
  proposals: () => [...proposals.values()].map(({ id, action, status }) => ({ id, action, status })),
  async disconnect() {
    if (view && granted()) await wallet.call("revokeSite", { origin: site });
    for (const p of proposals.values()) if (p.status === "pending") setStatus(p, "rejected");
    view = view && (await wallet.call("view"));
    if (view) ui.update(view);
    render();
    return { disconnected: true };
  },
};
function setStatus(p, s) {
  p.status = s;
  event("proposal", { id: p.id, action: p.action, status: s });
}
addEventListener("message", async (e) => {
  const d = e.data;
  if (e.source !== peer || !d || d.lathen !== PROTO || d.v !== V || typeof d.method !== "string" || typeof d.id !== "number") return;
  if (!allowed.has(e.origin)) return; // not allow-listed: no answer at all
  if (MODE === "embed" && location.ancestorOrigins?.length && location.ancestorOrigins[0] !== e.origin) return;
  if (site && e.origin !== site) return;
  if (!site) {
    site = e.origin;
    render();
  }
  if (!Object.hasOwn(METHODS, d.method)) return send({ re: d.id, ok: false, error: "Unknown method" });
  try {
    const result = await METHODS[d.method](d.params ?? {});
    send({ re: d.id, ok: true, result });
  } catch (err) {
    send({ re: d.id, ok: false, error: err.refusal ? err.message : String(err.message ?? "Refused").slice(0, 200) });
  }
});

// ---- storage: first-party, Storage Access, or the window flow ----------------------------
async function openStorage() {
  const own = kv(await openDb());
  if (await own.get("vault")) {
    storageState = crossSite() ? "granted" : "first-party";
    return own;
  }
  if (!crossSite()) {
    storageState = "first-party";
    return own;
  }
  // Cross-site parent: this frame's storage is partitioned and cannot see the wallet. A grant
  // made earlier may still hold; it is tried without a gesture first.
  if (document.hasStorageAccess && document.requestStorageAccess) {
    try {
      if (await document.hasStorageAccess()) {
        const handle = await document.requestStorageAccess({ indexedDB: true });
        if (handle?.indexedDB) {
          storageState = "granted";
          return kv(await openDb(handle.indexedDB));
        }
      }
    } catch {
      /* needs a gesture, or refused */
    }
    storageState = "partitioned";
    return null;
  }
  storageState = "none";
  return null;
}
async function requestAccess() {
  try {
    const handle = await document.requestStorageAccess({ indexedDB: true });
    if (!handle?.indexedDB) throw Error("no handle");
    const s = kv(await openDb(handle.indexedDB));
    if (!(await s.get("vault"))) throw Error("no wallet");
    storageState = "granted";
    await startWith(s);
  } catch {
    storageState = "none";
    event("need-window", { reason: "storage" });
    render();
  }
}
async function startWith(s) {
  store = s;
  const { genesis } = await loadConfig();
  const settings = (await store.get("settings")) ?? {};
  wallet = startWallet({ config, genesis, store, nodeUrl: settings.nodeUrl || config.nodeUrl });
  // The same wallet as the full page; a hold starts only while this frame is fully visible.
  if (settings.autoLockMinutes) wallet.rpc("setAutoLock", { minutes: settings.autoLockMinutes }).catch(() => {});
  ui = createWalletUI({ wallet, config, store, settings, full: false, isAllowed: () => visible, extraSettings: siteCard });
  wallet.on((ev, data) => {
    if (ev === "changed" && data) {
      if (view) view = data;
      ui.update(data);
      render();
    } else if (ev === "batch") ui.batch(data);
    else if (ev === "sync-ok" || ev === "sync-error") {
      ui.online(ev === "sync-ok");
    } else if (ev === "locked") {
      view = null;
      ui.clear();
      event("state", publicState());
      render();
    } else if (ev === "phase") {
      wallet.call("view").then((v) => ui.update(v), () => {});
      for (const p of proposals.values()) if (p.running && data.phase === "proving" && p.status === "approved") setStatus(p, "proving");
        else if (p.running && data.phase === "submitted" && p.status === "proving") setStatus(p, "submitted");
    }
  });
  status = await wallet.ready;
  event("state", publicState());
  render();
}

// ---- approvals ----------------------------------------------------------------------------
async function review(p) {
  const d = p.params;
  if (p.action === "pool-buy" || p.action === "pool-sell") {
    const q = await wallet.call("quote", { poolId: d.poolId, side: p.action.slice(5), amountIn: d.amountIn, slippageBps: d.slippageBps });
    return { kind: "pool", q };
  }
  if (p.action === "launch") return { kind: "launch", preview: await wallet.call("launchPreview", { params: d.params }) };
  if (p.action === "pay") return { kind: "pay" };
  return { kind: "offer" };
}
async function run(p) {
  const d = p.params,
    r = p.review;
  p.running = true;
  setStatus(p, "approved");
  render();
  try {
    let out;
    if (r.kind === "pool") out = await wallet.call("poolTrade", { poolId: d.poolId, side: r.q.side, amountIn: r.q.amountIn, slippageBps: r.q.slippageBps, minOut: r.q.minOut });
    else if (r.kind === "launch") out = await wallet.call("launch", { params: r.preview.params });
    else if (r.kind === "pay") out = await wallet.call("pay", d.request ? { request: d.request } : d);
    else out = await wallet.call("createOffer", d);
    setStatus(p, out?.state === "included" ? "included" : out?.state === "failed" ? "failed" : "submitted");
    if (out?.id && out.state === "submitted") {
      // The call returned when the node accepted the transaction; the block is followed here, not waited for there.
      p.running = false;
      render();
      try {
        const final = await wallet.call("watch", { id: out.id });
        if (final === "included" || final === "failed") setStatus(p, final);
      } catch {
        /* the status stays "submitted"; the wallet's own sync reports it later */
      }
    }
  } catch (e) {
    p.error = e.message;
    setStatus(p, "failed");
  } finally {
    p.running = false;
    render();
  }
}
const decimalsOf = (asset) => (view?.balances ?? []).find((b) => b.asset === asset)?.decimals ?? 0;
const tickerOf = (asset) => (view?.balances ?? []).find((b) => b.asset === asset)?.ticker ?? shortId(asset);
function approvalCard(p) {
  const r = p.review,
    body = [];
  if (!r) {
    review(p).then((x) => ((p.review = x), (p.shownAt = performance.now()), render()), (e) => ((p.review = { kind: "error", message: e.message }), render()));
    return el("p", { class: "muted", text: "Checking the details…" });
  }
  if (r.kind === "error") body.push(el("p", { class: "error", text: r.message }));
  else if (r.kind === "pool") {
    const q = r.q;
    body.push(el("dl", { class: "kv", id: "approve-details" },
      el("dt", { text: "You pay" }), el("dd", { id: "approve-pay", text: money(q.amountIn, q.inputDecimals, q.side === "buy" ? "XLH" : q.ticker) }),
      el("dt", { text: "Quoted" }), el("dd", { id: "approve-quoted", text: money(q.amountOut, q.outputDecimals, q.side === "buy" ? q.ticker : "XLH") }),
      el("dt", { text: "At least" }), el("dd", { id: "approve-min", text: money(q.minOut, q.outputDecimals, q.side === "buy" ? q.ticker : "XLH") }),
      el("dt", { text: "Tolerance" }), el("dd", { text: `${(q.slippageBps / 100).toFixed(2)} %` })), el("p", { class: "muted small", text: q.publishes }));
  } else if (r.kind === "launch") body.push(el("dl", { class: "kv" }, el("dt", { text: "Token" }), el("dd", { text: `${r.preview.params.name} (${r.preview.params.ticker})` }), el("dt", { text: "Fee" }), el("dd", { text: r.preview.fee.amount === "0" ? "none" : money(r.preview.fee.amount, 8, "XLH") })), el("p", { class: "muted small", text: r.preview.publishes }));
  else if (r.kind === "pay") body.push(p.params.request ? el("p", { text: "Pay a payment request; the wallet reads its amount from the request itself." }) : el("dl", { class: "kv" }, el("dt", { text: "Amount" }), el("dd", { id: "approve-pay", text: money(p.params.amount, decimalsOf(p.params.asset), tickerOf(p.params.asset)) }), el("dt", { text: "To" }), el("dd", { text: shortId(p.params.to.slice(15, 60)) })));
  else body.push(el("dl", { class: "kv" }, el("dt", { text: "You give" }), el("dd", { text: money(p.params.giveAmount, decimalsOf(p.params.giveAsset), tickerOf(p.params.giveAsset)) }), el("dt", { text: "You receive" }), el("dd", { text: `${p.params.takeAmount} of ${shortId(p.params.takeAsset)}` })));
  const ready = () => visible && performance.now() - (p.shownAt ?? 0) > ENABLE_DELAY_MS && document.visibilityState === "visible";
  const approve = holdButton("Hold to approve", HOLD_MS, async () => {
    if (!(await ui.authorize(null))) return;
    queue.splice(queue.indexOf(p.id), 1);
    ui.go("home");
    run(p);
  }, { isAllowed: ready });
  approve.id = "approve";
  if (r.kind === "error") approve.disabled = true;
  return el("div", { class: "approval", "data-proposal": p.id },
    el("p", { class: "from" }, el("b", { text: new URL(site).host }), document.createTextNode(" asks you to approve")),
    el("h2", { text: { pool: p.action === "pool-buy" ? "A pool order" : "A pool sale", launch: "A token launch", pay: "A payment", offer: "An exchange offer", error: "A request" }[r.kind] }),
    ...body,
    el("p", { class: "error", id: "covered", hidden: true, text: "Part of this window is covered. Move what covers it to approve." }),
    el("div", { class: "row" }, el("button", { type: "button", class: "btn", id: "reject", text: "Reject", onclick: () => {
      queue.splice(queue.indexOf(p.id), 1);
      setStatus(p, "rejected");
      render();
    } }), approve));
}
function consentCard() {
  const boxes = consent.wanted.map((perm) => el("label", { class: "check" }, el("input", { type: "checkbox", checked: true, "data-perm": perm }), el("span", { text: perm === "view_balances" ? "See your balances" : "Propose actions for you to approve here" })));
  const ok = el("button", { type: "button", class: "btn primary", id: "allow", text: "Allow", onclick: async (e) => {
    if (!e.isTrusted || !visible || performance.now() - consent.shownAt < ENABLE_DELAY_MS) return;
    const perms = boxes.map((b) => b.querySelector("input")).filter((i) => i.checked).map((i) => i.dataset.perm);
    await wallet.call("grantSite", { origin: site, permissions: perms });
    view = await wallet.call("view");
    const c = consent;
    consent = null;
    c.resolve({ connected: true, permissions: perms });
    event("state", publicState());
    render();
  } });
  return el("div", { class: "approval" }, el("p", { class: "from" }, el("b", { text: new URL(site).host }), document.createTextNode(" wants to use your wallet")), ...boxes,
    el("p", { class: "muted small", text: "It can never move anything by itself: every action waits for your approval in this wallet. Revoke it any time in Settings." }),
    el("div", { class: "row" }, el("button", { type: "button", class: "btn", text: "Not now", onclick: () => {
      const c = consent;
      consent = null;
      c.resolve({ connected: false, permissions: [] });
      render();
    } }), ok));
}
/** What this site may do, shown on the panel's settings screen. */
function siteCard() {
  const g = granted();
  return [el("section", { class: "card" }, el("h2", { text: "This site" }), el("p", { class: "muted small", id: "conn", text: `${new URL(site).host}: ${g ? g.map((x) => (x === "view_balances" ? "sees balances" : "proposes actions")).join(", ") || "connected" : "not connected"}` }))];
}
function lockedCard() {
  const pw = secretInput({ id: "unlock-password", autocomplete: "current-password" });
  const button = el("button", { type: "button", class: "btn primary wide", id: "unlock", text: "Unlock", onclick: () => unlock() });
  const unlock = () => busy(button, "Unlocking…", async () => {
    error = "";
    try {
      const r = await wallet.rpc("unlock", { password: pw.value });
      view = r.view;
      ui.reset(view);
      event("state", publicState());
    } catch (e) {
      error = e.message;
    }
    pw.value = "";
    render();
  });
  pw.addEventListener("keydown", (e) => e.key === "Enter" && unlock());
  return el("div", { class: "stack onboarding center-box" }, el("span", { class: "mark xl", "aria-hidden": "true" }), el("h1", { text: "Welcome back" }), field("Password", pw), button);
}
function paintCover() {
  const n = document.getElementById("covered");
  if (n) n.hidden = !(visibilitySupported && !visible);
}
function show() {
  render();
}
// Re-renders only when what is shown changes: a sync or a visibility report must never wipe a
// half-typed password or restart a press-and-hold.
let shownKey = "";
function screenKey() {
  const p = queue.length ? proposals.get(queue[0]) : null;
  return JSON.stringify([!!config, site, !!granted(), storageState, !!status, status?.vault, !!view, !!consent, p?.id, p?.review ? p.review.kind : null, error,
    view && !consent && !p ? [...proposals.values()].map((x) => x.status + (x.error ?? "")) : null]);
}
function render() {
  document.documentElement.dataset.storage = storageState;
  const key = screenKey();
  if (key === shownKey) return paintCover();
  shownKey = key;
  const head = el("header", { class: "embed-head" }, MODE === "popup" ? el("span", { class: "mark", "aria-hidden": "true" }) : null, site ? el("span", { class: "site-chip", id: "site" }, el("i", { class: granted() ? "on" : "", "aria-hidden": "true" }), el("span", { text: new URL(site).host })) : null, el("span", { class: "spacer" }),
    el("a", { class: "icon-btn", href: "./", target: "_blank", rel: "noopener", title: "Open the full wallet", "aria-label": "Open the full wallet" }, icon("external")),
    view ? el("button", { type: "button", class: "icon-btn", title: "Lock wallet", "aria-label": "Lock wallet", onclick: () => wallet.rpc("lock") }, icon("lock")) : null);
  let body;
  if (!config) body = el("p", { class: "muted", text: "Loading…" });
  else if (!site) body = el("p", { class: "muted", text: "Waiting for the site…" });
  else if (storageState === "partitioned")
    body = el("div", { class: "stack onboarding center-box" }, el("span", { class: "mark xl", "aria-hidden": "true" }), el("p", { text: "Open your wallet here. Your browser asks once whether this site may use it." }), el("button", { type: "button", class: "btn primary", id: "storage-access", text: "Open your wallet", onclick: requestAccess }));
  else if (storageState === "none") body = el("div", { class: "stack" }, el("p", { id: "need-window", text: "This browser keeps your wallet apart from this site. Continue in the wallet window." }));
  else if (!status) body = el("p", { class: "muted", text: "Loading…" });
  else if (!status.vault) body = el("div", { class: "stack onboarding center-box" }, el("span", { class: "mark xl", "aria-hidden": "true" }), el("h1", { text: "Your Lathen wallet" }), el("p", { class: "muted", text: "Private by default. Ready in a minute." }), el("a", { class: "btn primary wide", href: "./", target: "_blank", rel: "noopener", text: "Create or restore a wallet" }));
  else if (!view) body = lockedCard();
  else if (consent) body = consentCard();
  else if (queue.length) body = approvalCard(proposals.get(queue[0]));
  else {
    const last = [...proposals.values()].at(-1);
    body = el("div", { class: "fill" }, last && !["included", "rejected"].includes(last.status) ? el("p", { class: "notice" + (last.status === "failed" ? " error" : ""), "data-status": last.status, text: last.status === "failed" ? `Not sent: ${last.error ?? "failed"}` : "Working on the approved request…" }) : null, ui.root);
  }
  root.replaceChildren(head, el("main", null, error ? el("p", { class: "notice error", role: "alert", text: error }) : null, body));
}

// Clickjacking: in browsers with IntersectionObserver v2, approvals are enabled only while this
// frame is fully visible (not covered, not transparent); the frame must also have a usable size.
function watchVisibility() {
  try {
    const io = new IntersectionObserver((entries) => {
      for (const e of entries) visible = e.isVisible !== false && innerWidth >= 260 && innerHeight >= 300;
      paintCover();
    }, { trackVisibility: true, delay: 100, threshold: [1] });
    visibilitySupported = "isVisible" in IntersectionObserverEntry.prototype && MODE === "embed";
    if (visibilitySupported) io.observe(document.documentElement);
  } catch {
    visibilitySupported = false;
  }
}

async function boot() {
  render();
  const loaded = await loadConfig();
  config = loaded.config;
  allowed = new Set(config.siteOrigins ?? []);
  watchVisibility();
  // A wallet created in the other tab shows up here when the person comes back.
  const look = () => {
    if (status && !status.vault && document.visibilityState === "visible")
      wallet.rpc("status").then((s) => {
        if (!s.vault || status.vault) return;
        status = s;
        event("state", publicState());
        render();
      }, () => {});
  };
  addEventListener("focus", look);
  document.addEventListener("pointerenter", look);
  document.addEventListener("visibilitychange", look);
  if (MODE === "popup" && peer) for (const o of allowed) peer.postMessage({ lathen: PROTO, v: V, event: "ready" }, o);
  // The site's hello names its origin; storage is opened afterwards (partitioning depends on it).
  for (let i = 0; i < 400 && !site; i++) await new Promise((r) => setTimeout(r, 25));
  if (!site) return render();
  const s = await openStorage();
  if (s) await startWith(s);
  else {
    if (storageState === "none") event("need-window", { reason: "storage" });
    event("state", publicState());
    render();
  }
}
boot().catch((e) => {
  error = e.message;
  render();
});
