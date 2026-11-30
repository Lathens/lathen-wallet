// The unlocked wallet: one interface for the full page (app.js) and for the panel inside a
// project site (embed.js). It renders public views and passes the user's input to the key
// worker. Everything that moves value is reviewed here and needs a press and hold; the embedding
// page decides when a hold may start (`isAllowed`: the frame must be visible and not covered).
//
//   const ui = createWalletUI({ wallet, config, store, settings, full, isAllowed, ... });
//   ui.root            the element to place (kept across renders, so a form survives an interruption)
//   ui.update(view)    new public view from the worker
//   ui.reset(view)     after an unlock: start at home, with no form contents left over
//   ui.clear()         locked: nothing typed or revealed stays in the page
import { el, icon, busy, shortId, money, parseUnits, formatUnits, groupThousands, copyText, secretInput, field, holdButton } from "./ui.js";

const NATIVE = "XLH", HOLD_MS = 1000, ARM_MS = 600, REVEAL_MS = 60000;
const PHASE = { preparing: "Preparing", proving: "Proving", submitting: "Sending", submitted: "Confirming", included: "Confirmed", failed: "Failed", abandoned: "Cancelled" };
const ACTION = { pay: "Sent", split: "Split", merge: "Combined notes", issue: "New asset", "exchange-accept": "Exchange", exchange: "Exchange", launch: "Launch", "pool-buy": "Bought", "pool-sell": "Sold" };
const OP_ICON = { pay: "send", "pool-buy": "swap", "pool-sell": "swap", launch: "launch", exchange: "swap", "exchange-accept": "swap" };
const MAX_RECIPIENTS = 10;
const PENDING = ["preparing", "proving", "submitting", "submitted"];
const NAV = [["home", "Wallet", "home"], ["trade", "Swap", "swap"], ["activity", "Activity", "activity"], ["settings", "Settings", "settings"]];
const REQUEST = "lathen-payment-request-v5.";

export function createWalletUI({ wallet, config, store, settings = {}, full = true, isAllowed = () => true, onForget = () => {}, extraSettings = () => [], desktop = null, onGo = null, releaseHash = () => "" }) {
  let asking = null, view = null, tab = "home", pools = null, online = true, shownKey = "", poolTimer = null, quoteTimer = null, draft = null, revealTimer = null, toastTimer = null;
  const toast = el("div", { class: "toast-box", "aria-live": "polite" }),
    body = el("div", { class: "w-body" }),
    nav = el("nav", { class: "w-nav", "aria-label": "Wallet sections" }),
    root = el("div", { class: "wallet" + (full ? " full" : "") }, toast, body, nav);

  // ---- helpers ----------------------------------------------------------------------------
  function say(text, kind = "info") {
    clearTimeout(toastTimer);
    toast.replaceChildren(text ? el("p", { class: "notice toast " + kind, role: kind === "error" ? "alert" : "status" }, el("span", { text }), kind === "busy" ? null : el("button", { type: "button", class: "icon-btn", "aria-label": "Dismiss", onclick: () => toast.replaceChildren() }, icon("close"))) : "");
    if (text && kind !== "busy") toastTimer = setTimeout(() => toast.replaceChildren(), kind === "error" ? 12000 : 5000);
  }
  /** Runs `fn`; returns its result, or null after showing the error. */
  async function act(fn, done) {
    try {
      const r = await fn();
      say(done ?? "", "ok");
      return r;
    } catch (e) {
      say(e.message, "error");
      return null;
    }
  }
  const native = () => view.native;
  const poolOf = (asset) => (pools ?? []).find((p) => p.tokenDigest === asset);
  /** Ticker and decimals of an asset: the chain's own coin, what is held, then pools. */
  function meta(asset) {
    if (asset === native()) return { ticker: NATIVE, decimals: 8, name: "Lathen" };
    const held = view.balances.find((b) => b.asset === asset),
      label = view.labels?.[asset],
      pool = poolOf(asset);
    return { ticker: held?.ticker ?? label?.ticker ?? pool?.ticker ?? shortId(asset), decimals: (held?.ticker ? held.decimals : null) ?? label?.decimals ?? pool?.decimals ?? 0, name: pool?.name ?? null };
  }
  const available = (asset) => BigInt(view.balances.find((b) => b.asset === asset)?.available ?? "0");
  /** Spot value in XLH base units, or null where no pool prices the asset. */
  function worth(asset, amount) {
    if (asset === native()) return BigInt(amount);
    const p = poolOf(asset);
    try {
      if (!p || p.quoteAsset !== native() || BigInt(p.tokenReserve) === 0n) return null;
      return (BigInt(amount) * (BigInt(p.quoteReserve) + BigInt(p.virtualQuote))) / BigInt(p.tokenReserve);
    } catch {
      return null;
    }
  }
  /** Rounds a base-unit amount down for display where the full figure does not fit. */
  function brief(units, decimals, places = 4) {
    const [i, f = ""] = formatUnits(units, decimals).split("."),
      cut = f.slice(0, places).replace(/0+$/, "");
    return i === "0" && !cut && BigInt(units) > 0n ? "<0." + "0".repeat(places - 1) + "1" : groupThousands(cut ? `${i}.${cut}` : i);
  }
  const synced = () => view.status === "Ready";
  const hidden = () => settings.hideBalances === true;
  const mask = (text) => (hidden() ? "••••" : text);
  function avatar(asset, ticker) {
    const own = asset === native(),
      node = el("span", { class: "avatar" + (own ? " native" : ""), "aria-hidden": "true", text: own ? "" : String(ticker).slice(0, 2).toUpperCase() });
    if (!own) node.style.setProperty("--hue", String(parseInt(asset.slice(0, 4), 16) % 360));
    return node;
  }
  const btn = (text, onclick, { primary, id, small, ghost, ic } = {}) => el("button", { type: "button", id, class: ["btn", primary && "primary", small && "small", ghost && "ghost"].filter(Boolean).join(" "), onclick }, ic ? icon(ic) : null, el("span", { text }));
  const row = (...c) => el("div", { class: "row" }, ...c);
  const card = (...c) => el("section", { class: "card" }, ...c);
  const muted = (text, cls = "") => el("p", { class: ("muted small " + cls).trim(), text });
  const kv = (...pairs) => el("dl", { class: "kv" }, pairs.filter(Boolean).flatMap(([k, v, id]) => [el("dt", { text: k }), el("dd", { id, text: v })]));
  const copyBtn = (text, get, opts) => btn(text, (e) => copyText(get(), e.currentTarget.lastElementChild), { ic: "copy", ...opts });
  function screen(title, back, ...content) {
    return el("div", { class: "stack" }, el("div", { class: "screen-head" }, back ? el("button", { type: "button", class: "icon-btn", "aria-label": "Back", onclick: () => go(back) }, icon("back")) : null, el("h1", { text: title })), ...content);
  }
  /** The wallet's own spending rule: asks for the password when this amount (XLH base units; null: unknown) calls for it. */
  async function authorize(units, id) {
    const rule = settings.sendPassword ?? "off";
    if (rule === "off" || ["fg-go", "ex-complete"].includes(id)) return true;
    if (rule === "above" && units !== null && BigInt(units) < parseUnits(settings.sendPasswordAbove ?? "100", 8)) return true;
    return askPassword("Confirm with your password");
  }
  /** Password dialog; resolves true once the wallet password was entered. */
  function askPassword(title) {
    return new Promise((resolve) => {
      const pw = secretInput({ id: "ask-password", autocomplete: "current-password" }), note = el("p", { class: "error small", role: "alert" });
      const finish = (ok) => {
        pw.value = "";
        box.close();
        box.remove();
        asking = null;
        resolve(ok);
      };
      const ok = btn("Confirm", () => busy(ok, "Checking…", async () => {
        try {
          await wallet.rpc("checkPassword", { password: pw.value });
          finish(true);
        } catch (e) {
          note.textContent = e.message;
          pw.value = "";
          pw.focus();
        }
      }), { primary: true, id: "ask-ok" });
      const box = el("dialog", { class: "ask", "aria-label": title }, el("h2", { text: title }), field("Wallet password", pw), note, row(btn("Cancel", () => finish(false)), ok));
      box.addEventListener("cancel", (e) => {
        e.preventDefault();
        finish(false);
      });
      pw.addEventListener("keydown", (e) => e.key === "Enter" && ok.click());
      document.body.append(box);
      asking = () => finish(false);
      box.showModal();
      pw.focus();
    });
  }
  /** Press and hold; armed a moment after it appears, so a click meant for something else never confirms. */
  function confirmHold(text, id, run) {
    const shownAt = performance.now();
    const b = holdButton(text, HOLD_MS, async () => {
      if (b.disabled) return;
      b.disabled = true;
      try {
        if (!(await authorize(b.dataset.units ?? null, id))) return;
        await run();
      } finally {
        b.disabled = false;
      }
    }, { isAllowed: () => document.visibilityState === "visible" && performance.now() - shownAt > ARM_MS && isAllowed() });
    b.id = id;
    b.classList.add("wide");
    return b;
  }
  const shortAddress = (a) => (a && a.length > 24 ? a.slice(0, 10) + "…" + a.slice(-6) : shortId(a));
  const accountName = (index = view.account) => view.accounts.find((a) => a.index === index)?.name ?? "";
  const accountWorth = (a) => a.balances.reduce((sum, b) => sum + (worth(b.asset, b.amount) ?? 0n), 0n);
  async function switchTo(index, then = tab) {
    const v = await act(() => wallet.call("setAccount", { index }));
    if (!v) return;
    view = v;
    go(then);
  }
  /** Chooses which of the wallet's own addresses this screen works with. */
  function accountSelect(id, label, before = () => {}) {
    if (view.accounts.length < 2) return null;
    const s = el("select", { id }, view.accounts.map((a) => el("option", { value: a.index, selected: a.index === view.account, text: `${a.name} · ${mask(brief(accountWorth(a), 8))} ${NATIVE}` })));
    s.addEventListener("change", () => {
      before();
      switchTo(Number(s.value));
    });
    return field(label, s);
  }
  const spend = (button, units) => {
    if (units !== null && units !== undefined) button.dataset.units = String(units);
    return button;
  };
  const heldAssets = () => view.balances.filter((b) => BigInt(b.available) > 0n).map((b) => b.asset);
  const assetSelect = (id, list) => el("select", { id, "aria-label": "Asset" }, list.map((a) => el("option", { value: a, text: meta(a).ticker })));
  const amountBox = (label, input, side, foot) => el("div", { class: "amount-box" }, el("label", { for: input.id, class: "muted small", text: label }), el("div", { class: "amount-line" }, input, side), foot ?? null);
  function balanceFoot(input, asset) {
    const a = asset();
    if (!a) return [];
    const set = (pct) => {
      input.value = formatUnits((available(a) * BigInt(pct)) / 100n, meta(a).decimals);
      input.dispatchEvent(new Event("input", { bubbles: true }));
    };
    return [el("span", { class: "muted small", text: `Available ${mask(brief(available(a), meta(a).decimals))}` }),
      el("div", { class: "chips" }, [[25, "25%"], [50, "50%"], [100, "Max"]].map(([p, t]) => el("button", { type: "button", class: "chip", text: t, onclick: () => set(p) })))];
  }
  const when = (ms) => (ms ? new Date(Number(ms)).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "");
  function download(text, name) {
    const a = el("a", { href: URL.createObjectURL(new Blob([text + "\n"], { type: "text/plain" })), download: name });
    a.click();
    URL.revokeObjectURL(a.href);
  }

  // ---- home -------------------------------------------------------------------------------
  function home() {
    const items = activityItems(),
      sum = view.balances.reduce((t, b) => t + (worth(b.asset, b.amount) ?? 0n), 0n),
      [whole, frac] = brief(sum, 8, 4).split(".");
    const quick = (text, ic, to) => el("button", { type: "button", class: "quick", "data-tab": to, id: "q-" + to, onclick: () => go(to) }, el("span", { class: "quick-ic" }, icon(ic)), el("span", { text }));
    const left = el("div", { class: "stack" },
      el("section", { class: "balance-card", "aria-label": "Total balance" },
        el("div", { class: "bc-top" }, el("button", { type: "button", class: "acct-chip", id: "accounts", "aria-label": `Address: ${accountName()}. Switch or add addresses`, onclick: () => go("addresses") }, el("span", { text: accountName() }), icon("down")),
          el("button", { type: "button", class: "icon-btn", id: "hide-balances", "aria-pressed": String(hidden()), "aria-label": hidden() ? "Show balances" : "Hide balances", onclick: () => {
            settings.hideBalances = !hidden();
            store.put("settings", settings).catch(() => {});
            render();
          } }, icon(hidden() ? "eyeOff" : "eye"))),
        el("p", { class: "bc-total", id: "total" }, hidden() ? "••••••" : [el("span", { text: whole }), frac ? el("span", { class: "bc-frac", text: "." + frac }) : null, el("span", { class: "bc-unit", text: NATIVE })]),
        el("div", { class: "bc-foot" },
          el("button", { type: "button", class: "id-chip", id: "copy-card", title: "Copy your address", onclick: async (e) => {
            const label = e.currentTarget.lastElementChild;
            if (view.address) {
              copyText(view.address, label);
              return void (await act(() => wallet.call("publishAddress")));
            }
            const r = await act(() => wallet.call("receivingCard"));
            if (r) copyText(r.text, label);
          } }, icon("copy"), el("span", { text: view.address ? shortAddress(view.address) : shortId(view.walletId) })),
          el("button", { type: "button", class: "sync " + (!online ? "off" : synced() ? "ok" : "busy"), id: "height", title: "Refresh now", onclick: () => act(() => wallet.call("sync")) }, el("i", { "aria-hidden": "true" }), el("span", { text: online ? (synced() ? `Block ${groupThousands(view.height)}` : "Syncing") : "Reconnecting" })))),
      el("div", { class: "quicks" }, quick("Send", "send", "pay"), quick("Receive", "receive", "receive"), quick("Swap", "swap", "trade"), quick("More", "more", "more")),
      card(el("h2", { text: "Assets" }), view.balances.length
        ? el("ul", { class: "balances", id: "balances" }, view.balances.map((b) => {
          const m = meta(b.asset), v = b.asset === native() ? null : worth(b.asset, b.amount);
          return el("li", { class: "bal", "data-asset": b.asset, "data-ticker": b.ticker ?? "" }, avatar(b.asset, m.ticker),
            el("span", { class: "op-main" }, el("span", { class: "tk", text: m.ticker }), el("span", { class: "muted small", text: BigInt(b.reserved) > 0n ? `${mask(brief(b.reserved, m.decimals))} in progress` : m.name ?? "Token" })),
            el("span", { class: "op-end" }, el("span", { class: "amt", text: mask(money(b.available, m.decimals)) }), v !== null ? el("span", { class: "muted small", text: `${mask(brief(v, 8))} ${NATIVE}` }) : null));
        }))
        : el("div", { class: "empty", id: "balances" }, el("p", { text: "No assets yet" }), muted("Share your address to get paid."), btn("Receive", () => go("receive"), { primary: true, small: true, ic: "receive" }))));
    return el("div", { class: "home" }, left,
      card(el("div", { class: "card-head" }, el("h2", { text: "Activity" }), items.length > 5 ? el("button", { type: "button", class: "link", text: "See all", onclick: () => go("activity") }) : null), activityList(items.slice(0, 5))));
  }
  function activityItems() {
    return [...view.operations.map((o) => ({ op: o, at: Number(o.createdAt ?? 0) })), ...(view.received ?? []).map((r) => ({ in: r, at: Number(r.time ?? 0) }))].sort((a, b) => b.at - a.at);
  }
  function activityList(items) {
    if (!items.length) return muted("Payments, swaps and launches show up here.");
    return el("ul", { class: "ops", id: "activity" }, items.map((i) => (i.in ? receivedRow(i.in) : opRow(i.op))));
  }
  function receivedRow(r) {
    const m = meta(r.asset);
    return el("li", { class: "op", "data-state": "received", "data-action": "receive" }, el("span", { class: "op-ic in" }, icon("receive")),
      el("span", { class: "op-main" }, el("span", { class: "op-name", text: r.genesis ? "Initial allocation" : "Received" }), el("span", { class: "muted small", text: when(r.time) || `Block ${groupThousands(r.height)}` })),
      el("span", { class: "op-end" }, el("span", { class: "op-amt", text: `+${mask(brief(r.amount, m.decimals))} ${m.ticker}` })));
  }
  function opRow(o) {
    const detail = [when(o.createdAt), o.proofMs != null && o.provedReal ? `proof ${o.proofMs} ms` : ""].filter(Boolean).join(" · ");
    return el("li", { class: "op", "data-state": o.state, "data-action": o.action }, el("span", { class: "op-ic" + (PENDING.includes(o.state) ? " busy" : "") }, icon(OP_ICON[o.action] ?? "activity")),
      el("span", { class: "op-main" }, el("span", { class: "op-name", text: opTitle(o) }), el("span", { class: "muted small", text: detail }), o.reason ? el("span", { class: "muted small", text: o.reason }) : null),
      el("span", { class: "op-end" }, el("span", { class: "op-state", text: PHASE[o.state] ?? o.state })));
  }
  function opTitle(o) {
    if (o.action === "pay") return hidden() || !o.summary ? ACTION.pay : o.summary.replace(/^Pay /, "Sent ");
    if (o.action === "pool-buy" || o.action === "pool-sell") return `${ACTION[o.action]} ${String(o.summary ?? "").replace(/^Pool (order|sale) ?/, "")}`.trim();
    return o.summary || ACTION[o.action] || o.action;
  }
  const activity = () => screen("Activity", null, card(activityList(activityItems())));

  // ---- receive ----------------------------------------------------------------------------
  function receive() {
    const cardText = el("textarea", { id: "receive-card", readonly: true, rows: "4", spellcheck: "false", "aria-label": "Full receiving card" });
    wallet.call("receivingCard").then((r) => (cardText.value = r.text), (e) => say(e.message, "error"));
    const amount = el("input", { id: "req-amount", inputmode: "decimal", autocomplete: "off", placeholder: "0" }),
      out = el("p", { id: "req-text", class: "address" }),
      outBox = el("div", { class: "stack", hidden: true }, out, copyBtn("Copy request", () => out.textContent, { small: true })),
      asset = assetSelect("req-asset", [...new Set([native(), ...view.balances.map((b) => b.asset)])]),
      full = el("div", { class: "stack" }, cardText, row(copyBtn("Copy card", () => cardText.value, { primary: !view.address }), btn("Save as file", () => download(cardText.value, `lathen-card-${view.walletId}.txt`))));
    let main;
    if (view.address) {
      const state = el("p", { class: "muted small", id: "address-state", text: "Getting this address ready…" }),
        copy = copyBtn("Copy address", () => view.address, { primary: true, id: "copy-address" });
      const publish = () => {
        state.textContent = "Getting this address ready…";
        wallet.call("publishAddress").then(() => (state.textContent = "Ready. Anyone with it can pay you; it shows no balance and no history."), (e) => state.replaceChildren(e.message + " ", el("button", { type: "button", class: "link", text: "Try again", onclick: publish })));
      };
      publish();
      main = card(el("h2", { text: view.accounts.length > 1 ? accountName() : "Your address" }), addressText(view.address), row(copy, btn("New address", () => go("addresses"), { id: "new-address" })), state);
    } else main = card(el("h2", { text: "Your receiving card" }), muted("Send it to anyone who wants to pay you. It shows no balance and no history."), full);
    return screen("Receive", "home", accountSelect("receive-account", "Receive to", () => {}) ?? "", main,
      view.address ? card(el("h2", { text: "Request an amount" }), amountBox("Amount", amount, asset),
        row(btn("Create request", async () => {
          const r = await act(() => wallet.call("requestLink", { asset: asset.value, amount: parseUnits(amount.value, meta(asset.value).decimals).toString() }));
          if (!r) return;
          out.textContent = r.text;
          outBox.hidden = false;
        }, { id: "req-go" })), outBox) : "",
      view.address ? el("div", { class: "card flush" }, fold("Full receiving card", muted("For wallets that do not take short addresses yet."), full)) : "");
  }
  const card_ = (...c) => card(...c);
  /** The address in groups of four, so two can be compared by eye; copying gives it without spaces. */
  function addressText(a) {
    return el("p", { class: "address", id: "address", "data-address": a }, a.match(/.{1,4}/g).map((g, i, all) => el("span", { class: i < 3 || i >= all.length - 2 ? "hi" : null, text: g })));
  }

  // ---- addresses --------------------------------------------------------------------------
  function addresses() {
    const name = el("input", { id: "acct-name", maxlength: "32", autocomplete: "off", placeholder: `Address ${view.accounts.length + 1}` }),
      sum = view.accounts.reduce((s, a) => s + accountWorth(a), 0n);
    return screen("Addresses", "home",
      el("section", { class: "card flush" }, el("ul", { class: "accts", id: "account-list" }, view.accounts.map((a) => {
        const on = a.index === view.account;
        return el("li", { "data-account": a.index, class: on ? "on" : null },
          el("button", { type: "button", class: "menu", "aria-pressed": String(on), onclick: () => switchTo(a.index, "home") },
            el("span", { class: "avatar acct", "aria-hidden": "true", text: String(a.index + 1) }),
            el("span", { class: "op-main" }, el("span", { class: "op-name", text: a.name }), el("span", { class: "muted small", text: a.address ? shortAddress(a.address) : shortId(a.walletId) })),
            el("span", { class: "op-end" }, el("span", { class: "amt", text: mask(brief(accountWorth(a), 8)) }), el("span", { class: "muted small", text: NATIVE }))),
          el("button", { type: "button", class: "icon-btn", "aria-label": `Rename ${a.name}`, title: "Rename", onclick: (e) => rename(a, e.currentTarget.closest("li")) }, icon("edit")));
      }))),
      view.accounts.length > 1 ? el("p", { class: "muted small center", text: `All addresses: ${mask(brief(sum, 8))} ${NATIVE}` }) : "",
      view.accounts.length < view.maxAccounts
        ? card(el("h2", { text: "Add an address" }), muted("Each address has its own balance and history. On the chain, nobody can tell that two belong to the same wallet. Your 24 words restore all of them."), field("Name", name), row(btn("Add address", async () => {
          const v = await act(() => wallet.call("addAccount", { name: name.value }), "Address added.");
          if (!v) return;
          view = v;
          go("receive");
        }, { primary: true, id: "acct-add" })))
        : muted(`A wallet holds up to ${view.maxAccounts} addresses.`, "center"));
  }
  function rename(a, li) {
    const input = el("input", { id: "acct-rename", maxlength: "32", value: a.name, autocomplete: "off", "aria-label": "New name" });
    const save = async () => {
      const v = await act(() => wallet.call("renameAccount", { index: a.index, name: input.value }));
      if (v) {
        view = v;
        render();
      }
    };
    input.addEventListener("keydown", (e) => e.key === "Enter" && save());
    li.replaceChildren(el("div", { class: "rename" }, input, btn("Save", save, { small: true, primary: true })));
    input.select();
  }

  // ---- send -------------------------------------------------------------------------------
  function pay() {
    const held = heldAssets(),
      from = accountSelect("pay-account", "From", () => (draft = { rows: rows.map((r) => [r.to.value, r.amount.value]) }));
    if (!held.length) return screen("Send", "home", from ?? "", card(el("div", { class: "empty" }, el("p", { text: from ? "Nothing to send from this address" : "Nothing to send yet" }), btn("Receive", () => go("receive"), { primary: true, small: true, ic: "receive" }))));
    const rows = [],
      asset = assetSelect("pay-asset", held),
      list = el("div", { class: "stack" }),
      form = el("div", { class: "stack" }),
      review = el("div", { class: "stack" }),
      more = btn("Add recipient", () => addRow().to.focus(), { small: true, ghost: true, id: "pay-add" });
    const own = view.accounts.filter((a) => a.index !== view.account && a.address);
    function addRow(toText = "", amountText = "") {
      const n = rows.length,
        to = el("textarea", { id: n ? `pay-to-${n}` : "pay-to", rows: "2", spellcheck: "false", autocomplete: "off", placeholder: "Address, contact or payment request", value: toText }),
        amount = el("input", { id: n ? `pay-amount-${n}` : "pay-amount", inputmode: "decimal", autocomplete: "off", placeholder: "0", value: amountText }),
        foot = el("div", { class: "amount-foot" }),
        box = amountBox("Amount", amount, n ? el("span", { class: "tag plain" }) : asset, foot),
        head = el("div", { class: "card-head" }),
        picks = el("div", { class: "chips" }, [...own.map((a) => [a.name, a.address]), ...view.contacts.slice(0, 8).map((c) => [c, c])].map(([label, value]) => el("button", { type: "button", class: "chip", text: label, onclick: () => {
          to.value = value;
          to.dispatchEvent(new Event("input"));
        } }))),
        node = card(head, field("To", to), picks.childElementCount ? picks : "", box),
        r = { to, amount, box, foot, node, head };
      to.addEventListener("input", async () => {
        const text = to.value.trim();
        box.hidden = text.startsWith(REQUEST);
        if (!/^xlh:/i.test(text)) return;
        // A request link carries its amount: fill it in, to be reviewed like anything typed.
        const q = await wallet.call("readRequestLink", { text }).catch(() => null);
        if (!q || to.value.trim() !== text) return;
        const a = q.asset ?? native();
        if (!held.includes(a)) return say(`This request asks for ${meta(a).ticker}, which this address does not hold.`, "error");
        asset.value = a;
        amount.value = q.amount ?? formatUnits(q.units, meta(a).decimals);
        paint();
      });
      amount.addEventListener("keydown", (e) => e.key === "Enter" && next());
      rows.push(r);
      list.append(node);
      paint();
      return r;
    }
    function paint() {
      rows.forEach((r, i) => {
        r.head.replaceChildren(...(rows.length > 1 ? [el("h2", { text: `Recipient ${i + 1}` }), i ? el("button", { type: "button", class: "link", text: "Remove", onclick: () => {
          rows.splice(rows.indexOf(r), 1);
          r.node.remove();
          paint();
        } }) : el("span")] : []));
        const side = r.box.querySelector(".tag.plain");
        if (side) side.textContent = meta(asset.value).ticker;
        r.foot.replaceChildren(...(rows.length === 1 ? balanceFoot(r.amount, () => asset.value) : i ? [] : [el("span", { class: "muted small", text: `Available ${mask(brief(available(asset.value), meta(asset.value).decimals))}` })]));
      });
      more.hidden = rows.length >= MAX_RECIPIENTS || rows[0].box.hidden;
    }
    asset.addEventListener("input", paint);
    const next = () => act(async () => {
      const a0 = asset.value, parts = [];
      for (const [i, r] of rows.entries()) {
        const where = rows.length > 1 ? `Recipient ${i + 1}: ` : "";
        try {
          const text = r.to.value.trim(), payee = await wallet.call("inspectPayee", { text });
          if (payee.kind === "request" && rows.length > 1) throw Error("pay this kind of request on its own");
          const a = payee.kind === "request" ? payee.asset : a0,
            units = payee.kind === "request" ? BigInt(payee.amount) : parseUnits(r.amount.value, meta(a).decimals);
          parts.push({ payee, a, units, text });
        } catch (e) {
          throw Error(where + e.message);
        }
      }
      const a = parts[0].a, m = meta(a), sum = parts.reduce((s, p) => s + p.units, 0n), one = parts.length === 1 ? parts[0].payee : null;
      if (sum > available(a)) throw Error(`Not enough ${m.ticker}: ${money(available(a), m.decimals)} available`);
      const who = (p) => p.name ?? (p.address ? shortAddress(p.address) : shortId(p.owner));
      const keepNote = (r) => r?.id && noteInput?.value.trim() && wallet.call("setNote", { id: r.id, text: noteInput.value.trim() }).catch(() => {});
      const send = async () => {
        say(parts.length > 1 ? `Sending 1 of ${parts.length}…` : "Proving and sending…", "busy");
        if (parts.length > 1) {
          const r = await act(() => wallet.call("payMany", { asset: a, payments: parts.map((p) => ({ to: p.payee.card, amount: p.units.toString(), reference: p.payee.reference })) }));
          if (!r) return;
          if (body.contains(form)) go("home");
          return say(r.error ? `${r.sent} of ${r.total} sent. The next one stopped: ${r.error}` : `All ${r.total} payments sent.`, r.error ? "error" : "ok");
        }
        const r = await act(() => wallet.call("pay", one.kind === "request" ? { request: parts[0].text } : { to: one.card, asset: a, amount: sum.toString(), ...(one.reference ? { reference: one.reference } : {}) }));
        if (!r) return;
        keepNote(r);
        if (body.contains(form)) go("home");
        say(r.state === "included" ? "Payment confirmed." : "Payment sent. It confirms in the next blocks.", "ok");
      };
      form.hidden = true;
      review.replaceChildren(card(muted("You are sending", "center"), el("p", { class: "review-amt", id: "review-amount", text: money(sum.toString(), m.decimals, m.ticker) }),
        one ? kv(view.accounts.length > 1 ? ["From", accountName()] : null, ["To", who(one)], one.name && one.address ? ["Address", shortAddress(one.address)] : null, one.reference ? ["Reference", one.reference] : null, one.kind === "request" ? ["Request", `valid for ${one.blocksLeft} blocks`] : null, ["Amount visible to", one.own ? "only you" : "the recipient only"])
          : [kv(view.accounts.length > 1 ? ["From", accountName()] : null, ["Recipients", String(parts.length)]), el("ul", { class: "lines", id: "review-list" }, parts.map((p) => el("li", null, el("span", { text: who(p.payee) }), el("span", { class: "amt", text: money(p.units.toString(), m.decimals, m.ticker) })))), muted("Sent one after another. Each recipient sees only their own amount.")],
        one?.self ? el("p", { class: "notice warn", text: "This is the address you are sending from." }) : "",
        spend(confirmHold(parts.length > 1 ? `Hold to send ${parts.length} payments` : "Hold to send", "pay-confirm", send), worth(a, sum)),
        btn("Edit", () => {
          review.replaceChildren();
          form.hidden = false;
        }, { ghost: true })));
    });
    for (const [a, b] of draft?.rows ?? [["", ""]]) addRow(a, b);
    draft = null;
    const noteInput = desktop ? el("input", { id: "pay-note", maxlength: "500", autocomplete: "off", placeholder: "Optional" }) : null;
    form.append(list, row(more), noteInput ? card(field("Private note", noteInput, "Kept in this wallet only.")) : "", row(btn("Review", next, { primary: true, id: "pay-go" })));
    return screen("Send", "home", from ?? "", form, review);
  }

  /** Token chooser: search what the node lists, or paste a contract address. Nothing is preselected. */
  function pickToken() {
    return new Promise((resolve) => {
      const search = el("input", { id: "token-search", placeholder: "Search, or paste a contract address", autocomplete: "off", spellcheck: "false" }), list = el("div", { class: "token-list", id: "token-list" });
      let turn = 0;
      const finish = (t) => {
        turn++;
        asking = null;
        box.close();
        box.remove();
        resolve(t);
      };
      const held = (p) => available(p.tokenDigest);
      const count = (ticker) => (pools ?? []).filter((p) => p.ticker.toUpperCase() === ticker.toUpperCase()).length;
      const item = (p) => el("button", { type: "button", class: "menu token", "data-token": p.tokenAsset, onclick: () => finish(p) }, avatar(p.tokenDigest, p.ticker),
        el("span", { class: "op-main" }, el("span", { class: "op-name" }, p.ticker, el("span", { class: "muted tname", text: p.name })), el("span", { class: "muted small mono", text: shortId(p.tokenAsset) }), count(p.ticker) > 1 ? el("span", { class: "small same", text: "Another token has this ticker. Check the contract." }) : null),
        el("span", { class: "op-end" }, held(p) > 0n ? el("span", { class: "amt", text: mask(brief(held(p), p.decimals)) }) : null));
      const note = (t) => list.replaceChildren(el("p", { class: "muted small pad", text: t }));
      async function draw() {
        const n = ++turn, q = search.value.trim().toLowerCase().replace(/^0x/, "");
        if (/^[0-9a-f]{64}$/.test(q)) {
          note("Looking up the contract…");
          try {
            const t = await wallet.call("findToken", { id: q });
            if (n === turn) t ? list.replaceChildren(item(t)) : note("No token with this contract address.");
          } catch (e) {
            if (n === turn) note(e.message);
          }
          return;
        }
        if (pools === null) return note("Loading tokens…");
        const hits = pools.filter((p) => p.tokenDigest && p.quoteAsset === native() && (!q || [p.ticker, p.name, p.tokenAsset].some((v) => String(v).toLowerCase().includes(q))))
          .sort((a, b) => (held(b) > 0n) - (held(a) > 0n) || (BigInt(b.quoteReserve) > BigInt(a.quoteReserve) ? 1 : -1));
        if (!hits.length) return note(q ? "No token matches. Paste its contract address to look it up." : "No tokens yet.");
        list.replaceChildren(...hits.slice(0, 100).map(item));
      }
      const box = el("dialog", { class: "ask tokens", "aria-label": "Select a token" }, el("div", { class: "card-head" }, el("h2", { text: "Select a token" }), el("button", { type: "button", class: "icon-btn", "aria-label": "Close", onclick: () => finish(null) }, icon("close"))), search, list);
      box.addEventListener("cancel", (e) => {
        e.preventDefault();
        finish(null);
      });
      box.addEventListener("click", (e) => e.target === box && finish(null));
      search.addEventListener("input", draw);
      search.addEventListener("keydown", (e) => {
        const only = list.querySelectorAll(".token");
        if (e.key === "Enter" && only.length === 1) only[0].click();
      });
      document.body.append(box);
      asking = () => finish(null);
      box.showModal();
      search.focus();
      draw();
      loadPools().then(() => box.isConnected && (pools === null ? note("Tokens could not be loaded. Paste a contract address, or try again.") : !/^[0-9a-f]{64}$/.test(search.value.trim()) && draw()));
    });
  }

  // ---- swap -------------------------------------------------------------------------------
  function trade() {
    clearTimeout(quoteTimer);
    let buy = true, current = null, turn = 0, slipBps = settings.slippageBps ?? 50, token = null;
    const pick = el("button", { type: "button", class: "token-pick", id: "trade-token", onclick: async () => {
        const t = await pickToken();
        if (t && body.contains(amount)) choose(t);
      } }),
      contract = el("div", { class: "contract", id: "trade-contract" }),
      amount = el("input", { id: "trade-amount", inputmode: "decimal", autocomplete: "off", placeholder: "0" }),
      out = el("output", { id: "trade-out", class: "amount-out", text: "0" }),
      payFoot = el("div", { class: "amount-foot" }),
      paySide = el("span", { class: "side" }), outSide = el("span", { class: "side" }),
      quote = el("div", { id: "trade-quote", class: "quote", "aria-live": "polite" }),
      slips = el("div", { class: "chips", role: "group", "aria-label": "Slippage tolerance" }),
      custom = el("input", { id: "trade-slippage", inputmode: "decimal", "aria-label": "Slippage in percent", value: String(slipBps / 100) });
    const selected = () => token,
      inputAsset = () => (buy ? native() : selected()?.tokenDigest),
      nativeTag = () => el("span", { class: "tag" }, avatar(native()), el("span", { text: NATIVE }));
    function setSlip(bps) {
      slipBps = settings.slippageBps = bps;
      store.put("settings", settings).catch(() => {});
      custom.value = String(bps / 100);
      for (const c of slips.querySelectorAll(".chip")) c.setAttribute("aria-pressed", String(Number(c.dataset.bps) === bps));
      requote();
    }
    slips.append(...[50, 100, 300].map((b) => el("button", { type: "button", class: "chip", "data-bps": b, "aria-pressed": String(b === slipBps), text: `${b / 100}%`, onclick: () => setSlip(b) })), el("span", { class: "chip-input" }, custom, el("span", { text: "%" })));
    custom.addEventListener("change", () => {
      const bps = Math.round(Number(custom.value) * 100);
      if (bps >= 1 && bps <= 2000) return setSlip(bps);
      custom.value = String(slipBps / 100);
      say("Use a tolerance between 0.01% and 20%.", "error");
    });
    function layout() {
      paySide.replaceChildren(buy ? nativeTag() : pick);
      outSide.replaceChildren(buy ? pick : nativeTag());
      payFoot.replaceChildren(...balanceFoot(amount, inputAsset));
    }
    function choose(t) {
      token = t;
      pick.classList.toggle("empty", !t);
      pick.replaceChildren(...(t ? [avatar(t.tokenDigest, t.ticker), el("span", { text: t.ticker })] : [el("span", { text: "Select token" })]), icon("down"));
      contract.replaceChildren(...(t ? [el("span", { class: "muted small", text: `${t.name} · contract` }), el("button", { type: "button", class: "mono-btn", title: t.tokenAsset, onclick: (e) => copyText(t.tokenAsset, e.currentTarget.firstElementChild) }, el("span", { text: shortId(t.tokenAsset) }), icon("copy"))] : []));
      amount.disabled = !t;
      amount.placeholder = t ? "0" : "Select a token first";
      layout();
      requote();
    }
    function requote() {
      clearTimeout(quoteTimer);
      current = null;
      const n = ++turn;
      out.textContent = "0";
      quote.replaceChildren();
      if (!selected() || !amount.value.trim()) return;
      quoteTimer = setTimeout(async () => {
        try {
          const q = await wallet.call("quote", { poolId: token.poolId, side: buy ? "buy" : "sell", amountIn: parseUnits(amount.value, buy ? 8 : Number(selected().decimals)).toString(), slippageBps: slipBps });
          if (n !== turn || !view || !body.contains(amount)) return;
          current = q;
          const inT = buy ? NATIVE : q.ticker, outT = buy ? q.ticker : NATIVE, impact = (q.priceImpactBps / 100).toFixed(2) + "%";
          out.textContent = brief(q.amountOut, q.outputDecimals, 6);
          quote.replaceChildren(
            kv(["You pay", money(q.amountIn, q.inputDecimals, inT)], ["You receive", money(q.amountOut, q.outputDecimals, outT), "q-out"], ["At least", money(q.minOut, q.outputDecimals, outT), "q-min"], ["Price impact", impact]),
            q.priceImpactBps >= 500 ? el("p", { class: "notice warn", text: `This swap moves the price by ${impact}. A smaller amount gets a better rate.` }) : "",
            BigInt(q.amountIn) > available(inputAsset()) ? el("p", { class: "notice error", text: `Not enough ${inT}.` }) : spend(confirmHold("Hold to swap", "trade-go", async () => {
              if (current !== q) return say("The quote changed. Check it again.", "error");
              say("Proving and sending…", "busy");
              // The minimum shown above is the minimum signed, whatever the pool does meanwhile.
              const r = await act(() => wallet.call("poolTrade", { poolId: q.poolId, side: q.side, amountIn: q.amountIn, slippageBps: q.slippageBps, minOut: q.minOut }));
              if (!r) return;
              if (body.contains(amount)) go("home");
              say("Swap sent. It confirms in the next blocks.", "ok");
            }), worth(inputAsset(), q.amountIn)),
            muted(q.publishes));
        } catch (e) {
          if (n === turn) quote.replaceChildren(el("p", { class: "notice error", text: e.message }));
        }
      }, 250);
    }
    loadPools();
    amount.addEventListener("input", requote);
    choose(null);
    return screen("Swap", null, accountSelect("trade-account", "Swap from") ?? "", card(
      amountBox("You pay", amount, paySide, payFoot),
      el("button", { type: "button", class: "flip", id: "trade-side", "aria-label": "Switch direction", onclick: () => {
        buy = !buy;
        amount.value = "";
        layout();
        requote();
      } }, icon("swap")),
      el("div", { class: "amount-box" }, el("span", { class: "muted small", text: "You receive" }), el("div", { class: "amount-line" }, out, outSide)), contract,
      el("div", { class: "slip" }, el("span", { class: "muted small", text: "Slippage" }), slips), quote));
  }

  // ---- more: contacts, exchange, launch -----------------------------------------------------
  function more() {
    const item = (to, ic, name, text) => el("button", { type: "button", class: "menu", "data-tab": to, onclick: () => go(to) }, el("span", { class: "op-ic" }, icon(ic)), el("span", { class: "op-main" }, el("span", { class: "op-name", text: name }), el("span", { class: "muted small", text })), icon("next"));
    return screen("More", "home", el("div", { class: "card flush" }, item("addresses", "home", "Addresses", "Switch, add and rename"), item("contacts", "contacts", "Contacts", "People you pay"), item("exchange", "swap", "Direct exchange", "Trade with one person"), item("launch", "launch", "Launch a token", "Create a token with its own pool")));
  }
  function contacts() {
    const alias = el("input", { id: "c-name", maxlength: "64", autocomplete: "off" }), text = el("textarea", { id: "c-card", rows: "2", spellcheck: "false", placeholder: "xlh1…" });
    return screen("Contacts", "more",
      card(view.contacts.length
        ? el("ul", { class: "lines", id: "contacts" }, view.contacts.map((c) => el("li", null, el("span", { text: c }), btn("Remove", async () => {
          if (await act(() => wallet.call("removeContact", { alias: c }), "Contact removed.")) await reload("contacts");
        }, { small: true, ghost: true }))))
        : muted("Save an address once and pay it by name.")),
      card(el("h2", { text: "Add a contact" }), field("Name", alias), field("Address or receiving card", text), row(btn("Save contact", async () => {
        if (await act(() => wallet.call("importContact", { alias: alias.value, card: text.value }), "Contact saved.")) await reload("contacts");
      }, { primary: true, id: "c-save" }))));
  }
  function exchange() {
    const kind = el("select", { id: "ex-kind" }, el("option", { value: "private", text: "Private: assets and amounts hidden" }), el("option", { value: "public", text: "Public: assets and amounts published" })),
      give = assetSelect("ex-give", heldAssets()),
      giveAmt = el("input", { id: "ex-give-amount", inputmode: "decimal", autocomplete: "off" }),
      known = el("datalist", { id: "ex-known" }, [...new Set([native(), ...(pools ?? []).map((p) => p.tokenDigest).filter(Boolean)])].map((a) => el("option", { value: a, label: meta(a).ticker }))),
      take = el("input", { id: "ex-take", placeholder: "Asset id", spellcheck: "false", list: "ex-known", autocomplete: "off" }),
      takeAmt = el("input", { id: "ex-take-amount", inputmode: "decimal", autocomplete: "off" }),
      out = el("textarea", { id: "ex-out", readonly: true, rows: "3", "aria-label": "Message to send" }),
      outBox = el("div", { hidden: true }, card(el("h2", { text: "Send this message" }), out, row(copyBtn("Copy", () => out.value, { small: true })))),
      paste = el("textarea", { id: "ex-in", rows: "3", spellcheck: "false" }),
      review = el("div", { id: "ex-review" });
    const show = (text) => {
      out.value = text;
      outBox.hidden = false;
    };
    const line = (x) => money(x.amount, meta(x.asset).decimals, meta(x.asset).ticker);
    return screen("Direct exchange", "more", outBox,
      card(el("h2", { text: "Make an offer" }), field("Kind", kind), field("You give", give), field("Amount you give", giveAmt), field("You receive", take), known, field("Amount you receive", takeAmt),
        confirmHold("Hold to create offer", "ex-go", async () => {
          const r = await act(() => {
            const want = take.value.trim();
            if (!/^[0-9a-f]{64}$/.test(want)) throw Error("Choose what you receive: an asset id of 64 characters");
            return wallet.call("createOffer", { kind: kind.value, giveAsset: give.value, giveAmount: parseUnits(giveAmt.value, meta(give.value).decimals).toString(), takeAsset: want, takeAmount: parseUnits(takeAmt.value, meta(want).decimals).toString() });
          }, "Offer ready. Send it to the other person.");
          if (r) show(r.message);
        })),
      card(el("h2", { text: "Answer a message" }), field("Paste an offer or a reply", paste), review, row(btn("Read it", async () => {
        const text = paste.value.trim();
        let r;
        try {
          r = await wallet.call("inspectOffer", { text });
        } catch {
          // Not an offer: a reply completes this wallet's own offer, which checks the reply against it.
          review.replaceChildren(muted("A reply completes your offer. The wallet checks it against what you offered."), confirmHold("Hold to complete", "ex-complete", () => act(() => wallet.call("completeExchange", { text }), "Exchange sent.")));
          return;
        }
        review.replaceChildren(kv(["You give", line(r.give)], ["You receive", line(r.take)], ["Expires in", `${r.blocksLeft} blocks`]), muted(r.publishes), confirmHold("Hold to accept", "ex-accept", async () => {
          const a = await act(() => wallet.call("acceptOffer", { text, expect: { give: r.give, take: r.take } }), "Accepted. Send the reply back.");
          if (a) show(a.message);
        }));
      }))),
      view.exchanges.length ? card(el("h2", { text: "Your exchanges" }), el("ul", { class: "lines" }, view.exchanges.slice(-8).reverse().map((x) => el("li", null, el("span", { text: `${line(x.give)} for ${line(x.take)}` }), el("span", { class: "muted small", text: x.state }), x.state === "offered" ? btn("Cancel", async () => {
        if (await act(() => wallet.call("cancelExchange", { id: x.id }), "Offer cancelled.")) await reload("exchange");
      }, { small: true, ghost: true }) : null)))) : "");
  }
  function launch() {
    const name = el("input", { id: "l-name", maxlength: "32", autocomplete: "off" }), ticker = el("input", { id: "l-ticker", maxlength: "12", autocapitalize: "characters", autocomplete: "off" }),
      desc = el("textarea", { id: "l-desc", rows: "3", maxlength: "500", class: "prose" }), supply = el("input", { id: "l-supply", value: "1000000000", inputmode: "numeric" }),
      vq = el("input", { id: "l-vq", value: "30", inputmode: "decimal" }), image = el("input", { id: "l-image", type: "file", accept: "image/png,image/jpeg,image/webp" }),
      preview = el("div", { id: "l-preview" });
    let img = null;
    image.addEventListener("change", async () => {
      img = null;
      const f = image.files[0];
      if (!f) return;
      const bytes = new Uint8Array(await f.arrayBuffer()), type = sniff(bytes);
      if (!type || bytes.length > 512000) return say("Use a PNG, JPEG or WebP image of at most 500 KB.", "error");
      if (!config.mediaUrl) return say("This wallet has no media host configured.", "error");
      img = await act(async () => {
        const res = await fetch(config.mediaUrl.replace(/\/+$/, "") + "/media", { method: "PUT", body: bytes, headers: { "Content-Type": type }, credentials: "omit", referrerPolicy: "no-referrer" });
        if (!res.ok) throw Error(`The media host refused the image (${res.status})`);
        const d = await res.json(), sha = [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map((b) => b.toString(16).padStart(2, "0")).join("");
        if (d.sha256 !== sha || d.mediaType !== type || d.bytes !== bytes.length) throw Error("The media host's answer does not match the image");
        return { sha256: sha, mediaType: type, bytes: bytes.length };
      }, "Image uploaded.");
    });
    const params = () => ({ name: name.value.trim(), ticker: ticker.value.trim().toUpperCase(), ...(desc.value.trim() ? { description: desc.value.trim() } : {}), ...(img ? { image: img } : {}), curveSupply: parseUnits(supply.value, 8).toString(), virtualQuote: parseUnits(vq.value, 8).toString(), decimals: 8 });
    return screen("Launch a token", "more", card(field("Name", name), field("Ticker", ticker), field("Description", desc), field("Image", image, "PNG, JPEG or WebP, up to 500 KB."), field("Tokens on the curve", supply), field("Virtual XLH reserve", vq, "Sets the starting price."),
      row(btn("Review", async () => {
        const p = await act(() => wallet.call("launchPreview", { params: params() }));
        if (p) preview.replaceChildren(kv(["Token", `${p.params.name} (${p.params.ticker})`], ["Pool", shortId(p.ids.poolId)], ["Fee", p.fee.amount === "0" ? "none" : money(p.fee.amount, 8, NATIVE)]), muted(p.publishes), confirmHold("Hold to launch", "l-go", async () => {
          say("Proving and sending…", "busy");
          const r = await act(() => wallet.call("launch", { params: p.params }));
          if (!r) return;
          if (body.contains(name)) go("home");
          say("Launch sent.", "ok");
        }));
      }, { primary: true })), preview));
  }
  function sniff(b) {
    if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return "image/png";
    if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "image/jpeg";
    if (b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) return "image/webp";
    return null;
  }

  // ---- settings ---------------------------------------------------------------------------
  const fold = (title, ...content) => el("details", { class: "fold" }, el("summary", null, el("span", { text: title }), icon("next")), el("div", { class: "fold-body" }, ...content));
  function settingsTab() {
    const node = el("input", { id: "node-url", value: settings.nodeUrl ?? "", placeholder: config.nodeUrl, spellcheck: "false" }),
      sites = view.sites ?? [];
    return screen("Settings", null, ...extraSettings(),
      el("div", { class: "card flush" },
        desktop ? null : fold("Connected sites", sites.length
          ? el("ul", { class: "lines", id: "sites" }, sites.map((s) => el("li", null, el("span", { class: "op-main" }, el("span", { text: s.origin.replace(/^https?:\/\//, "") }), el("span", { class: "muted small", text: s.permissions.map((p) => (p === "view_balances" ? "sees balances" : "proposes actions")).join(", ") || "no permissions" })), btn("Revoke", async () => {
            if (await act(() => wallet.call("revokeSite", { origin: s.origin }), "Site disconnected.")) await reload("settings");
          }, { small: true }))))
          : el("p", { class: "muted small", id: "sites", text: "No site is connected." })),
        fold("Security", ...protections()),
        ...(desktop ? [] : [fold("Node", field("Node URL", node, `Default: ${config.nodeUrl}`), row(btn("Save", async () => {
          const url = node.value.trim();
          if (url && !/^(https:\/\/[^\s/]+|http:\/\/(127\.0\.0\.1|localhost)(:\d+)?)(\/.*)?$/.test(url)) return say("Use an https URL, or http on 127.0.0.1 / localhost for a node on this computer.", "error");
          settings.nodeUrl = url || undefined;
          await store.put("settings", settings);
          await act(() => wallet.rpc("setNode", { url: url || config.nodeUrl }), "Node saved.");
        })))]),
        ...(full ? security() : [el("a", { class: "menu", href: "./", target: "_blank", rel: "noopener" }, el("span", { class: "op-main" }, el("span", { class: "op-name", text: "Backup, phrase and password" }), el("span", { class: "muted small", text: "Opens the full wallet" })), icon("external"))])),
      btn("Lock wallet", () => wallet.rpc("lock"), { id: "lock", ic: "lock" }),
      el("p", { class: "muted small center", id: "release", text: [`Locks after ${config.autoLockMinutes} idle minutes`, releaseHash() ? `Release ${releaseHash().slice(0, 12)}` : ""].filter(Boolean).join(" · ") }));
  }
  /** Loosening a protection needs the password; tightening it does not. */
  async function change(patch, looser, then) {
    if (looser && !(await askPassword("Confirm this change"))) return render();
    Object.assign(settings, patch);
    await act(() => store.put("settings", settings), "Saved.");
    await then?.();
  }
  function protections() {
    const lockMin = config.autoLockMinutes,
      lock = el("select", { id: "set-lock" }, [1, 5, 10, 30, 60].map((m) => el("option", { value: m, selected: m === lockMin, text: m === 1 ? "1 minute" : m === 60 ? "1 hour" : `${m} minutes` }))),
      rule = el("select", { id: "set-rule" }, [["off", "Off"], ["above", "Above an amount"], ["always", "Every time"]].map(([v, t]) => el("option", { value: v, selected: (settings.sendPassword ?? "off") === v, text: t }))),
      above = el("input", { id: "set-above", inputmode: "decimal", value: settings.sendPasswordAbove ?? "100" }),
      aboveField = field("Amount in XLH", above, "Tokens without a price always ask."),
      rank = { off: 0, above: 1, always: 2 };
    aboveField.hidden = rule.value !== "above";
    lock.addEventListener("change", () => change({ autoLockMinutes: Number(lock.value) }, Number(lock.value) > lockMin, async () => {
      config.autoLockMinutes = Number(lock.value);
      await wallet.rpc("setAutoLock", { minutes: Number(lock.value) });
    }));
    rule.addEventListener("change", () => {
      aboveField.hidden = rule.value !== "above";
      change({ sendPassword: rule.value }, rank[rule.value] < rank[settings.sendPassword ?? "off"]);
    });
    above.addEventListener("change", () => act(async () => {
      const units = parseUnits(above.value, 8);
      await change({ sendPasswordAbove: formatUnits(units, 8) }, units > parseUnits(settings.sendPasswordAbove ?? "100", 8));
    }));
    return [field("Lock after", lock), field("Ask for the password to send", rule), aboveField];
  }
  // Only in the wallet's own page, never inside another site's window.
  function security() {
    const bp = secretInput({ id: "bk-password", autocomplete: "new-password" }), wp = secretInput({ id: "bk-wallet-password", autocomplete: "current-password" }),
      rp = secretInput({ id: "rv-password", autocomplete: "current-password" }), words = el("div", { id: "rv-words" }),
      op = secretInput({ id: "cp-old", autocomplete: "current-password" }), np = secretInput({ id: "cp-new", autocomplete: "new-password" }), np2 = secretInput({ id: "cp-new2", autocomplete: "new-password" }),
      fp = secretInput({ id: "fg-password", autocomplete: "current-password" });
    const clearWords = () => (clearTimeout(revealTimer), words.replaceChildren());
    return [
      fold("Download encrypted backup", field("Backup password", bp), field("Wallet password", wp), row(btn("Download backup", async () => {
        const text = await act(() => wallet.rpc("exportBackup", { password: bp.value, walletPassword: wp.value }));
        bp.value = wp.value = "";
        if (text) download(text, `lathen-wallet-${view.walletId}.backup.txt`);
      }))),
      fold("Show recovery phrase", muted("Anyone with these 24 words controls the wallet. They hide again after one minute."), field("Wallet password", rp), row(btn("Show words", async () => {
        const r = await act(() => wallet.rpc("revealPhrase", { password: rp.value }));
        rp.value = "";
        clearWords();
        if (!r || !words.isConnected) return;
        words.append(el("ol", { class: "words" }, r.words.map((w, i) => el("li", { class: "word" }, el("span", { class: "n", text: String(i + 1) }), el("span", { class: "w", text: w })))), btn("Hide", clearWords, { small: true }));
        revealTimer = setTimeout(clearWords, REVEAL_MS);
      }, { id: "rv-go" })), words),
      fold("Change password", field("Current password", op), field("New password", np), field("Repeat the new password", np2), row(btn("Change password", async () => {
        if (np.value.length < 10) return say("Choose a password of at least 10 characters.", "error");
        if (np.value !== np2.value) return say("The two passwords differ.", "error");
        await act(() => wallet.rpc("changePassword", { password: op.value, newPassword: np.value }), "Password changed.");
        op.value = np.value = np2.value = "";
      }, { id: "cp-go" }))),
      fold(desktop ? "Remove wallet from this computer" : "Remove wallet from this browser", muted("Afterwards only the 24 words or a backup can restore it."), field("Wallet password", fp), confirmHold("Hold to remove", "fg-go", async () => {
        const r = await act(() => wallet.rpc("forget", { password: fp.value }));
        fp.value = "";
        if (r) onForget();
      })),
    ];
  }

  // ---- shell ------------------------------------------------------------------------------
  const SCREENS = { home, addresses, activity, receive, pay, trade, more, contacts, exchange, launch, settings: settingsTab };
  function loadPools() {
    return wallet.call("pools").then((p) => {
      pools = p;
      if (tab === "home") refresh();
    }, () => {});
  }
  function render() {
    if (!view) return;
    clearTimeout(revealTimer);
    const active = document.activeElement?.id,
      at = NAV.some(([k]) => k === tab) ? tab : "home";
    shownKey = key();
    if (tab !== "pay") draft = null;
    body.replaceChildren(SCREENS[tab]());
    for (const t of body.querySelectorAll("textarea[readonly]")) t.addEventListener("focus", () => t.select());
    nav.replaceChildren(...NAV.map(([k, t, ic]) => el("button", { type: "button", id: "nav-" + k, "data-tab": k, "aria-current": at === k ? "page" : null, onclick: () => go(k) }, icon(ic), el("span", { text: t }))));
    if (active && root.isConnected) document.getElementById(active)?.focus({ preventScroll: true });
  }
  function go(to) {
    if (onGo?.(to)) return;
    tab = to;
    say("");
    render();
    body.firstElementChild?.classList.add("enter");
    (root.closest(".app.embed") ?? document.scrollingElement)?.scrollTo(0, 0);
    if (to === "home") loadPools();
  }
  async function reload(to) {
    view = await wallet.call("view");
    if (tab === to) render();
  }
  // Only screens that show live data re-render on their own, and only when that data changed: a
  // sync must never wipe a half-typed form or restart a press and hold.
  const key = () => (tab === "home" || tab === "activity" || tab === "addresses" ? JSON.stringify([tab, online, view.account, view.accounts, view.status, view.height, view.balances, view.operations, view.received, pools?.map((p) => [p.poolId, p.quoteReserve, p.tokenReserve])]) : tab);
  function refresh() {
    const typing = tab === "addresses" && body.contains(document.activeElement) && document.activeElement.tagName === "INPUT";
    if (view && !typing && key() !== shownKey) render();
  }
  return {
    root, say, go, askPassword, pickToken: () => pickToken(), protections: () => protections(), security: () => security(), worth: (asset, amount) => (view ? worth(asset, amount) : null), meta: (asset) => meta(asset), switchTo: (index) => switchTo(index, tab),
    authorize,
    batch: ({ sent, total }) => view && say(`Sending ${sent + 1} of ${total}…`, "busy"),
    update(v) {
      if (!view) return;
      view = v;
      refresh();
    },
    online(ok) {
      online = ok;
      refresh();
    },
    reset(v) {
      view = v;
      tab = "home";
      say("");
      render();
      loadPools();
      clearInterval(poolTimer);
      poolTimer = setInterval(() => view && tab === "home" && document.visibilityState === "visible" && loadPools(), 30000);
    },
    clear() {
      for (const t of [poolTimer, revealTimer, quoteTimer]) clearTimeout(t);
      view = null;
      pools = null;
      draft = null;
      asking?.();
      asking = null;
      body.replaceChildren();
      nav.replaceChildren();
      say("");
    },
  };
}
