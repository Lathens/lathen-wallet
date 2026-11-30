/*
 * Right-side wallet panel. The same file is shipped as website/assets/wallet-panel.js (a test
 * keeps the two identical). Dependency-free classic script; every value is written with
 * textContent.
 *
 * Two modes:
 *   web (default)  the web wallet's own panel, embedded from the wallet origin
 *                  (XLHWalletConnect.createWeb). If this browser keeps the wallet's storage
 *                  apart from this site, the panel offers the wallet window instead. The site
 *                  never sees the wallet's keys, phrase or password; approvals happen inside
 *                  the wallet origin, which recomputes every proposal itself.
 *   app            the user's own wallet app on this computer (XLHWalletConnect.create, the
 *                  loopback pairing protocol), chosen with "Use my own wallet app".
 *
 *   var panel = XLHWalletPanel.mount({ connector, web, helpUrl, permissions, openers });
 *   panel.open(); panel.close(); panel.isConnected();
 *   panel.propose(action, params, summary) -> Promise<{ proposalId } | null>
 *   panel.onChange(fn)  fn({ state, permissions })
 */
(function (root) {
  "use strict";
  if (typeof document === "undefined") return;

  var STATUS = {
    pending: "Waiting for you in the wallet app",
    approved: "Approved in the wallet app; preparing",
    proving: "Proving on your computer",
    submitted: "Sent to the node; not final yet",
    included: "In a block the wallet app verified",
    complete: "Done in the wallet app",
    rejected: "Rejected in the wallet app",
    expired: "Expired without an answer",
    failed: "Failed; the wallet app shows why",
  };
  var STATUS_WEB = {
    pending: "Waiting for your approval in the wallet",
    approved: "Approved in the wallet; preparing",
    proving: "Proving on your device",
    submitted: "Sent to the node; not final yet",
    included: "In a block the wallet verified",
    complete: "Done in the wallet",
    rejected: "Rejected in the wallet",
    expired: "Expired without an answer",
    failed: "Failed; the wallet shows why",
  };
  var ACTION = { pay: "Payment", "pool-buy": "Pool order", "pool-sell": "Pool order", "exchange-offer": "Exchange offer", launch: "Token launch" };
  var FINISHED = ["included", "complete", "rejected", "expired", "failed"];
  var PERMISSION = { view_balances: "See balances", propose_transactions: "Propose actions for you to approve" };
  var NEVER = "This panel never asks for a seed phrase, a passphrase or a key, and nobody from this site will. Keys stay in the wallet app on your computer.";
  var NEVER_WEB = "This site never asks for a seed phrase, a passphrase or a key, and never sees one: they stay inside the wallet, which runs on its own origin.";
  var MODE_KEY = "wallet-panel-mode";

  function el(tag, props) {
    var node = document.createElement(tag);
    props = props || {};
    Object.keys(props).forEach(function (k) {
      var v = props[k];
      if (v == null || v === false) return;
      if (k === "text") node.textContent = v;
      else if (k === "class") node.className = v;
      else if (k === "onclick") node.addEventListener("click", v);
      else node.setAttribute(k, v === true ? "" : v);
    });
    for (var i = 2; i < arguments.length; i++) {
      [].concat(arguments[i]).forEach(function (child) {
        if (child != null) node.append(child);
      });
    }
    return node;
  }
  /** The Lathen symbol (logos/svg/symbol-lime.svg), built with the DOM. */
  function symbol() {
    var ns = ["http:", "", "www.w3.org", "2000", "svg"].join("/");
    var svg = document.createElementNS(ns, "svg");
    var path = document.createElementNS(ns, "path");
    svg.setAttribute("viewBox", "190 198 870 870");
    svg.setAttribute("width", "24");
    svg.setAttribute("height", "24");
    svg.setAttribute("aria-hidden", "true");
    path.setAttribute("fill", "#C6F26B");
    path.setAttribute("d", "M904 268H484L234 518V754H448L628 582H410L537 450H904Z M1016 519H790L621 689H841L704 823H344V999H765L1015 755Z");
    svg.append(path);
    return svg;
  }
  function shortId(id) {
    return typeof id === "string" && id.length > 16 ? id.slice(0, 8) + "…" + id.slice(-6) : String(id);
  }
  function savedMode() {
    try {
      return root.localStorage.getItem(MODE_KEY) === "app" ? "app" : "web";
    } catch (e) {
      return "web";
    }
  }
  function saveMode(m) {
    try {
      root.localStorage.setItem(MODE_KEY, m);
    } catch (e) {
      /* remembered for this page only */
    }
  }

  function mount(options) {
    var wc = options.connector;
    var web = options.web === false ? null : options.web || (root.XLHWalletConnect && root.XLHWalletConnect.createWeb ? root.XLHWalletConnect.createWeb(options.webWallet || {}) : null);
    if (web && !web.origin) web = null;
    var mode = web ? savedMode() : "app";
    var wanted = options.permissions || ["propose_transactions"];
    var helpUrl = options.helpUrl || "";
    var state = { name: "idle", permissions: [], code: "", error: "", remember: false, balances: null, proposals: [] };
    var webState = { wallet: "unknown", storage: "checking", connected: false, permissions: [], needWindow: false, asked: false, error: "" };
    var mine = {}; // proposalId -> { summary, status } for proposals made from this page
    var listeners = [];
    var pairing = null;
    var opener = null;
    var unsubscribe = null;

    var backdrop = el("div", { class: "wp-backdrop", hidden: true });
    var title = el("h2", { id: "wp-title" }, symbol(), document.createTextNode("Lathen Wallet"));
    var closeBtn = el("button", { type: "button", class: "wp-close", "aria-label": "Close the wallet panel", text: "×" });
    var body = el("div", { class: "wp-body", "aria-live": "polite" });
    var webArea = el("div", { class: "wp-web", hidden: true });
    var webBar = el("div", { class: "wp-webbar", "aria-live": "polite" });
    var frameBox = el("div", { class: "wp-frame-box" });
    webArea.append(frameBox, webBar);
    var foot = el("p", { class: "wp-foot" });
    var switcher = el("button", { type: "button", class: "wp-link wp-switch" });
    var panel = el(
      "aside",
      { class: "wp", id: "wp-panel", role: "dialog", "aria-modal": "true", "aria-labelledby": "wp-title", hidden: true },
      el("div", { class: "wp-head" }, title, closeBtn),
      webArea,
      body,
      el("div", { class: "wp-footer" }, switcher, foot)
    );
    document.body.append(backdrop, panel);

    function connected() {
      return mode === "web" ? webState.connected : state.name === "connected";
    }
    function perms() {
      return mode === "web" ? webState.permissions.slice() : state.permissions.slice();
    }
    // Proposals made from this page, with the wallet's reported status (and reason, if it gave one).
    function mineList() {
      return state.proposals.filter(function (p) { return mine[p.id]; }).map(function (p) {
        return { id: p.id, action: p.action, status: p.status, reason: p.reason || "", summary: mine[p.id].summary };
      });
    }
    function emit() {
      var view = { state: mode === "web" ? (webState.connected ? "connected" : "disconnected") : state.name, permissions: perms(), mode: mode, proposals: mineList() };
      listeners.forEach(function (fn) {
        try { fn(view); } catch (e) { /* listener's own error */ }
      });
      document.querySelectorAll(options.openers || "[data-wallet-open]").forEach(function (b) {
        b.dataset.walletState = view.state;
      });
    }
    // The chain's own coin comes with its decimals (e.g. 8 for XLH); other assets are base units.
    function units(b) {
      var v = String(b.available);
      var d = b.decimals;
      if (!/^\d+$/.test(v) || !(d >= 1 && d <= 18)) return v;
      v = v.padStart(d + 1, "0");
      return v.slice(0, -d) + "." + v.slice(-d);
    }
    function set(name, extra) {
      state.name = name;
      Object.keys(extra || {}).forEach(function (k) { state[k] = extra[k]; });
      render();
      emit();
    }

    function button(text, onclick, primary) {
      return el("button", { type: "button", class: primary ? "wp-btn wp-primary" : "wp-btn", text: text, onclick: onclick });
    }
    function para(text, cls) {
      return el("p", { class: cls || null, text: text });
    }

    function renderShell() {
      var isWeb = mode === "web";
      webArea.hidden = !isWeb;
      body.hidden = isWeb;
      foot.textContent = isWeb ? NEVER_WEB : NEVER;
      switcher.hidden = !web;
      switcher.textContent = isWeb ? "Use my own wallet app instead" : "Use the web wallet";
      panel.dataset.mode = mode;
    }
    function renderWeb() {
      webBar.replaceChildren();
      if (webState.error) webBar.append(para(webState.error, "wp-warn"));
      if (web.usingWindow()) {
        webBar.append(para("Your wallet is open in its own window. Approve or reject there."), button("Show the wallet window", openWindow));
      } else if (webState.needWindow) {
        webBar.append(para("This browser keeps your wallet separate from this site. Open it in its own window to continue."), button("Open wallet window", openWindow, true));
      }
      var active = state.proposals.filter(function (p) { return FINISHED.indexOf(p.status) < 0; });
      if (active.length) {
        var a = active[active.length - 1];
        webBar.append(el("div", { class: "wp-active", role: "status" }, el("b", { text: "In progress: " + ((mine[a.id] && mine[a.id].summary) || ACTION[a.action] || a.action) }), para(STATUS_WEB[a.status] || a.status)));
      }
    }
    function render() {
      renderShell();
      if (mode === "web") return renderWeb();
      body.replaceChildren();
      var s = state.name;
      if (s === "idle" || s === "checking") {
        body.append(para("Looking for the wallet app on this computer…", "wp-muted"));
      } else if (s === "file") {
        body.append(
          para("This page was opened from a file. A file has no web origin that the wallet app could show you, so the wallet app refuses to pair with it."),
          para("Pairing works when this page is served from its https site, or from localhost during development.", "wp-muted")
        );
      } else if (s === "not-found") {
        body.append(
          para("No wallet app answered on this computer."),
          para("The wallet app is a program you run yourself; it keeps the keys and makes every proof. This site cannot install it or reach it unless it runs.", "wp-muted"),
          helpUrl ? el("p", null, el("a", { href: helpUrl, class: "wp-link", text: "How to run a wallet app" })) : para("Instructions for running a wallet app are not published here yet.", "wp-muted"),
          button("Look again", check)
        );
      } else if (s === "disconnected" || s === "expired") {
        if (s === "expired") body.append(para("No approval arrived. The request expired, or it was declined in the wallet app.", "wp-warn"));
        if (state.error) body.append(para(state.error, "wp-warn"));
        var remember = el("button", {
          type: "button",
          class: "wp-toggle",
          "aria-pressed": String(state.remember),
          text: "Remember this site in this browser: " + (state.remember ? "on" : "off"),
          onclick: function () {
            state.remember = !state.remember;
            render();
            var again = body.querySelector(".wp-toggle");
            if (again) again.focus();
          },
        });
        body.append(
          para("A wallet app is running on this computer. Pairing lets this site:"),
          el(
            "ul",
            { class: "wp-list" },
            el("li", { text: "show what you allow in the wallet app (balances only if you tick that there);" }),
            el("li", { text: "propose an action, which the wallet app recomputes and shows you; nothing is proved or sent until you approve it there." })
          ),
          para("It cannot spend, sign or read your notes, and you can revoke it in the wallet app at any time.", "wp-muted"),
          remember,
          para(state.remember ? "The site's pairing token is kept until you disconnect." : "The site's pairing token is forgotten when this tab closes.", "wp-muted"),
          button("Pair with the wallet app", pair, true)
        );
      } else if (s === "pairing") {
        body.append(
          para("Approve in your wallet app."),
          el("ol", { class: "wp-list" },
            el("li", { text: "Open the wallet app's page, section “Connected sites”." }),
            el("li", { text: "Check that it shows exactly this site: " + location.origin }),
            el("li", { text: "Check that it shows this code:" })
          ),
          el("p", { class: "wp-code", "aria-label": "Verification code " + state.code.split("").join(" "), text: state.code }),
          para("If the site or the code differ, deny it there. Waiting for your answer…", "wp-muted"),
          button("Cancel", function () {
            if (pairing) pairing.cancel();
            set("disconnected");
          })
        );
      } else if (s === "connected") {
        body.append(
          el("p", null, document.createTextNode("Paired as "), el("b", { text: location.origin })),
          el("ul", { class: "wp-list wp-perms" }, state.permissions.map(function (p) { return el("li", { text: PERMISSION[p] || p }); }))
        );
        if (state.error) body.append(para(state.error, "wp-warn"));
        var active = state.proposals.filter(function (p) { return FINISHED.indexOf(p.status) < 0; });
        if (active.length) {
          var a = active[0];
          body.append(
            el("div", { class: "wp-active", role: "status" },
              el("b", { text: "In progress: " + ((mine[a.id] && mine[a.id].summary) || ACTION[a.action] || a.action) }),
              para(STATUS[a.status] || a.status)
            )
          );
        }
        var balances = el("section", { class: "wp-section", "aria-labelledby": "wp-bal" }, el("h3", { id: "wp-bal", text: "Balances" }));
        if (state.permissions.indexOf("view_balances") < 0) balances.append(para("Not shared with this site. You can allow it when you pair again.", "wp-muted"));
        else if (!state.balances) balances.append(para("Reading…", "wp-muted"));
        else if (!state.balances.length) balances.append(para("The wallet app holds nothing yet.", "wp-muted"));
        else
          balances.append(
            el("dl", { class: "wp-dl" }, state.balances.map(function (b) {
              return el("div", null, el("dt", { text: b.label || shortId(b.asset), title: b.asset }), el("dd", { text: units(b) }));
            }))
          );
        var list = el("section", { class: "wp-section", "aria-labelledby": "wp-props" }, el("h3", { id: "wp-props", text: "Proposals from this site" }));
        if (!state.proposals.length) list.append(para("None yet.", "wp-muted"));
        else
          list.append(
            el("ul", { class: "wp-props" }, state.proposals.slice(-6).reverse().map(function (p) {
              return el("li", { "data-status": p.status },
                el("span", { text: (mine[p.id] && mine[p.id].summary) || ACTION[p.action] || p.action }),
                el("span", { class: "wp-status", text: STATUS[p.status] || p.status })
              );
            }))
          );
        body.append(balances, list, button("Disconnect this site", disconnect));
      }
    }

    // ---- web wallet ---------------------------------------------------------------------
    function reason(p) {
      var r = p && (p.reason || p.error || p.failure);
      return typeof r === "string" ? r.slice(0, 200) : "";
    }
    function track(p) {
      if (mine[p.id]) mine[p.id].status = p.status;
      var found = false;
      state.proposals = state.proposals.map(function (x) {
        if (x.id !== p.id) return x;
        found = true;
        return { id: p.id, action: p.action || x.action, status: p.status, reason: reason(p) };
      });
      if (!found) state.proposals.push({ id: p.id, action: p.action, status: p.status, reason: reason(p) });
      render();
      emit();
    }
    function maybeConnect() {
      if (mode !== "web" || panel.hidden || webState.asked || webState.connected || webState.wallet !== "unlocked") return;
      webState.asked = true;
      web.connect({ permissions: wanted }).then(
        function (r) {
          webState.connected = !!r.connected;
          webState.permissions = r.permissions || [];
          render();
          emit();
        },
        function (error) {
          webState.error = error.message;
          render();
        }
      );
    }
    function openWindow() {
      try {
        web.openWindow();
        webState.needWindow = false;
        webState.asked = false;
        webState.error = "";
      } catch (error) {
        webState.error = error.message;
      }
      render();
    }
    if (web) {
      web.onEvent(function (name, data) {
        if (name === "state" && data) {
          webState.wallet = data.wallet;
          webState.storage = data.storage;
          webState.connected = !!data.connected;
          webState.permissions = data.permissions || [];
          if (data.storage === "none" && !web.usingWindow()) webState.needWindow = true;
          maybeConnect();
          render();
          emit();
        } else if (name === "need-window" && !web.usingWindow()) {
          webState.needWindow = true;
          render();
        } else if (name === "window-closed") {
          webState.asked = false;
          render();
        }
      });
      web.onProposalStatus(track);
    }
    function ensureFrame() {
      if (web && mode === "web" && !frameBox.firstChild) web.mountFrame(frameBox);
    }

    // ---- local wallet app ---------------------------------------------------------------
    // The wallet app refused this site's token (it restarted, or the site was revoked there):
    // say so and offer pairing again instead of showing a stale "Paired as".
    function lost() {
      if (state.name === "connected" && !wc.isPaired())
        set("disconnected", { permissions: [], error: "The wallet app no longer recognises this site: it was restarted, or the site was revoked there. Pair again." });
    }
    function refreshConnected() {
      if (state.name !== "connected") return;
      wc.proposals().then(function (list) {
        state.proposals = list;
        if (state.name === "connected") render();
      }, lost);
      if (state.permissions.indexOf("view_balances") >= 0)
        wc.getBalances().then(function (b) {
          state.balances = b;
          if (state.name === "connected") render();
        }, lost);
    }
    function check() {
      if (location.protocol === "file:") return set("file");
      set("checking");
      return wc.status().then(function (s) {
        if (s.state === "connected") {
          set("connected", { permissions: s.permissions, balances: null });
          watch();
          refreshConnected();
        } else set(s.state === "not-found" ? "not-found" : "disconnected");
      });
    }
    function watch() {
      if (unsubscribe) return;
      unsubscribe = wc.onProposalStatus(function (p) {
        if (mine[p.id]) mine[p.id].status = p.status;
        var found = false;
        state.proposals = state.proposals.map(function (x) {
          if (x.id !== p.id) return x;
          found = true;
          return Object.assign({}, p, { reason: reason(p) });
        });
        if (!found) state.proposals.push(Object.assign({}, p, { reason: reason(p) }));
        if (p.status === "included" || p.status === "complete") refreshConnected();
        render();
        emit();
      });
    }
    function pair() {
      state.error = "";
      wc.connect({ permissions: wanted, remember: state.remember }).then(
        function (p) {
          pairing = p;
          set("pairing", { code: p.code });
          return p.done.then(function (result) {
            if (result.status === "connected") {
              set("connected", { permissions: result.permissions, balances: null });
              watch();
              refreshConnected();
            } else if (result.status === "expired") set("expired");
          });
        },
        function (error) {
          set(/answered/.test(error.message) ? "not-found" : "disconnected", { error: error.message });
        }
      );
    }
    function disconnect() {
      if (unsubscribe) { unsubscribe(); unsubscribe = null; }
      wc.disconnect().then(function () {
        state.proposals = [];
        state.balances = null;
        set("disconnected", { permissions: [] });
      });
    }

    switcher.addEventListener("click", function () {
      mode = mode === "web" ? "app" : "web";
      saveMode(mode);
      state.proposals = [];
      if (mode === "web") ensureFrame();
      else if (state.name === "idle" || state.name === "not-found") check();
      render();
      emit();
    });

    function focusables() {
      return Array.prototype.filter.call(panel.querySelectorAll("button, a[href], iframe"), function (n) { return !n.disabled && !n.closest("[hidden]"); });
    }
    function onKey(e) {
      if (panel.hidden) return;
      if (e.key === "Escape") {
        e.preventDefault();
        close();
      } else if (e.key === "Tab") {
        var f = focusables();
        if (!f.length) return;
        var first = f[0], last = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
        else if (!panel.contains(document.activeElement)) { e.preventDefault(); first.focus(); }
      }
    }
    function open(from) {
      opener = from || document.activeElement;
      panel.hidden = false;
      backdrop.hidden = false;
      document.documentElement.classList.add("wp-open");
      document.querySelectorAll(options.openers || "[data-wallet-open]").forEach(function (b) { b.setAttribute("aria-expanded", "true"); });
      if (mode === "web") {
        ensureFrame();
        webState.asked = false;
        maybeConnect();
      } else if (state.name === "idle" || state.name === "not-found" || state.name === "file") check();
      else refreshConnected();
      render();
      closeBtn.focus();
    }
    function close(keepFocus) {
      if (keepFocus === true) opener = null; // an outside click moves focus to what was clicked, not back to the opener
      panel.hidden = true;
      backdrop.hidden = true;
      document.documentElement.classList.remove("wp-open");
      document.querySelectorAll(options.openers || "[data-wallet-open]").forEach(function (b) { b.setAttribute("aria-expanded", "false"); });
      if (opener && opener.focus) opener.focus();
    }
    closeBtn.addEventListener("click", close);
    // Outside clicks close the panel AND act normally. The backdrop only dims the page (pointer-events: none), so
    // the first click elsewhere is not swallowed by an overlay; it reaches whatever was clicked. The close happens
    // on pointerdown, before that click. Focus handling is unchanged (Escape, the Tab loop and focus returning to
    // the opener all still apply). The openers are excluded so pressing one while the panel is open is a no-op.
    document.addEventListener("pointerdown", function (e) {
      if (panel.hidden || panel.contains(e.target)) return;
      if (e.target.closest && e.target.closest(options.openers || "[data-wallet-open]")) return;
      close(true);
    }, true);
    document.addEventListener("keydown", onKey);
    document.querySelectorAll(options.openers || "[data-wallet-open]").forEach(function (b) {
      b.hidden = false;
      b.setAttribute("aria-haspopup", "dialog");
      b.setAttribute("aria-expanded", "false");
      b.addEventListener("click", function () { open(b); });
    });
    // A site that was paired before (token still in this browser) shows its state at once.
    if (mode === "app" && wc.isPaired()) check();
    // The web wallet's frame is loaded on first open, not with every page view: the wallet
    // origin learns nothing about a reader who never opens the panel.
    render();

    return {
      open: open,
      close: close,
      mode: function () { return mode; },
      isConnected: connected,
      permissions: perms,
      onChange: function (fn) { listeners.push(fn); fn({ state: connected() ? "connected" : state.name, permissions: perms(), mode: mode }); },
      /** Sends a proposal to the wallet. Resolves null if not connected or refused. */
      propose: function (action, params, summary) {
        if (!connected()) { open(); return Promise.resolve(null); }
        var target = mode === "web" ? web : wc;
        return target.propose(action, params).then(
          function (r) {
            state.error = "";
            webState.error = "";
            mine[r.proposalId] = { summary: summary || ACTION[action] || action, status: "pending" };
            state.proposals.push({ id: r.proposalId, action: action, status: "pending", updatedAt: Date.now() });
            if (mode === "web") open();
            render();
            return r;
          },
          function (error) {
            state.error = error.message;
            webState.error = error.message;
            render();
            return null;
          }
        );
      },
      statusText: function (status) { return (mode === "web" ? STATUS_WEB : STATUS)[status] || status; },
    };
  }

  root.XLHWalletPanel = Object.freeze({ mount: mount, STATUS: STATUS });
})(globalThis);
