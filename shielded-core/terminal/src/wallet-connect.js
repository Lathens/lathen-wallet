/*
 * Site side of the wallet pairing protocol (docs/wallet/site-connect.md).
 * Dependency-free. A classic script: it works from file:// pages that share one
 * namespace, and wallet-connect.mjs re-exports it as an ES module. The SAME file is
 * shipped as website/assets/wallet-connect.js (a test keeps the two identical).
 *
 * Two connectors. createWeb (below): the web wallet on its own origin, embedded or in its
 * own window (docs/wallet/v5-web-wallet.md); the default of the wallet panel. create: the
 * user's own wallet app on loopback (127.0.0.1), the "use my own wallet app" option.
 *
 * Neither ever gives this page a key, a passphrase, a seed phrase or a note. What it stores is one per-site
 * token that the wallet app issued after the user approved this exact site in the
 * wallet app; that token can only read what the user allowed and PROPOSE actions,
 * which the user approves or rejects in the wallet app.
 *
 *   var wc = XLHWalletConnect.create({ ports: [4872] });
 *   wc.discover()                -> { found, base?, protocolVersion? }
 *   wc.connect({ permissions, remember }) -> { code, expiresInMs, done: Promise, cancel() }
 *   wc.status()                  -> { state: "not-found" | "disconnected" | "connected", ... }
 *   wc.disconnect()
 *   wc.getBalances()             -> [{ asset, label, available }]   (view_balances only)
 *   wc.quote(params)
 *   wc.propose(action, params)   -> { proposalId, status: "pending" }
 *   wc.onProposalStatus(fn)      -> unsubscribe; fn(proposal) on every status change
 */
(function (root) {
  "use strict";
  var SERVICE = "lathen-wallet-connect";
  var PROTOCOL_VERSION = 1;
  var STORE_KEY = "wallet-connect-session";
  var DEFAULT_PORTS = [4872];

  function storages() {
    var out = {};
    try {
      out.session = root.sessionStorage;
    } catch (e) {
      out.session = null;
    }
    try {
      out.local = root.localStorage;
    } catch (e) {
      out.local = null;
    }
    return out;
  }
  function read(store) {
    try {
      var raw = store && store.getItem(STORE_KEY);
      var value = raw ? JSON.parse(raw) : null;
      return value && typeof value.token === "string" && typeof value.base === "string" ? value : null;
    } catch (e) {
      return null;
    }
  }
  function write(store, value) {
    try {
      if (!store) return;
      if (value) store.setItem(STORE_KEY, JSON.stringify(value));
      else store.removeItem(STORE_KEY);
    } catch (e) {
      /* storage unavailable: the pairing lasts for this page only */
    }
  }
  var sleep = function (ms) {
    return new Promise(function (resolve) {
      setTimeout(resolve, ms);
    });
  };

  function create(options) {
    options = options || {};
    var ports = (options.ports && options.ports.length ? options.ports : DEFAULT_PORTS).filter(function (p) {
      return Number.isInteger(p) && p > 0 && p < 65536;
    });
    var doFetch = options.fetch || (root.fetch && root.fetch.bind(root));
    var timeoutMs = options.timeoutMs || 3000;
    var pollMs = options.pollMs || 1500;
    var stores = options.storage || storages();
    var memory = read(stores.session) || read(stores.local);
    var base = memory ? memory.base : null;
    var listeners = [];
    var seen = {};
    var timer = null;

    function request(path, method, body, token) {
      if (!base) return Promise.reject(new Error("No wallet app found"));
      var controller = typeof AbortController === "function" ? new AbortController() : null;
      var t = controller ? setTimeout(function () { controller.abort(); }, timeoutMs) : null;
      var headers = {};
      if (body !== undefined) headers["Content-Type"] = "application/json";
      if (token) headers["X-Site-Token"] = token;
      return doFetch(base + path, {
        method: method,
        headers: headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        mode: "cors",
        credentials: "omit",
        cache: "no-store",
        referrerPolicy: "no-referrer",
        signal: controller ? controller.signal : undefined,
      }).then(
        function (response) {
          if (t) clearTimeout(t);
          return response.json().then(
            function (data) { return { status: response.status, data: data }; },
            function () { return { status: response.status, data: null }; }
          );
        },
        function (error) {
          if (t) clearTimeout(t);
          throw error;
        }
      );
    }
    function authed(path, method, body) {
      if (!memory) return Promise.reject(new Error("Not paired with a wallet app"));
      return request(path, method, body, memory.token).then(function (r) {
        if (r.status === 401) forget();
        if (r.status !== 200) throw new Error((r.data && r.data.error) || "Refused by the wallet app");
        return r.data;
      });
    }
    function forget() {
      memory = null;
      write(stores.session, null);
      write(stores.local, null);
    }

    /** Asks each configured loopback port for the service name and protocol, nothing more. */
    function discover() {
      var i = 0;
      function next() {
        if (i >= ports.length) {
          base = memory ? memory.base : null;
          return Promise.resolve({ found: false });
        }
        var candidate = "http://127.0.0.1:" + ports[i++];
        base = candidate;
        return request("/connect/hello", "GET").then(
          function (r) {
            if (r.status === 200 && r.data && r.data.service === SERVICE && r.data.protocolVersion === PROTOCOL_VERSION)
              return { found: true, base: candidate, protocolVersion: r.data.protocolVersion };
            return next();
          },
          next
        );
      }
      return next();
    }

    function connect(opts) {
      opts = opts || {};
      var cancelled = false;
      var permissions = opts.permissions || ["propose_transactions"];
      return discover().then(function (found) {
        if (!found.found) throw new Error("No wallet app answered on this computer");
        return request("/connect/pair", "POST", { permissions: permissions }).then(function (r) {
          if (r.status !== 200) throw new Error((r.data && r.data.error) || "The wallet app refused the pairing request");
          var requestId = r.data.requestId;
          var until = Date.now() + r.data.expiresInMs;
          var done = (function poll() {
            if (cancelled) return Promise.resolve({ status: "cancelled" });
            if (Date.now() > until + 2000) return Promise.resolve({ status: "expired" });
            return sleep(pollMs)
              .then(function () { return request("/connect/pair/status", "POST", { requestId: requestId }); })
              .then(
                function (s) {
                  if (s.data && s.data.status === "approved") {
                    memory = { base: found.base, token: s.data.token, permissions: s.data.permissions };
                    write(opts.remember ? stores.local : stores.session, memory);
                    write(opts.remember ? stores.session : stores.local, null);
                    return { status: "connected", permissions: s.data.permissions };
                  }
                  if (s.data && s.data.status === "expired") return { status: "expired" };
                  return poll();
                },
                function () { return poll(); }
              );
          })();
          return {
            code: r.data.code,
            expiresInMs: r.data.expiresInMs,
            done: done,
            cancel: function () { cancelled = true; },
          };
        });
      });
    }

    function status() {
      if (!memory) {
        return discover().then(function (found) {
          return { state: found.found ? "disconnected" : "not-found" };
        });
      }
      base = memory.base;
      return request("/connect/session", "GET", undefined, memory.token).then(
        function (r) {
          if (r.status === 200) return { state: "connected", origin: r.data.origin, permissions: r.data.permissions };
          if (r.status === 401) forget();
          return { state: "disconnected" };
        },
        function () {
          // Unreachable (wallet app stopped), or a refusal the page may not read.
          return discover().then(function (found) {
            if (found.found) forget();
            return { state: found.found ? "disconnected" : "not-found" };
          });
        }
      );
    }

    function disconnect() {
      var had = memory;
      if (!had) return Promise.resolve({ disconnected: true });
      base = had.base;
      return request("/connect/disconnect", "POST", {}, had.token).then(
        function () { forget(); return { disconnected: true }; },
        function () { forget(); return { disconnected: true }; }
      );
    }

    function proposals() {
      return authed("/connect/proposals", "GET").then(function (d) { return d.proposals; });
    }
    function tick() {
      if (!memory || !listeners.length) return;
      proposals().then(
        function (list) {
          list.forEach(function (p) {
            if (seen[p.id] === p.status) return;
            seen[p.id] = p.status;
            listeners.slice().forEach(function (fn) {
              try { fn(p); } catch (e) { /* a listener's error is its own */ }
            });
          });
        },
        function () {}
      );
    }

    return {
      PROTOCOL_VERSION: PROTOCOL_VERSION,
      discover: discover,
      connect: connect,
      status: status,
      disconnect: disconnect,
      isPaired: function () { return !!memory; },
      permissions: function () { return memory ? memory.permissions.slice() : []; },
      getBalances: function () { return authed("/connect/balances", "GET").then(function (d) { return d.balances; }); },
      quote: function (params) { return authed("/connect/quote", "POST", params); },
      propose: function (action, params) { return authed("/connect/propose", "POST", { action: action, params: params }); },
      proposals: proposals,
      onProposalStatus: function (fn) {
        listeners.push(fn);
        if (!timer) timer = setInterval(tick, pollMs);
        tick();
        return function () {
          listeners = listeners.filter(function (x) { return x !== fn; });
          if (!listeners.length && timer) { clearInterval(timer); timer = null; }
        };
      },
    };
  }

  /*
   * The WEB wallet (docs/wallet/v5-web-wallet.md): the wallet runs on its own origin; this
   * page embeds its panel in an iframe, or opens its window, and talks to it with postMessage.
   * Keys, the phrase and the password exist only inside the wallet origin; this page sees what
   * the user granted it there and can PROPOSE actions, which the user approves there.
   *
   *   var web = XLHWalletConnect.createWeb({ origin });   origin: the operator's wallet origin
   *   web.mountFrame(container) -> the iframe;  web.openWindow() -> the wallet window
   *   web.status(), connect({ permissions }), getBalances(), quote(p), propose(action, params),
   *   proposals(), onProposalStatus(fn), onEvent(fn), disconnect(), isPaired(), permissions()
   */
  var EMBED = "lathen-wallet-embed";
  var EMBED_VERSION = 1;
  var DEFAULT_WALLET_HOST = "wallet.lathens.org";
  function walletOrigin(options) {
    var cfg = (root.SITE_CONFIG && root.SITE_CONFIG.walletOrigin) || (root.XLHT && root.XLHT.operator && root.XLHT.operator.walletOrigin) || "";
    var text = options.origin || cfg || "https://" + DEFAULT_WALLET_HOST;
    try {
      var u = new URL(text);
      var loopback = u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost");
      if (u.protocol !== "https:" && !loopback) return null;
      return u.origin;
    } catch (e) {
      return null;
    }
  }
  function createWeb(options) {
    options = options || {};
    var origin = walletOrigin(options);
    var frame = null;
    var popup = null;
    var target = null; // the window the protocol currently talks to
    var seq = 0;
    var waiting = {};
    var listeners = [];
    var statusListeners = [];
    var last = { connected: false, permissions: [], wallet: "unknown", storage: "checking" };
    var seen = {};
    var helloTimer = null;

    function emit(name, data) {
      listeners.slice().forEach(function (fn) {
        try { fn(name, data); } catch (e) { /* listener's own error */ }
      });
    }
    function post(win, method, params, id) {
      win.postMessage({ lathen: EMBED, v: EMBED_VERSION, id: id, method: method, params: params || {} }, origin);
    }
    function request(method, params, timeoutMs) {
      if (!target) return Promise.reject(new Error("The wallet is not open"));
      var id = ++seq;
      return new Promise(function (resolve, reject) {
        var t = timeoutMs === 0 ? null : setTimeout(function () { delete waiting[id]; reject(new Error("The wallet did not answer")); }, timeoutMs || 15000);
        waiting[id] = { resolve: resolve, reject: reject, timer: t };
        post(target, method, params, id);
      });
    }
    function onMessage(e) {
      var d = e.data;
      if (e.origin !== origin || !d || d.lathen !== EMBED || d.v !== EMBED_VERSION) return;
      var fromFrame = frame && e.source === frame.contentWindow;
      var fromPopup = popup && e.source === popup;
      if (!fromFrame && !fromPopup) return;
      if (d.event === "ready" && fromPopup) return greet(popup);
      if (typeof d.re === "number" && waiting[d.re]) {
        var w = waiting[d.re];
        delete waiting[d.re];
        if (w.timer) clearTimeout(w.timer);
        if (d.ok) w.resolve(d.result);
        else w.reject(new Error(d.error || "Refused by the wallet"));
        return;
      }
      if (typeof d.event !== "string" || (fromFrame && target !== frame.contentWindow) || (fromPopup && target !== popup)) return;
      if (d.event === "state" && d.data) last = d.data;
      if (d.event === "proposal" && d.data && seen[d.data.id] !== d.data.status) {
        seen[d.data.id] = d.data.status;
        statusListeners.slice().forEach(function (fn) {
          try { fn(d.data); } catch (err) { /* listener's own error */ }
        });
      }
      emit(d.event, d.data);
    }
    root.addEventListener("message", onMessage);
    /** Says hello until the wallet window answers (it loads its configuration first). */
    function greet(win) {
      target = win;
      clearInterval(helloTimer);
      var tries = 0;
      var id = ++seq;
      waiting[id] = {
        resolve: function (s) { clearInterval(helloTimer); last = s; emit("state", s); },
        reject: function () { clearInterval(helloTimer); },
        timer: null,
      };
      helloTimer = setInterval(function () {
        if (++tries > 80 || !waiting[id]) return clearInterval(helloTimer);
        try { post(win, "hello", {}, id); } catch (e) { clearInterval(helloTimer); }
      }, 150);
      post(win, "hello", {}, id);
    }
    function mountFrame(container) {
      if (!origin) throw new Error("No wallet origin is configured");
      if (frame) return frame;
      frame = document.createElement("iframe");
      frame.className = "wp-frame";
      frame.title = "Lathen Wallet";
      frame.setAttribute("referrerpolicy", "no-referrer");
      frame.setAttribute("allow", "clipboard-write"); // the wallet's own Copy buttons; never read access
      frame.src = origin + "/embed.html";
      frame.addEventListener("load", function () { if (!popup || popup.closed) greet(frame.contentWindow); });
      container.append(frame);
      return frame;
    }
    /** Opens the wallet window (call from a click). Further requests go to it. */
    function openWindow() {
      if (!origin) throw new Error("No wallet origin is configured");
      if (popup && !popup.closed) {
        popup.focus();
        return popup;
      }
      popup = root.open(origin + "/popup.html", "lathen-wallet", "popup,width=460,height=720");
      if (!popup) throw new Error("The browser blocked the wallet window");
      var watch = setInterval(function () {
        if (popup && popup.closed) {
          clearInterval(watch);
          popup = null;
          if (frame) greet(frame.contentWindow);
          emit("window-closed", null);
        }
      }, 500);
      return popup;
    }
    return {
      kind: "web",
      origin: origin,
      mountFrame: mountFrame,
      openWindow: openWindow,
      usingWindow: function () { return !!popup && target === popup; },
      status: function () { return target ? request("status").then(function (s) { last = s; return s; }) : Promise.resolve(last); },
      state: function () { return last; },
      connect: function (opts) {
        return request("connect", { permissions: (opts && opts.permissions) || ["propose_transactions"] }, 0).then(function (r) {
          last.connected = !!r.connected;
          last.permissions = r.permissions || [];
          return r;
        });
      },
      disconnect: function () { return request("disconnect").then(function (r) { last.connected = false; last.permissions = []; return r; }); },
      isPaired: function () { return !!last.connected; },
      permissions: function () { return (last.permissions || []).slice(); },
      getBalances: function () { return request("balances"); },
      quote: function (params) { return request("quote", params); },
      propose: function (action, params) { return request("propose", { action: action, params: params }); },
      proposals: function () { return request("proposals"); },
      onProposalStatus: function (fn) {
        statusListeners.push(fn);
        return function () { statusListeners = statusListeners.filter(function (x) { return x !== fn; }); };
      },
      onEvent: function (fn) {
        listeners.push(fn);
        return function () { listeners = listeners.filter(function (x) { return x !== fn; }); };
      },
    };
  }

  root.XLHWalletConnect = Object.freeze({ create: create, createWeb: createWeb, SERVICE: SERVICE, PROTOCOL_VERSION: PROTOCOL_VERSION, EMBED_PROTOCOL: EMBED, EMBED_VERSION: EMBED_VERSION });
})(globalThis);
