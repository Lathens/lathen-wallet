/*
 * Headless-browser smoke check for the terminal page, driven over the Chrome
 * DevTools protocol with Node built-ins only (child_process, fetch, WebSocket).
 *
 *   findBrowser()                    -> path of a local Chrome / Chromium / Edge, or null
 *   runBrowserSmoke({ url, ... })    -> what the page rendered and what it logged
 *
 * The browser is started headless with a throw-away profile in the OS temp
 * directory, background networking switched off and name resolution mapped to
 * nothing except loopback, so it can only reach the local servers under test.
 * The process is always terminated and the profile removed before returning.
 *
 * Nothing here can wait forever: every DevTools call, every HTTP call to the
 * browser and the whole run have deadlines, a dead browser or socket rejects
 * all pending calls at once, and the browser is killed when the run overruns.
 */
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CANDIDATES = [
  process.env.CHROME_PATH,
  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
  "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
  "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome",
  "/usr/bin/google-chrome-stable",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
];

export function findBrowser() {
  for (const candidate of CANDIDATES) if (candidate && existsSync(candidate)) return candidate;
  return null;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** What the page shows, read from the DOM and the chart canvas. */
const SNAPSHOT = `(() => {
  const text = (id) => { const n = document.getElementById(id); return n ? n.textContent.trim() : null; };
  const chart = document.getElementById("chart");
  const canvas = chart && chart.querySelector("canvas");
  let painted = 0;
  if (canvas && canvas.width && canvas.height) {
    const data = canvas.getContext("2d").getImageData(0, 0, canvas.width, canvas.height).data;
    for (let i = 3; i < data.length; i += 4) if (data[i]) painted++;
  }
  const chip = document.getElementById("sourceChip");
  const banner = document.getElementById("banner");
  return JSON.stringify({
    chip: text("sourceChipText"),
    health: chip ? chip.dataset.health || null : null,
    bannerKind: banner ? banner.dataset.kind || null : null,
    bannerTag: text("bannerTag"),
    bannerText: text("bannerText"),
    footStatus: text("footStatus"),
    pairTitle: text("pairTitle"),
    pairRows: document.querySelectorAll("#pairList .pair-row").length,
    chartPhase: chart ? chart.dataset.phase || null : null,
    candles: chart ? Number(chart.dataset.candles || 0) : 0,
    canvas: canvas ? { width: canvas.width, height: canvas.height, painted } : null,
    legend: chart && chart.querySelector(".chart-legend") ? chart.querySelector(".chart-legend").textContent.trim() : null,
    chartNote: chart && chart.querySelector(".chart-note") ? chart.querySelector(".chart-note").textContent.trim() : null,
    tapeRows: document.querySelectorAll("#tapeBody tr").length,
    tapeFirstRow: document.querySelector("#tapeBody tr") ? document.querySelector("#tapeBody tr").textContent.trim() : null,
    // Launch-pool view.
    view: document.body.dataset.view || null,
    pools: (() => {
      const node = document.getElementById("poolChart");
      const c = node && node.querySelector("canvas");
      let drawn = 0;
      if (c && c.width && c.height) {
        const data = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
        for (let i = 3; i < data.length; i += 4) if (data[i]) drawn++;
      }
      const link = document.getElementById("poolHandoff");
      const status = document.getElementById("poolTicketStatus");
      const quote = document.getElementById("poolQuote");
      return {
        tag: text("poolsTag"),
        notice: text("poolsNotice"),
        listState: text("poolsState"),
        rows: [...document.querySelectorAll("#poolList .pair-row")].map((n) => n.textContent.trim()),
        title: text("poolTitle"),
        price: text("poolPrice"),
        progress: text("poolProgressText"),
        chartPhase: node ? node.dataset.phase || null : null,
        candles: node ? Number(node.dataset.candles || 0) : 0,
        canvas: c ? { width: c.width, height: c.height, painted: drawn } : null,
        legend: node && node.querySelector(".chart-legend") ? node.querySelector(".chart-legend").textContent.trim() : null,
        tapeRows: document.querySelectorAll("#poolTapeBody tr").length,
        tapeFirstRow: document.querySelector("#poolTapeBody tr") ? document.querySelector("#poolTapeBody tr").textContent.trim() : null,
        tapeTip: text("poolTapeTip"),
        quoteState: quote ? quote.dataset.state || null : null,
        quote: text("poolQuote"),
        quoteBasis: text("poolQuoteBasis"),
        ticketTag: text("poolTicketTag"),
        handoffHref: link ? link.getAttribute("href") : null,
        handoffHidden: link ? link.hidden : null,
        handoffNote: text("poolHandoffNote"),
        ticketStatus: status && !status.hidden ? status.textContent.trim() : null,
        publicStatus: text("poolPublicStatus"),
      };
    })(),
  });
})()`;

/**
 * Loads `url` and waits until `ready(snapshot)` holds (default: a chart with
 * candles and a populated tape), or until `timeoutMs`.
 * Returns { ok, snapshot, errors, warnings, requests, browser }.
 * `errors` holds console errors, uncaught exceptions and browser-level error
 * log entries (failed loads, CORS refusals, CSP violations).
 *
 * `act` (optional) is a JavaScript expression evaluated in the page once
 * `ready` holds, for example to type into a form; the run then waits until
 * `readyAfter(snapshot)` holds as well. `during` (optional) is an async
 * function called between the two, with the first snapshot (used to make
 * something happen on the server while the page is open). `evaluate` (optional) is
 * an expression evaluated at the very end; its value is returned as `evaluated`.
 */
export async function runBrowserSmoke({
  url,
  browserPath = findBrowser(),
  ready = (s) => s.chartPhase === "ready" && s.candles > 0 && s.tapeRows > 0 && s.canvas && s.canvas.painted > 0,
  act = null,
  during = null,
  readyAfter = () => true,
  evaluate = null,
  timeoutMs = 30000,
  settleMs = 400,
  callTimeoutMs = 15000,
  hardTimeoutMs = timeoutMs + 90000,
} = {}) {
  if (!browserPath) throw new Error("No Chrome, Chromium or Edge executable was found");
  const profile = mkdtempSync(join(tmpdir(), "xlh-terminal-smoke-"));
  const child = spawn(
    browserPath,
    [
      "--headless=new",
      "--remote-debugging-port=0",
      "--user-data-dir=" + profile,
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-extensions",
      "--disable-background-networking",
      "--disable-component-update",
      "--disable-default-apps",
      "--disable-domain-reliability",
      "--disable-sync",
      "--no-pings",
      "--metrics-recording-only",
      "--disable-gpu",
      "--window-size=1400,1000",
      // Nothing but loopback resolves: the page cannot reach an outside host.
      "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
      "about:blank",
    ],
    { stdio: "ignore", windowsHide: true },
  );
  const exited = new Promise((resolve) => child.once("exit", resolve));
  let socket = null;
  let watchdog = null;
  const pending = new Map();
  const failPending = (why) => {
    for (const { reject } of pending.values()) reject(new Error(why));
    pending.clear();
  };
  child.once("exit", () => failPending("The browser exited"));
  const overall = new Promise((_, reject) => {
    watchdog = setTimeout(() => {
      failPending("The browser smoke run exceeded its deadline");
      child.kill();
      reject(new Error("The browser smoke run exceeded its overall deadline of " + hardTimeoutMs + " ms"));
    }, hardTimeoutMs);
  });
  overall.catch(() => {});
  const bounded = (promise, ms, what) =>
    Promise.race([promise, new Promise((_, reject) => setTimeout(() => reject(new Error(what + " did not finish within " + ms + " ms")), ms).unref())]);
  try {
    return await Promise.race([run(), overall]);
  } finally {
    clearTimeout(watchdog);
    failPending("The browser smoke run ended");
    await cleanup();
  }

  async function run() {
    // The browser writes its debugging port to this file once it listens.
    const portFile = join(profile, "DevToolsActivePort");
    const started = Date.now();
    while (!existsSync(portFile) || !readFileSync(portFile, "utf8").includes("\n")) {
      if (Date.now() - started > 20000) throw new Error("The browser did not open a debugging port");
      await sleep(100);
    }
    const port = Number(readFileSync(portFile, "utf8").split("\n")[0]);
    const base = "http://127.0.0.1:" + port;
    const version = await (await fetch(base + "/json/version", { signal: AbortSignal.timeout(callTimeoutMs) })).json();
    const target = await (await fetch(base + "/json/new?about:blank", { method: "PUT", signal: AbortSignal.timeout(callTimeoutMs) })).json();

    socket = new WebSocket(target.webSocketDebuggerUrl);
    await bounded(
      new Promise((resolve, reject) => {
        socket.addEventListener("open", resolve, { once: true });
        socket.addEventListener("error", () => reject(new Error("DevTools socket failed")), { once: true });
      }),
      callTimeoutMs,
      "Opening the DevTools socket",
    );
    socket.addEventListener("close", () => failPending("The DevTools socket closed"));
    const errors = [];
    const warnings = [];
    const requests = [];
    let nextId = 0;
    const describe = (arg) => (arg.value !== undefined ? String(arg.value) : arg.description || arg.type);
    socket.addEventListener("message", (event) => {
      const message = JSON.parse(event.data);
      if (message.id && pending.has(message.id)) {
        const { resolve, reject } = pending.get(message.id);
        pending.delete(message.id);
        if (message.error) reject(new Error(message.error.message));
        else resolve(message.result);
        return;
      }
      const p = message.params || {};
      if (message.method === "Runtime.consoleAPICalled") {
        const line = "console." + p.type + ": " + (p.args || []).map(describe).join(" ");
        if (p.type === "error" || p.type === "assert") errors.push(line);
        else if (p.type === "warning") warnings.push(line);
      } else if (message.method === "Runtime.exceptionThrown") {
        const d = p.exceptionDetails || {};
        errors.push("uncaught: " + ((d.exception && d.exception.description) || d.text || "exception"));
      } else if (message.method === "Log.entryAdded") {
        const line = "log." + p.entry.level + " [" + p.entry.source + "]: " + p.entry.text + (p.entry.url ? " (" + p.entry.url + ")" : "");
        if (p.entry.level === "error") errors.push(line);
        else if (p.entry.level === "warning") warnings.push(line);
      } else if (message.method === "Network.requestWillBeSent") {
        requests.push(p.request.url);
      } else if (message.method === "Network.loadingFailed") {
        errors.push("network: " + (p.errorText || "load failed") + (p.blockedReason ? " (" + p.blockedReason + ")" : ""));
      }
    });
    const send = (method, params = {}) => {
      const id = ++nextId;
      const call = new Promise((resolve, reject) => {
        pending.set(id, { resolve, reject });
        try {
          socket.send(JSON.stringify({ id, method, params }));
        } catch (error) {
          pending.delete(id);
          reject(error);
        }
      });
      return bounded(call, callTimeoutMs, "DevTools call " + method).catch((error) => {
        pending.delete(id);
        throw error;
      });
    };
    const snapshot = async () => {
      const result = await send("Runtime.evaluate", { expression: SNAPSHOT, returnByValue: true });
      if (result.exceptionDetails) throw new Error("Snapshot failed: " + result.exceptionDetails.text);
      return JSON.parse(result.result.value);
    };

    await send("Runtime.enable");
    await send("Log.enable");
    await send("Network.enable");
    await send("Page.enable");
    await send("Page.navigate", { url });

    let state = null;
    let ok = false;
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      await sleep(150);
      try {
        state = await snapshot();
      } catch {
        continue; // the document is still being replaced by the navigation
      }
      if (ready(state)) {
        ok = true;
        break;
      }
    }
    if (ok) {
      // Let a poll cycle's worth of rendering and any late console output land.
      await sleep(settleMs);
      state = await snapshot();
      ok = ready(state);
    }
    const first = state;
    if (ok && (act || during)) {
      if (during) await bounded(Promise.resolve(during(first)), 60000, "The during hook");
      if (act) {
        const result = await send("Runtime.evaluate", { expression: act, returnByValue: true, awaitPromise: true });
        if (result.exceptionDetails) throw new Error("Page action failed: " + result.exceptionDetails.text);
      }
      ok = false;
      while (Date.now() < deadline) {
        await sleep(150);
        state = await snapshot();
        if (readyAfter(state, first)) {
          ok = true;
          break;
        }
      }
      if (ok) {
        await sleep(settleMs);
        state = await snapshot();
      }
    }
    // Optional: one more expression, evaluated last; its JSON-serialisable value is returned
    // as `evaluated` (used to read a page other than the terminal, such as the wallet page).
    let evaluated;
    if (evaluate) {
      const result = await send("Runtime.evaluate", { expression: evaluate, returnByValue: true, awaitPromise: true });
      if (result.exceptionDetails) throw new Error("Page evaluation failed: " + result.exceptionDetails.text);
      evaluated = result.result.value;
    }
    await send("Browser.close").catch(() => {});
    return { ok, snapshot: state, first, errors, warnings, requests, browser: version.Browser, evaluated };
  }

  async function cleanup() {
    try {
      if (socket) socket.close();
    } catch {
      /* already closed */
    }
    const gone = await Promise.race([exited.then(() => true), sleep(5000).then(() => false)]);
    if (!gone) {
      child.kill();
      await Promise.race([exited, sleep(5000)]);
    }
    // The profile can stay locked for a moment after the process exits.
    for (let i = 0; i < 20; i++) {
      try {
        rmSync(profile, { recursive: true, force: true });
        break;
      } catch {
        await sleep(250);
      }
    }
  }
}
