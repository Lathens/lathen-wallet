// Minimal Chrome DevTools Protocol driver for the web wallet's real-browser tests: several
// browser contexts, pages, popups, out-of-process iframes and workers, real mouse and keyboard
// input (trusted events: needed for press-and-hold, the Storage Access API and window.open),
// and a log of console errors, exceptions, CSP reports and every network request.
// Built like terminal/tools/browser-smoke.mjs: Node built-ins only, throw-away profile,
// loopback-only name resolution, deadlines everywhere.
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { findBrowser } from "../../terminal/tools/browser-smoke.mjs";

export { findBrowser };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class Browser {
  static async launch({ browserPath = findBrowser(), headless = true, extraArgs = [] } = {}) {
    if (!browserPath) throw Error("No Chrome, Chromium or Edge executable was found");
    const b = new Browser();
    b.profile = mkdtempSync(join(tmpdir(), "xlh-wallet-browser-"));
    b.child = spawn(browserPath, [
      headless ? "--headless=new" : "--start-maximized", "--remote-debugging-port=0", "--user-data-dir=" + b.profile, "--no-first-run", "--no-default-browser-check",
      "--disable-extensions", "--disable-background-networking", "--disable-component-update", "--disable-default-apps", "--disable-sync", "--no-pings",
      "--disable-gpu", "--window-size=1300,950", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost", ...extraArgs, "about:blank",
    ], { stdio: "ignore", windowsHide: true });
    b.exited = new Promise((r) => b.child.once("exit", r));
    const portFile = join(b.profile, "DevToolsActivePort"), t0 = Date.now();
    while (!existsSync(portFile) || !readFileSync(portFile, "utf8").includes("\n")) {
      if (Date.now() - t0 > 20000) throw Error("The browser did not open a debugging port");
      await sleep(100);
    }
    const [port, path] = readFileSync(portFile, "utf8").split("\n");
    b.socket = new WebSocket(`ws://127.0.0.1:${port}${path.trim()}`);
    await new Promise((resolve, reject) => {
      b.socket.addEventListener("open", resolve, { once: true });
      b.socket.addEventListener("error", () => reject(Error("DevTools socket failed")), { once: true });
    });
    b.version = null;
    b.seq = 0;
    b.pending = new Map();
    b.sessions = new Map(); // sessionId -> { targetId, type, url, parent, page }
    b.log = { errors: [], warnings: [], requests: [], csp: [] };
    b.listeners = new Set();
    b.socket.addEventListener("message", (ev) => b.#onMessage(JSON.parse(ev.data)));
    await b.send("Target.setDiscoverTargets", { discover: true });
    await b.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true });
    return b;
  }
  send(method, params = {}, sessionId) {
    const id = ++this.seq;
    return Promise.race([
      new Promise((resolve, reject) => {
        this.pending.set(id, { resolve, reject, method });
        this.socket.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
      }),
      sleep(30000).then(() => {
        this.pending.delete(id);
        throw Error(`DevTools call ${method} timed out`);
      }),
    ]);
  }
  async #attached(p) {
    const { sessionId, targetInfo } = p,
      parent = p.parentSession ?? null;
    this.sessions.set(sessionId, { targetId: targetInfo.targetId, type: targetInfo.type, url: targetInfo.url, parent, openerId: targetInfo.openerId ?? null });
    const s = sessionId;
    try {
      await this.send("Runtime.enable", {}, s);
      if (["page", "iframe"].includes(targetInfo.type)) {
        await this.send("Log.enable", {}, s);
        await this.send("Network.enable", {}, s);
        await this.send("Page.enable", {}, s);
      }
      if (["page", "iframe", "worker"].includes(targetInfo.type)) await this.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }, s);
      await this.send("Runtime.runIfWaitingForDebugger", {}, s).catch(() => {});
    } catch {
      /* the target may already be gone */
    }
    for (const fn of this.listeners) fn("attached", { sessionId, ...this.sessions.get(sessionId) });
  }
  #onMessage(m) {
    if (m.id && this.pending.has(m.id)) {
      const c = this.pending.get(m.id);
      this.pending.delete(m.id);
      return m.error ? c.reject(Error(`${c.method}: ${m.error.message}`)) : c.resolve(m.result);
    }
    const p = m.params || {},
      where = this.sessions.get(m.sessionId)?.url ?? "browser",
      internal = /^(chrome|chrome-extension|devtools):/.test(where);
    if (m.method === "Target.attachedToTarget") this.#attached({ ...p, parentSession: m.sessionId });
    else if (m.method === "Target.targetInfoChanged") {
      for (const s of this.sessions.values()) if (s.targetId === p.targetInfo.targetId) s.url = p.targetInfo.url;
    } else if (m.method === "Target.detachedFromTarget") this.sessions.delete(p.sessionId);
    else if (internal) {
      /* the browser's own components: not under test */
    } else if (m.method === "Runtime.consoleAPICalled") {
      const line = `[${where}] console.${p.type}: ` + (p.args || []).map((a) => a.value ?? a.description ?? a.type).join(" ");
      if (p.type === "error" || p.type === "assert") this.log.errors.push(line);
      else if (p.type === "warning") this.log.warnings.push(line);
    } else if (m.method === "Runtime.exceptionThrown") this.log.errors.push(`[${where}] uncaught: ` + (p.exceptionDetails?.exception?.description ?? p.exceptionDetails?.text));
    else if (m.method === "Log.entryAdded") {
      const line = `[${where}] log.${p.entry.level} [${p.entry.source}]: ${p.entry.text}${p.entry.url ? " (" + p.entry.url + ")" : ""}`;
      if (/Content Security Policy|Content-Security-Policy|frame-ancestors/i.test(p.entry.text)) this.log.csp.push(line);
      if (p.entry.level === "error") this.log.errors.push(line);
      else if (p.entry.level === "warning") this.log.warnings.push(line);
    } else if (m.method === "Network.requestWillBeSent") this.log.requests.push(p.request.url);
    for (const fn of this.listeners) fn(m.method, { ...p, sessionId: m.sessionId });
  }
  async newContext() {
    return (await this.send("Target.createBrowserContext", { disposeOnDetach: true })).browserContextId;
  }
  /** Opens a page in a context and returns a Page bound to its session. */
  async open(url, browserContextId) {
    const { targetId } = await this.send("Target.createTarget", { url: "about:blank", ...(browserContextId ? { browserContextId } : {}) });
    const sessionId = await this.waitFor(() => [...this.sessions.entries()].find(([, s]) => s.targetId === targetId)?.[0]);
    const page = new Page(this, sessionId, targetId);
    await this.send("Page.navigate", { url }, sessionId);
    await page.waitFor(`document.readyState === "complete" && location.href.startsWith(${JSON.stringify(url.split("#")[0])})`);
    return page;
  }
  /** A page opened by another page (window.open). */
  async popupOf(page, urlPrefix, timeoutMs = 15000) {
    const sessionId = await this.waitFor(() => [...this.sessions.entries()].find(([, s]) => s.type === "page" && s.openerId === page.targetId && s.url.startsWith(urlPrefix))?.[0], timeoutMs);
    const p = new Page(this, sessionId, this.sessions.get(sessionId).targetId);
    await p.waitFor(`document.readyState === "complete"`);
    return p;
  }
  async waitFor(fn, timeoutMs = 15000) {
    const t0 = Date.now();
    for (;;) {
      const v = await fn();
      if (v) return v;
      if (Date.now() - t0 > timeoutMs) throw Error("Timed out waiting");
      await sleep(100);
    }
  }
  async close() {
    try {
      await this.send("Browser.close");
    } catch {
      /* already closing */
    }
    try {
      this.socket.close();
    } catch {
      /* closed */
    }
    const gone = await Promise.race([this.exited.then(() => true), sleep(5000).then(() => false)]);
    if (!gone) this.child.kill();
    for (let i = 0; i < 20; i++)
      try {
        rmSync(this.profile, { recursive: true, force: true });
        break;
      } catch {
        await sleep(250);
      }
  }
}

export class Page {
  constructor(browser, sessionId, targetId) {
    Object.assign(this, { browser, sessionId, targetId });
  }
  send(method, params) {
    return this.browser.send(method, params, this.sessionId);
  }
  async evaluate(expression, { session = this.sessionId, contextId, userGesture = false } = {}) {
    const r = await this.browser.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true, userGesture, ...(contextId ? { contextId } : {}) }, session);
    if (r.exceptionDetails) throw Error("Evaluation failed: " + (r.exceptionDetails.exception?.description ?? r.exceptionDetails.text));
    return r.result.value;
  }
  async waitFor(expression, { timeoutMs = 20000, frame } = {}) {
    const t0 = Date.now();
    let last;
    for (;;) {
      try {
        last = frame ? await this.inFrame(frame, expression) : await this.evaluate(expression);
        if (last) return last;
      } catch (e) {
        last = e.message;
      }
      if (Date.now() - t0 > timeoutMs) throw Error(`Timed out waiting for ${expression.slice(0, 120)} (last: ${String(last).slice(0, 200)})`);
      await sleep(120);
    }
  }
  /** Evaluates in the iframe whose URL starts with `prefix` (in-process or out-of-process). */
  async inFrame(prefix, expression) {
    for (const [sid, s] of this.browser.sessions)
      if (s.type === "iframe" && s.url.startsWith(prefix) && this.#descends(s)) return this.evaluate(expression, { session: sid });
    const tree = await this.send("Page.getFrameTree");
    const find = (n) => (n.frame.url.startsWith(prefix) && n.frame.parentId ? n.frame : (n.childFrames ?? []).map(find).find(Boolean));
    const frame = find(tree.frameTree);
    if (!frame) throw Error(`no frame ${prefix}`);
    const { executionContextId } = await this.send("Page.createIsolatedWorld", { frameId: frame.id, worldName: "test" });
    return this.evaluate(expression, { contextId: executionContextId });
  }
  #descends(s) {
    for (let cur = s; cur; cur = this.browser.sessions.get(cur.parent)) if (cur.parent === this.sessionId) return true;
    return false;
  }
  /** Page coordinates of the centre of `selector`, inside an optional frame. */
  async center(selector, frame) {
    const rect = `(() => { const n = document.querySelector(${JSON.stringify(selector)}); if (!n) return null; n.scrollIntoView({ block: "center" }); const r = n.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`;
    const inner = frame ? await this.inFrame(frame, rect) : await this.evaluate(rect);
    if (!inner) throw Error(`no element ${selector}`);
    if (!frame) return inner;
    const box = await this.evaluate(`(() => { const f = [...document.querySelectorAll("iframe")].find((f) => f.src.startsWith(${JSON.stringify(frame)})); const r = f.getBoundingClientRect(); return { x: r.x, y: r.y }; })()`);
    return { x: box.x + inner.x, y: box.y + inner.y };
  }
  // Chrome drops input to a frame whose content changed a moment ago (a clickjacking
  // intervention), so a click into a frame first lets it settle, as a person would.
  // `opensWindow`: the click calls window.open; Chrome acknowledges that mouse event only
  // after the new window exists, so the release is sent without waiting for its answer.
  async click(selector, { frame, holdMs = 0, settleMs = frame ? 1200 : 0, opensWindow = false } = {}) {
    await this.waitFor(`!!document.querySelector(${JSON.stringify(selector)})`, { frame });
    if (settleMs) await sleep(settleMs);
    const { x, y } = await this.center(selector, frame);
    await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
    await this.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 });
    if (holdMs) await sleep(holdMs);
    const release = this.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 });
    if (opensWindow) release.catch(() => {});
    else await release;
  }
  async type(selector, text, { frame } = {}) {
    // A frame that has just rendered may not take input yet: click until the field has focus.
    const focused = `document.activeElement === document.querySelector(${JSON.stringify(selector)})`;
    for (let i = 0; i < 20; i++) {
      await this.click(selector, { frame });
      if (frame ? await this.inFrame(frame, focused) : await this.evaluate(focused)) break;
      await sleep(250);
    }
    await this.send("Input.insertText", { text });
  }
  text(selector, { frame } = {}) {
    const expr = `(() => { const n = document.querySelector(${JSON.stringify(selector)}); return n ? n.textContent.trim() : null; })()`;
    return frame ? this.inFrame(frame, expr) : this.evaluate(expr);
  }
}
