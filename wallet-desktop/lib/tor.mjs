// The Tor client that ships with the app: its own process, its own folder, a SOCKS port on
// 127.0.0.1 chosen by the system. The program is checked against the hash pinned at build.
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";

const freePort = () =>
  new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });

export function createTor({ exe, sha256, dataDir, onChange, log }) {
  const t = { child: null, state: "off", progress: 0, text: "", port: 0, error: "" };
  const set = (p) => (Object.assign(t, p), onChange?.());
  const available = () => !!exe && fs.existsSync(exe);
  async function start() {
    if (t.child) return;
    if (!available()) throw Error("This build does not include Tor");
    if (sha256 && createHash("sha256").update(fs.readFileSync(exe)).digest("hex") !== sha256) throw Error("The Tor program was changed and will not be started");
    const port = await freePort();
    fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    const torrc = path.join(dataDir, "torrc"), q = (p) => JSON.stringify(p);
    fs.writeFileSync(torrc, [`DataDirectory ${q(path.join(dataDir, "data"))}`, `SocksPort 127.0.0.1:${port} IsolateDestAddr`, "ClientOnly 1", "AvoidDiskWrites 1", "Log notice stdout", "SafeLogging 1", `__OwningControllerProcess ${process.pid}`].join("\n") + "\n");
    set({ state: "starting", progress: 0, text: "Starting Tor", port, error: "" });
    const child = spawn(exe, ["-f", torrc, "--defaults-torrc", torrc + ".none", "--ignore-missing-torrc"], { windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    t.child = child;
    let rest = "";
    const read = (chunk) => {
      rest += chunk;
      const lines = rest.split(/\r?\n/);
      rest = lines.pop();
      for (const line of lines) {
        const m = /Bootstrapped (\d+)%[^:]*: (.+)$/.exec(line);
        if (m) {
          log(`Tor ${m[1]}%: ${m[2]}`);
          set({ progress: Number(m[1]), text: m[2], state: Number(m[1]) >= 100 ? "ready" : "starting" });
        } else if (/\[(warn|err)\]/.test(line)) log("Tor: " + line.replace(/^.*?\[(warn|err)\]\s*/, "").slice(0, 200));
      }
    };
    child.stdout.on("data", read);
    child.stderr.on("data", read);
    child.on("error", (e) => set({ state: "error", error: e.message }));
    child.on("exit", (code) => {
      if (t.child !== child) return;
      t.child = null;
      set({ state: t.state === "stopping" ? "off" : "error", port: 0, progress: 0, error: t.state === "stopping" ? "" : `Tor stopped (${code ?? "ended"})` });
    });
  }
  function stop() {
    if (!t.child) return Promise.resolve();
    const child = t.child;
    t.state = "stopping";
    return new Promise((resolve) => {
      const k = setTimeout(resolve, 4000);
      child.once("exit", () => (clearTimeout(k), resolve()));
      child.kill();
    });
  }
  return { start, stop, available, view: () => ({ available: available(), state: t.state, progress: t.progress, text: t.text, error: t.error }), get port() { return t.state === "ready" ? t.port : 0; } };
}
