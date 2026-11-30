#!/usr/bin/env node
// Lathen platform connector. Settings come from the environment or from connector.json beside this
// file (the environment wins). Node.js 20 or newer, no other packages.
//
//   LATHEN_RECEIVE_KEY_FILE   file with the receive-only key (default receive-only.key)
//   LATHEN_API_KEY            what your platform sends as "Authorization: Bearer ..." (made on first start)
//   LATHEN_WEBHOOK_URL        where payments are announced (optional)
//   LATHEN_WEBHOOK_SECRET     signs the announcements (made on first start)
//   LATHEN_NODE_URL           node to read the chain from; your own is best
//   LATHEN_HOST, LATHEN_PORT  where the API listens (default 127.0.0.1:8787)
//   LATHEN_STATE_DIR          data folder (default ./data)
import fs from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { createConnector } from "./connector.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url)), file = path.join(HERE, "connector.json");
const saved = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : {};
const get = (env, name, fallback) => process.env[env] ?? saved[name] ?? fallback;
const keyFile = path.resolve(HERE, get("LATHEN_RECEIVE_KEY_FILE", "receiveKeyFile", "receive-only.key"));
if (!fs.existsSync(keyFile)) {
  console.error(`Put your receive-only key in ${keyFile}\n(Lathen Wallet: Business, Connect your platform, Export receive-only key)`);
  process.exit(1);
}
let made = false;
for (const name of ["apiKey", "webhookSecret"]) if (!saved[name] && !process.env[name === "apiKey" ? "LATHEN_API_KEY" : "LATHEN_WEBHOOK_SECRET"]) {
  saved[name] = randomBytes(24).toString("hex");
  made = true;
}
if (made) fs.writeFileSync(file, JSON.stringify(saved, null, 2) + "\n", { mode: 0o600 });
const host = get("LATHEN_HOST", "host", "127.0.0.1"), port = Number(get("LATHEN_PORT", "port", 8787));
const connector = await createConnector({
  genesis: JSON.parse(fs.readFileSync(path.join(HERE, "genesis.json"), "utf8")), key: fs.readFileSync(keyFile, "utf8"), nodeUrl: get("LATHEN_NODE_URL", "nodeUrl", "https://node.lathens.org"),
  stateDir: path.resolve(HERE, get("LATHEN_STATE_DIR", "stateDir", "data")), apiKey: get("LATHEN_API_KEY", "apiKey"), webhookUrl: get("LATHEN_WEBHOOK_URL", "webhookUrl", ""), webhookSecret: get("LATHEN_WEBHOOK_SECRET", "webhookSecret", ""),
  log: (t) => console.log(new Date().toISOString(), t),
});
await connector.start({ host, port });
console.log(`Receiving at ${connector.address}\nAPI on http://${host}:${port}${made ? `\nYour API key and webhook secret are in ${file}` : ""}`);
if (!["127.0.0.1", "localhost", "::1"].includes(host)) console.log("The API is reachable from other computers: put HTTPS in front of it.");
for (const s of ["SIGINT", "SIGTERM"]) process.on(s, () => connector.stop().finally(() => process.exit(0)));
