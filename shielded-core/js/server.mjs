// Command-line entry point for the shielded node.
//
//   node js/server.mjs               proposer, ./.runtime, 127.0.0.1:4870
//   node js/server.mjs --follower    follower, ./.runtime, 127.0.0.1:4871
//
// All logic lives in node-core.mjs, which is side-effect-free to import.
// Importing THIS file is also side-effect-free: the node only starts when the
// file is the process entry point. See NODE_USAGE for the isolation flags
// (--state-dir, --port, LATHEN_STATE_DIR, ...).
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { createNode, resolveNodeConfig, NODE_USAGE } from "./node-core.mjs";
export { createNode, resolveNodeConfig, NODE_USAGE };

function isEntryPoint() {
  if (!process.argv[1]) return false;
  try {
    const a = fs.realpathSync(process.argv[1]),
      b = fs.realpathSync(fileURLToPath(import.meta.url));
    return process.platform === "win32"
      ? a.toLowerCase() === b.toLowerCase()
      : a === b;
  } catch {
    return false;
  }
}

if (isEntryPoint()) {
  let config;
  try {
    config = resolveNodeConfig(process.argv.slice(2), process.env);
  } catch (error) {
    console.error(`${error.message}\n${NODE_USAGE}`);
    process.exit(2);
  }
  if (config.help) {
    console.log(NODE_USAGE);
    process.exit(0);
  }
  let node;
  try {
    // `productionVerifier` is read by a statement v4 chain only (js/v4-node.mjs): the
    // genuine proof host named in LATHEN_PROOF_V4_HOST, checked against the genesis image
    // before anything is opened. A v1-v3 chain ignores it and keeps its own default.
    node = await createNode({ ...config, productionVerifier: true });
  } catch (error) {
    // For example a second proposer on a state directory that is in use.
    console.error(String(error?.message ?? error));
    process.exit(1);
  }
  const { host, port } = await node.listen();
  console.log(`Shielded ${config.role}: http://${host}:${port}`);
}
