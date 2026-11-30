// Statement v4 wallet: terminal procedures. Passphrases are handled here, never by the page.
//
//   node js/wallet-v4-cli.mjs create  --genesis <file> --state-dir <store> --name <name>
//   node js/wallet-v4-cli.mjs card    --genesis <file> --state-dir <store>
//   node js/wallet-v4-cli.mjs backup  --genesis <file> --state-dir <store> --out <file>
//   node js/wallet-v4-cli.mjs restore --genesis <file> --state-dir <new store> --in <file>
//
// The wallet service itself is `node js/wallet-server.mjs --genesis <v4 genesis> ...`, which
// calls openWalletV4ForService below.
//
// A passphrase is read from the terminal without echo. For unattended starts it may be put
// in a file readable only by the operator and named in LATHEN_WALLET_PASSPHRASE_FILE (first
// line; the backup passphrase: LATHEN_BACKUP_PASSPHRASE_FILE). It is never taken from a
// command-line argument and never printed. There is no option here for an unencrypted store.
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { WalletV4 } from "./wallet-v4.mjs";
import {
  createStoreV4,
  openStoreV4,
  importBackupV4,
  encodeReceivingCardV4,
  STORE_FILES_V4,
} from "./wallet-v4-keys.mjs";

/** Reads a passphrase: from the named file variable if set, otherwise from the terminal, hidden. */
export async function readPassphrase(prompt, { env = process.env, variable = "LATHEN_WALLET_PASSPHRASE_FILE", input = process.stdin, output = process.stderr } = {}) {
  const file = env[variable];
  if (file) {
    if (fs.statSync(file).size > 4096) throw Error("Passphrase file is too large");
    const text = fs.readFileSync(file, "utf8").split(/\r?\n/)[0];
    if (!text) throw Error("Passphrase file is empty");
    return text;
  }
  if (!input.isTTY)
    throw Error(`A passphrase is required: run this in a terminal, or name a protected file in ${variable}`);
  const rl = readline.createInterface({ input, output, terminal: true });
  // Nothing typed is echoed.
  rl._writeToOutput = () => {};
  output.write(prompt);
  try {
    return await new Promise((resolve) => rl.question("", resolve));
  } finally {
    rl.close();
    output.write("\n");
  }
}

/** Opens the store named by the service options and returns an initialised WalletV4. */
export async function openWalletV4ForService({ genesis, directory, options, env = process.env }) {
  if (!fs.existsSync(path.join(directory, STORE_FILES_V4.meta)))
    throw Error(
      `No statement v4 wallet store in ${directory}. Create one first: node js/wallet-v4-cli.mjs create --genesis <file> --state-dir <store> --name <name>`,
    );
  const passphrase = await readPassphrase("Wallet passphrase: ", { env }),
    store = openStoreV4({ directory, genesis, passphrase }),
    w = options.wallet ?? {};
  return new WalletV4({
    genesis,
    store,
    ...(w.node ? { node: w.node } : {}),
    ...(w.checkNode ? { checkNode: w.checkNode, checkNodeRequired: w.checkNodeRequired !== false } : {}),
  }).init();
}

function parse(argv) {
  const [command, ...rest] = argv,
    flags = {};
  for (let i = 0; i < rest.length; i += 2) {
    if (!["--genesis", "--state-dir", "--name", "--out", "--in"].includes(rest[i]) || rest[i + 1] === undefined)
      throw Error(`Unknown or incomplete option ${rest[i]}`);
    flags[rest[i].slice(2)] = rest[i + 1];
  }
  return { command, flags };
}
const USAGE = `Usage:
  node js/wallet-v4-cli.mjs create  --genesis <file> --state-dir <store> --name <name>
  node js/wallet-v4-cli.mjs card    --genesis <file> --state-dir <store>
  node js/wallet-v4-cli.mjs backup  --genesis <file> --state-dir <store> --out <file>
  node js/wallet-v4-cli.mjs restore --genesis <file> --state-dir <new store> --in <file>
create and restore refuse a non-empty directory; backup refuses to overwrite <file>.`;

export async function main(argv, { env = process.env, log = console.log } = {}) {
  const { command, flags } = parse(argv);
  if (!flags.genesis || !flags["state-dir"]) throw Error(USAGE);
  const genesis = JSON.parse(fs.readFileSync(flags.genesis, "utf8")),
    directory = path.resolve(flags["state-dir"]);
  if (genesis?.version !== 4) throw Error("This tool is for a statement v4 genesis document");
  if (command === "create") {
    if (!flags.name) throw Error(USAGE);
    const first = await readPassphrase("New wallet passphrase (at least 12 characters): ", { env });
    if (!env.LATHEN_WALLET_PASSPHRASE_FILE && first !== (await readPassphrase("Repeat the passphrase: ", { env })))
      throw Error("The two passphrases differ; nothing was created");
    const store = createStoreV4({ directory, genesis, name: flags.name, passphrase: first });
    log(`Created wallet "${store.name}" in ${directory}`);
    log("There is no recovery without the passphrase. Make an encrypted backup now (backup command).");
    log(`Receiving card (public):\n${encodeReceivingCardV4(store.card())}`);
  } else if (command === "card") {
    const store = openStoreV4({ directory, genesis, passphrase: await readPassphrase("Wallet passphrase: ", { env }) });
    log(encodeReceivingCardV4(store.card()));
  } else if (command === "backup") {
    if (!flags.out) throw Error(USAGE);
    const store = openStoreV4({ directory, genesis, passphrase: await readPassphrase("Wallet passphrase: ", { env }) }),
      wallet = await new WalletV4({ genesis, store, prover: async () => null, verifier: async () => null, market: null }).init(),
      backup = wallet.exportBackup(
        await readPassphrase("Backup passphrase (at least 12 characters): ", { env, variable: "LATHEN_BACKUP_PASSPHRASE_FILE" }),
      );
    fs.writeFileSync(flags.out, backup, { flag: "wx", mode: 0o600 });
    log(`Encrypted backup written to ${flags.out} (${backup.length} bytes).`);
    log("It holds the keys and private records, not the notes: a restored wallet rescans the chain.");
  } else if (command === "restore") {
    if (!flags.in) throw Error(USAGE);
    const backup = fs.readFileSync(flags.in),
      passphrase = await readPassphrase("Backup passphrase: ", { env, variable: "LATHEN_BACKUP_PASSPHRASE_FILE" }),
      newPassphrase = await readPassphrase("Passphrase for the restored store (at least 12 characters): ", { env }),
      { store, records } = importBackupV4({ backup, passphrase, directory, genesis, newPassphrase });
    // Writes the private records into the new store; notes are rebuilt by the first sync.
    await new WalletV4({ genesis, store, records, prover: async () => null, verifier: async () => null, market: null }).init();
    log(`Restored wallet "${store.name}" into ${directory}. Start the wallet service and synchronize to rescan the chain.`);
  } else throw Error(USAGE);
}

const entry = process.argv[1] ? path.resolve(process.argv[1]) : "";
if (entry && entry.toLowerCase() === path.resolve(fileURLToPath(import.meta.url)).toLowerCase())
  main(process.argv.slice(2)).catch((error) => {
    console.error(String(error?.message ?? error));
    process.exit(1);
  });
