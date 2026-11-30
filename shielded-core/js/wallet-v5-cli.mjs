// The downloadable v5 wallet: terminal procedures and the service.
//
//   node js/wallet-v5-cli.mjs create        --dir <store> [--name <n>] [--phrase-out <file>]
//   node js/wallet-v5-cli.mjs restore       --dir <store> [--name <n>]        (phrase from LATHEN_WALLET_PHRASE_FILE or the terminal)
//   node js/wallet-v5-cli.mjs receiving-key --dir <store> [--out <file>]     public data for a genesis allocation (treasury)
//   node js/wallet-v5-cli.mjs card          --dir <store> --genesis <file>
//   node js/wallet-v5-cli.mjs backup        --dir <store> --out <file> [--genesis <file>]
//   node js/wallet-v5-cli.mjs import-backup --dir <new store> --in <file>
//   node js/wallet-v5-cli.mjs serve         --dir <store> --genesis <file> --node <url> [--port 4872] [--connect-origins a,b]
//
// Non-interactive use (launch tooling): the passphrase is the first line of the file named in
// LATHEN_WALLET_PASSPHRASE_FILE (backup passphrase: LATHEN_BACKUP_PASSPHRASE_FILE; an existing
// phrase to restore: LATHEN_WALLET_PHRASE_FILE). `create --phrase-out <file>` writes the new
// phrase to a new file (mode 0600) instead of the terminal. Secrets are never taken from a
// command-line argument and never logged. The prover module: LATHEN_V5_PROVER.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readPassphrase } from "./wallet-v4-cli.mjs";
import { createStoreV5, openPhrase, openWalletV5, exportReceivingKey, readMeta } from "./wallet-v5-node.mjs";
import { vault, platformRandom, keysFromPhrase, unlockWallet, makeHttp } from "./wallet-core/index.mjs";
import { createWalletGatewayV5 } from "./wallet-v5-gateway.mjs";

const OPTIONS = ["--dir", "--name", "--phrase-out", "--out", "--in", "--genesis", "--node", "--port", "--connect-origins"];
function parse(argv) {
  const [command, ...rest] = argv,
    flags = {};
  for (let i = 0; i < rest.length; i += 2) {
    if (!OPTIONS.includes(rest[i]) || rest[i + 1] === undefined) throw Error(`Unknown or incomplete option ${rest[i]}`);
    flags[rest[i].slice(2)] = rest[i + 1];
  }
  return { command, flags };
}
const USAGE = "Usage: see the header of js/wallet-v5-cli.mjs";
const readGenesis = (file) => {
  const g = JSON.parse(fs.readFileSync(file, "utf8"));
  if (g?.version !== 5) throw Error("This tool is for a v5 genesis document");
  return g;
};
async function newPassphrase(env) {
  const first = await readPassphrase("New wallet passphrase (at least 10 characters): ", { env });
  if (!env.LATHEN_WALLET_PASSPHRASE_FILE && first !== (await readPassphrase("Repeat the passphrase: ", { env }))) throw Error("The two passphrases differ; nothing was created");
  return first;
}

export async function main(argv, { env = process.env, log = console.log } = {}) {
  const { command, flags } = parse(argv);
  if (!flags.dir) throw Error(USAGE);
  const directory = path.resolve(flags.dir);
  if (command === "create") {
    const passphrase = await newPassphrase(env),
      created = await createStoreV5({ directory, passphrase, name: flags.name ?? "" });
    if (flags["phrase-out"]) {
      fs.writeFileSync(flags["phrase-out"], created.phrase + "\n", { flag: "wx", mode: 0o600 });
      log(`Created wallet ${created.walletId} in ${directory}. Its recovery phrase was written to ${flags["phrase-out"]}; move it offline.`);
    } else {
      log(`Created wallet ${created.walletId} in ${directory}.`);
      log("Write down these 24 words in order. They restore this wallet here and in the web wallet:");
      log(created.phrase);
    }
  } else if (command === "restore") {
    const file = env.LATHEN_WALLET_PHRASE_FILE,
      words = file ? fs.readFileSync(file, "utf8").trim() : await readPassphrase("Recovery phrase (24 words): ", { env: {}, variable: "-" }),
      created = await createStoreV5({ directory, passphrase: await newPassphrase(env), phrase: words, name: flags.name ?? "" });
    log(`Restored wallet ${created.walletId} into ${directory}. The first synchronisation rescans the chain.`);
  } else if (command === "receiving-key") {
    const key = await exportReceivingKey(directory, await readPassphrase("Wallet passphrase: ", { env }));
    if (flags.out) fs.writeFileSync(flags.out, JSON.stringify(key, null, 1) + "\n", { flag: "wx" });
    log(JSON.stringify(key));
  } else if (command === "card") {
    if (!flags.genesis) throw Error(USAGE);
    const genesis = readGenesis(flags.genesis),
      words = await openPhrase(directory, await readPassphrase("Wallet passphrase: ", { env })),
      s = await unlockWallet({ phrase: words, genesis, storage: { get: async () => undefined, put: async () => {} }, http: makeHttp(), prover: { info: () => ({}) }, name: readMeta(directory).name });
    log(s.wallet.receivingCard().text);
    s.lock();
  } else if (command === "backup") {
    if (!flags.out) throw Error(USAGE);
    const passphrase = await readPassphrase("Wallet passphrase: ", { env }),
      words = await openPhrase(directory, passphrase),
      meta = readMeta(directory),
      recordsFile = path.join(directory, "state.json");
    let records = {};
    // With --genesis the private records (labels, contacts, issuance secrets, launches) are included.
    if (fs.existsSync(recordsFile) && flags.genesis) {
      const s = await openWalletV5({ directory, passphrase, genesis: readGenesis(flags.genesis), nodeUrl: "" });
      records = s.wallet.backupRecords();
      s.lock();
    }
    const text = await vault.exportBackup({ phrase: words, walletId: meta.walletId, records, password: await readPassphrase("Backup passphrase: ", { env, variable: "LATHEN_BACKUP_PASSPHRASE_FILE" }), random: platformRandom });
    fs.writeFileSync(flags.out, text + "\n", { flag: "wx", mode: 0o600 });
    log(`Encrypted backup written to ${flags.out}.`);
  } else if (command === "import-backup") {
    if (!flags.in) throw Error(USAGE);
    const back = await vault.importBackup(fs.readFileSync(flags.in, "utf8"), await readPassphrase("Backup passphrase: ", { env, variable: "LATHEN_BACKUP_PASSPHRASE_FILE" })),
      created = await createStoreV5({ directory, passphrase: await newPassphrase(env), phrase: back.phrase, name: flags.name ?? "", records: back.records });
    log(`Restored wallet ${created.walletId} into ${directory}.`);
  } else if (command === "serve") {
    if (!flags.genesis || !flags.node) throw Error(USAGE);
    const s = await openWalletV5({ directory, passphrase: await readPassphrase("Wallet passphrase: ", { env }), genesis: readGenesis(flags.genesis), nodeUrl: flags.node }),
      origins = flags["connect-origins"] ? flags["connect-origins"].split(",").map((o) => o.trim()).filter(Boolean) : null,
      gw = createWalletGatewayV5({ wallet: s.wallet, port: Number(flags.port ?? 4872), connect: origins ? { allowedOrigins: origins } : {} });
    await new Promise((resolve) => gw.server.listen(Number(flags.port ?? 4872), "127.0.0.1", resolve));
    const sessionFile = path.join(directory, "gateway-session.json");
    fs.writeFileSync(sessionFile, JSON.stringify({ port: gw.server.address().port, token: gw.token }), { mode: 0o600 });
    const stop = () => {
      fs.rmSync(sessionFile, { force: true });
      process.exit(0);
    };
    process.on("SIGINT", stop);
    process.on("SIGTERM", stop);
    log(`v5 wallet ${s.walletId} serving on http://127.0.0.1:${gw.server.address().port} (session token in ${sessionFile})`);
    s.wallet.sync().catch((e) => log(`First synchronisation failed: ${e.message}`));
  } else throw Error(USAGE);
}
export { keysFromPhrase };

const entry = process.argv[1] ? path.resolve(process.argv[1]) : "";
if (entry && entry.toLowerCase() === path.resolve(fileURLToPath(import.meta.url)).toLowerCase())
  main(process.argv.slice(2)).catch((error) => {
    console.error(String(error?.message ?? error));
    process.exit(1);
  });
