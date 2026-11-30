// The key worker: the ONLY place in the web wallet where the recovery phrase, the spend key, the
// nullifier key, the ML-KEM secret and the storage key exist, and only while the wallet is
// unlocked. Pages of the wallet origin talk to it through a narrow message API; no page script
// (and certainly no script of an embedding site, which cannot even reach the wallet's frame)
// can read its memory. It runs the shared wallet core (lib/js/wallet-core, the same code as the
// downloadable wallet) and hands proving to a dedicated prover worker.
//
// Storage goes through the page that created this worker (it may hold an IndexedDB handle from
// the Storage Access API, which workers cannot receive); everything stored is ciphertext.
import {
  WalletCore, deriveKeys, phraseSeed, generatePhrase, isValidPhrase, keysFromPhrase, createProverAdapter, makeHttp, platformRandom, memoryStorage, vault, wipeKeys, note, market, address, receiveKey, invoices,
} from "../lib/js/wallet-core/index.mjs";
import { parseUnits, formatUnits } from "../lib/js/wallet-core/amount.mjs";

let config = null,
  genesis = null,
  session = null,
  pending = null, // a freshly generated phrase until the user confirmed it
  lockTimer = null,
  syncTimer = null,
  nodeUrl = null,
  online = true; // the desktop app starts offline and says when it may connect
const storageCalls = new Map();
let storageSeq = 0;

const storage = {
  call(method, key, value) {
    const n = ++storageSeq;
    return new Promise((resolve, reject) => {
      storageCalls.set(n, { resolve, reject });
      postMessage({ storageReq: n, method, key, value });
    });
  },
  get: (key) => storage.call("get", key),
  put: (key, value) => storage.call("put", key, value),
  del: (key) => storage.call("del", key),
};
const emit = (event, data) => postMessage({ event, data });

// ---- prover: a dedicated worker, behind the core's adapter -------------------------------
let proverWorker = null,
  proverSeq = 0;
const proverCalls = new Map();
function proverModule() {
  if (!proverWorker) {
    proverWorker = new Worker(new URL("./prover-worker.js", import.meta.url), { type: "module" });
    proverWorker.onmessage = (e) => {
      if (e.data.info) return void (proverInfo = e.data.info);
      const c = proverCalls.get(e.data.re);
      if (!c) return;
      proverCalls.delete(e.data.re);
      e.data.ok ? c.resolve(e.data.result) : c.reject(Error(e.data.error));
    };
    proverWorker.postMessage({ init: config.prover ?? {} });
  }
  const call = (op, args, transfer = []) =>
    new Promise((resolve, reject) => {
      const id = ++proverSeq;
      proverCalls.set(id, { resolve, reject });
      proverWorker.postMessage({ id, op, args }, transfer);
    });
  return {
    info: () => proverInfo,
    prove: (witness) => call("prove", { witness }, [witness.buffer]),
    verify: (journal, proof) => call("verify", { journal, proof }),
  };
}
let proverInfo = { real: false, name: "loading" };

// ---- session ----------------------------------------------------------------------------
function touch() {
  clearTimeout(lockTimer);
  if (session) lockTimer = setTimeout(() => lock("inactivity"), Math.max(1, config.autoLockMinutes ?? 10) * 60000);
}
function lock(reason = "requested") {
  clearTimeout(lockTimer);
  clearInterval(syncTimer);
  if (session) {
    session.seed.fill(0);
    for (const a of session.accounts.values()) {
      wipeKeys(a.keys);
      a.wallet.keys = null;
    }
  }
  session = null;
  pending = null;
  emit("locked", { reason });
}
// ---- addresses ----------------------------------------------------------------------------
// One phrase, up to MAX_ACCOUNTS independent addresses: each has its own keys, its own encrypted
// state (storage keys suffixed :<index>) and its own balance. The list, contacts and connected
// sites belong to the wallet as a whole and live in address 0.
const MAX_ACCOUNTS = 10;
const storageOf = (index) => {
  const name = (key) => (index ? key + ":" + index : key);
  return { get: (key) => storage.get(name(key)), put: (key, value) => storage.put(name(key), value), del: (key) => storage.del(name(key)) };
};
async function openAccount(s, index, { records = null, store = storageOf(index) } = {}) {
  const keys = deriveKeys(s.seed, index),
    wallet = await WalletCore.open({ genesis, keys, storage: store, random: platformRandom, http: s.http, prover: s.prover, nodeUrl, name: "", records }),
    account = { index, keys, wallet, address: address.encodeAddress(wallet.card().check), published: false };
  wallet.onPhase = (p) => emit("phase", p);
  return account;
}
async function open(phrase, { restored = false } = {}) {
  // Records restored from a backup are applied once, to a wallet that has no state yet.
  const records = (await storage.get("state")) ? null : ((await storage.get("records")) ?? null);
  const s = { seed: await phraseSeed(phrase), accounts: new Map(), active: 0, http: makeHttp(), prover: createProverAdapter(proverModule()) };
  s.accounts.set(0, await openAccount(s, 0, { records }));
  if (records) await storage.del("records");
  const first = s.accounts.get(0).wallet;
  first.ops.accounts ??= [{ index: 0, name: "Main" }];
  for (const a of first.ops.accounts) if (a.index) s.accounts.set(a.index, await openAccount(s, a.index));
  const wanted = Number(await storage.get("active"));
  if (s.accounts.has(wanted)) s.active = wanted;
  session = s;
  touch();
  clearInterval(syncTimer);
  let running = false;
  const tick = async () => {
    if (running || session !== s || !online) return;
    running = true;
    try {
      // An address added in another open page of this wallet joins here too.
      for (const a of first.ops.accounts) if (!s.accounts.has(a.index)) s.accounts.set(a.index, await openAccount(s, a.index));
      const order = [...s.accounts.values()].sort((a, b) => (a.index === s.active ? -1 : b.index === s.active ? 1 : 0));
      for (const a of order) {
        if (session !== s) return;
        await a.wallet.exclusive(() => a.wallet.sync());
        emit("sync-ok");
        changed();
      }
      if (restored && session === s) {
        restored = false;
        await discover(s);
      }
    } catch (e) {
      if (session === s) emit("sync-error", { message: e.message });
    } finally {
      running = false;
    }
  };
  s.tick = tick;
  syncTimer = setInterval(tick, 10000);
  tick();
  return { walletId: first.walletId, view: pageView() };
}
/** After a restore: addresses of this phrase that already received something are added back. */
async function discover(s) {
  for (let index = 1; index < MAX_ACCOUNTS; index++) {
    if (s.accounts.has(index)) continue;
    const a = await openAccount(s, index, { store: memoryStorage() });
    await a.wallet.sync();
    if (session !== s) return;
    if (!a.wallet.notes.length) {
      wipeKeys(a.keys);
      continue;
    }
    a.wallet.storage = storageOf(index);
    await a.wallet.save();
    await addToList(s, a, "");
    changed();
  }
}
async function addToList(s, account, name) {
  s.accounts.set(account.index, account);
  const root = s.accounts.get(0).wallet;
  if (!root.ops.accounts.some((x) => x.index === account.index)) root.ops.accounts.push({ index: account.index, name: name || `Address ${account.index + 1}` });
  root.ops.accounts.sort((a, b) => a.index - b.index);
  await root.exclusive(() => root.save());
}
const locked = () => {
  throw Error("The wallet is locked");
};
const root = () => (session ?? locked()).accounts.get(0).wallet;
const active = () => (session ?? locked()).accounts.get(session.active);
const need = () => active().wallet;
/** What pages see: the chosen address, plus the list of all addresses. */
function pageView() {
  const a = active(), r = root();
  return {
    ...a.wallet.view(), account: a.index, address: config.mediaUrl ? a.address : null, contacts: Object.keys(r.ops.contacts), sites: Object.values(r.ops.sites), maxAccounts: MAX_ACCOUNTS,
    accounts: r.ops.accounts.filter((x) => session.accounts.has(x.index)).map(({ index, name }) => {
      const x = session.accounts.get(index);
      return { index, name, address: config.mediaUrl ? x.address : null, walletId: x.wallet.walletId, balances: x.wallet.balances().map(({ asset, amount, decimals, ticker }) => ({ asset, amount, decimals, ticker })) };
    }),
  };
}
const changed = () => session && emit("changed", pageView());

// ---- short addresses ------------------------------------------------------------------------
const directory = () => {
  if (!config.mediaUrl) throw Error("Short addresses are not available with this wallet's settings; use the full receiving card");
  return config.mediaUrl.replace(/\/+$/, "") + "/cards";
};
const bare = { credentials: "omit", referrerPolicy: "no-referrer", cache: "no-store", redirect: "error" };
async function fetchDirectory(url, init) {
  try {
    return await fetch(url, { ...bare, ...init, signal: AbortSignal.timeout(15e3) });
  } catch {
    throw Error("The address directory could not be reached. Try again, or use the full receiving card");
  }
}
/** Makes the active address payable by its short form (idempotent; publishes only public card data). */
async function publishAddress() {
  const a = active();
  if (!a.published) {
    const card = a.wallet.card(),
      res = await fetchDirectory(directory(), { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(address.directoryEntry(card)) });
    if (!res.ok || (await res.json()).check !== card.check) throw Error("The address directory did not accept this address yet. Try again in a minute");
    a.published = true;
  }
  return { address: a.address };
}
/** A receiving card from what a person pastes: a contact's name, a short address, a request link or a card. */
async function resolvePayee(text) {
  const w = need(),
    t = String(text ?? "").trim(),
    contacts = root().ops.contacts;
  if (!t) throw Error("Enter who to pay");
  if (Object.hasOwn(contacts, t)) return { card: contacts[t] };
  const parsed = address.parseAddressText(t);
  if (!parsed) return { card: note.decodeCard(t, { chainId: w.chainId }) };
  const check = address.decodeAddress(parsed.address),
    own = [...session.accounts.values()].find((a) => a.address === parsed.address),
    known = own ? own.wallet.card() : Object.values(contacts).find((c) => c.check === check);
  if (known) return { card: known, parsed };
  const res = await fetchDirectory(directory() + "/" + check);
  if (res.status === 404) throw Error("This address has not been set up to receive yet. Ask for it again, or for the full receiving card");
  if (!res.ok) throw Error("The address directory could not answer. Try again in a minute");
  return { card: address.cardFromEntry(await res.json().catch(() => null), check, { chainId: w.chainId, genesisHash: w.g.genesisHash }), parsed };
}
// A payment or pool order returns as soon as the node has accepted it (proof + submit, well under a second) and
// is then followed in the background, so the person is never held until a block lands and a following payment
// is not queued behind a wait. Each poll is its own queued sync (wallet.watch), and the page is told when it moves.
async function submitAndWatch(w, run) {
  const r = await w.exclusive(run);
  if (r?.id && r.state !== "failed" && r.state !== "included") {
    w.watch(r.id).then(() => changed(), () => {});
  }
  return r;
}
// Wallet methods a page may call. Each returns public data only.
const CALLS = {
  view: () => pageView(),
  sync: async (w) => (await w.exclusive(() => w.sync()), pageView()),
  receivingCard: (w) => w.receivingCard(),
  publishAddress: () => publishAddress(),
  setAccount: async (w, a) => {
    if (!session.accounts.has(a.index)) throw Error("Unknown address");
    session.active = a.index;
    await storage.put("active", a.index);
    return pageView();
  },
  addAccount: async (w, a) => {
    const s = session;
    let index = 1;
    while (s.accounts.has(index)) index++;
    if (index >= MAX_ACCOUNTS) throw Error(`A wallet holds up to ${MAX_ACCOUNTS} addresses`);
    const account = await openAccount(s, index);
    await addToList(s, account, String(a.name ?? "").trim().slice(0, 32));
    s.active = index;
    await storage.put("active", index);
    // It follows the chain from here on; the first pass runs in the background.
    account.wallet.exclusive(() => account.wallet.sync()).then(changed, () => {});
    return pageView();
  },
  renameAccount: async (w, a) => {
    const item = root().ops.accounts.find((x) => x.index === a.index),
      name = String(a.name ?? "").trim().slice(0, 32);
    if (!item || !name) throw Error("Give the address a name");
    item.name = name;
    await root().exclusive(() => root().save());
    return pageView();
  },
  createPaymentRequest: async (w, a) => {
    const r = w.createPaymentRequest(a.asset, a.amount);
    await w.exclusive(() => w.save()); // a request must be recognised as paid after a restart
    return r;
  },
  importContact: async (w, a) => {
    const alias = String(a.alias ?? "").trim(),
      r = root();
    if (!alias) throw Error("Give the contact a name");
    if (Object.hasOwn(r.ops.contacts, alias)) throw Error("A contact with this name already exists");
    const { card } = await resolvePayee(a.card);
    const out = r.importContact(note.encodeCard(card), { alias });
    await r.exclusive(() => r.save());
    return out;
  },
  removeContact: async (w, a) => {
    const r = root();
    delete r.ops.contacts[a.alias];
    await r.exclusive(() => r.save());
    return true;
  },
  // What a pasted address, card, request or contact name means, for the review shown before paying.
  // The card it resolved to is what the page then pays: nothing is looked up a second time.
  inspectPayee: async (w, a) => {
    const text = String(a.text ?? "").trim();
    if (text.startsWith("lathen-payment-request-v5.")) {
      const r = note.decodePaymentRequest(text),
        info = w.assetInfo(r.asset);
      if (r.chainId !== w.chainId || r.genesisHash !== w.g.genesisHash) throw Error("This payment request is for another chain");
      if (w.s.height >= r.validUntilHeight) throw Error("This payment request has expired");
      return { kind: "request", owner: r.owner, asset: r.asset, amount: r.amount, ticker: info.ticker, decimals: info.decimals, blocksLeft: r.validUntilHeight - w.s.height };
    }
    const { card, parsed } = await resolvePayee(text);
    if (card.genesisHash !== w.g.genesisHash) throw Error("This receiving card is for another chain");
    const mine = [...session.accounts.values()].find((x) => x.wallet.owner === card.owner),
      name = mine ? root().ops.accounts.find((x) => x.index === mine.index).name : (Object.entries(root().ops.contacts).find(([, c]) => c.owner === card.owner)?.[0] ?? null);
    return { kind: "card", reference: parsed?.reference ?? "", card: note.encodeCard(card), address: address.encodeAddress(card.check), name, own: !!mine, self: mine?.index === session.active };
  },
  // Amount and asset carried by a request link, so the form can be filled in; null for anything else.
  readRequestLink: (w, a) => {
    const p = address.parseAddressText(a.text);
    return p && (p.amount || p.units) ? p : null;
  },
  requestLink: async (w, a) => {
    const { address: to } = await publishAddress();
    return { text: address.encodeRequestUri(a.asset === w.view().native ? { address: to, amount: formatUnits(BigInt(a.amount), 8) } : { address: to, units: String(BigInt(a.amount)), asset: a.asset }) };
  },
  // Several payments, one after another: each spends the change of the one before, so each waits for its block.
  payMany: async (w, a) => {
    let sent = 0;
    for (const p of a.payments) {
      touch();
      emit("batch", { sent, total: a.payments.length });
      try {
        const r = await w.exclusive(() => w.pay({ to: p.to, asset: a.asset, amount: p.amount, ...(p.reference ? { reference: p.reference } : {}) }));
        if (r.state === "failed") throw Error("It did not go through");
        sent++;
        if (r.state !== "included" && sent < a.payments.length) {
          const final = await w.watch(r.id);
          if (final !== "included") throw Error("It has not confirmed yet, so the rest were not sent");
        }
      } catch (e) {
        return { sent, total: a.payments.length, error: e.message };
      }
    }
    return { sent, total: a.payments.length };
  },
  pay: (w, a) => submitAndWatch(w, () => w.pay({ ...a, wait: false })),
  createOffer: (w, a) => w.exclusive(() => w.createOffer(a)),
  inspectOffer: (w, a) => w.inspectOffer(a.text),
  acceptOffer: (w, a) => w.exclusive(() => w.acceptOffer(a.text, a.expect ?? null)),
  completeExchange: (w, a) => w.exclusive(() => w.completeExchange(a.text)),
  cancelExchange: (w, a) => w.exclusive(() => w.cancelExchange(a.id)),
  launchPreview: (w, a) => w.launchPreview(a.params),
  launch: (w, a) => w.exclusive(() => w.launch(a.params)),
  // Resolves with the final state once a submitted operation is included or failed; polls without holding the queue.
  watch: (w, a) => w.watch(String(a.id)),
  // Business: invoices of the active address, matched against the payments it received.
  createInvoice: async (w, a) => {
    desktopOnly();
    const now = Date.now(), id = [...platformRandom(6)].map((b) => b.toString(16).padStart(2, "0")).join(""),
      invoice = invoices.newInvoice({ ...a, id, reference: String(a.reference || "INV-" + id.toUpperCase()).trim(), now });
    w.ops.invoices ??= {};
    if (Object.values(w.ops.invoices).some((x) => x.reference === invoice.reference)) throw Error("An invoice with this reference already exists");
    w.ops.invoices[id] = invoice;
    await w.exclusive(() => w.save());
    return invoice;
  },
  cancelInvoice: async (w, a) => {
    desktopOnly();
    const x = w.ops.invoices?.[a.id];
    if (!x) throw Error("Unknown invoice");
    w.ops.invoices[a.id] = { ...x, cancelled: true };
    await w.exclusive(() => w.save());
    return true;
  },
  invoices: (w) => {
    desktopOnly();
    const payments = w.receipts(100000), list = Object.values(w.ops.invoices ?? {}), to = active().address, coin = w.view().native;
    return {
      invoices: list.map((x) => ({ ...x, ...invoices.invoiceState(x, payments, Date.now()), link: address.encodeRequestUri({ address: to, reference: x.reference, ...(x.asset === coin ? { amount: formatUnits(BigInt(x.amount), 8) } : { units: x.amount, asset: x.asset }) }) })).sort((x, y) => y.createdAt - x.createdAt),
      payments: payments.filter((p) => !p.genesis).map((p) => ({ ...p, invoice: list.find((x) => x.reference === p.reference && x.asset === p.asset)?.id ?? null })).reverse(),
    };
  },
  findToken: async (w, a) => {
    const p = await w.findPool(String(a.id ?? "").trim().toLowerCase().replace(/^0x/, ""));
    return p && { ...p, tokenDigest: market.readPool({ ...p }).tokenDigest };
  },
  history: () => {
    const named = new Map(Object.entries(root().ops.contacts).map(([n, c]) => [c.check, n]));
    for (const a of session.accounts.values()) named.set(a.wallet.card().check, root().ops.accounts.find((x) => x.index === a.index)?.name ?? "");
    const h = need().history();
    return { ...h, operations: h.operations.map((o) => ({ ...o, to: o.toCheck ? address.encodeAddress(o.toCheck) : null, toName: named.get(o.toCheck) ?? null })) };
  },
  contactList: () => Object.entries(root().ops.contacts).map(([name, c]) => ({ name, address: address.encodeAddress(c.check) })).sort((a, b) => a.name.localeCompare(b.name)),
  setNote: (w, a) => w.exclusive(() => w.setNote(a.id, a.text)),
  coins: (w) => w.coins(),
  freezeCoin: (w, a) => w.exclusive(() => w.freezeCoin(a.id, a.on === true)),
  merge: (w, a) => w.exclusive(() => w.merge(a.asset)),
  split: (w, a) => w.exclusive(() => w.split({ asset: a.asset, amount: a.amount })),
  // Each pool with the note-level asset id of its token, so balances can be matched to a price.
  pools: async (w) =>
    (await w.pools()).map((p) => {
      try {
        return { ...p, tokenDigest: market.readPool({ ...p }).tokenDigest };
      } catch {
        return { ...p, tokenDigest: null };
      }
    }),
  quote: (w, a) => w.quote(a),
  poolTrade: (w, a) => submitAndWatch(w, () => w.poolTrade({ ...a, wait: false })),
  sitePermissions: (w, a) => root().sitePermissions(a.origin),
  grantSite: async (w, a) => (await root().grantSite(a.origin, a.permissions), root().sitePermissions(a.origin)),
  revokeSite: async (w, a) => (await root().revokeSite(a.origin), true),
  backupRecords: () => null, // never exported raw; see exportBackup
};

// Wrong passwords: after 5 in a row every further try waits, from 15 seconds up to 15 minutes.
async function guarded(password, record) {
  const fails = (await storage.get("fails")) ?? { n: 0, until: 0 },
    wait = fails.until - Date.now();
  if (wait > 0) throw Error(`Too many wrong passwords. Try again in ${wait > 90000 ? Math.ceil(wait / 60000) + " minutes" : Math.ceil(wait / 1000) + " seconds"}`);
  try {
    const phrase = await vault.openVault(record, password);
    if (fails.n) await storage.del("fails");
    return phrase;
  } catch (e) {
    const n = fails.n + 1;
    await storage.put("fails", { n, until: n < 5 ? 0 : Date.now() + Math.min(900, 15 * 2 ** (n - 5)) * 1e3 });
    throw e;
  }
}
// Business (invoices, receive-only key) exists in the desktop wallet only.
const desktopOnly = () => {
  if (!config?.desktop) throw Error("Only in the desktop wallet");
};
const OPS = {
  /** The active address's receive-only key (wallet-core/receive-key.mjs): it can see payments, never spend. */
  async receiveOnlyKey({ password }) {
    desktopOnly();
    need();
    await guarded(password, await storage.get("vault"));
    const a = active();
    return { text: receiveKey.exportReceiveKey({ seed: session.seed, index: a.index, keys: a.keys, chainId: a.wallet.chainId, genesisHash: a.wallet.card().genesisHash }), address: a.address };
  },
  setOnline({ on }) {
    online = on === true;
    if (online) session?.tick?.();
    return online;
  },
  /** Forgets everything found on the chain and reads it again; labels, contacts and notes stay. */
  async rescan() {
    const s = session ?? locked();
    for (const a of [...s.accounts.values()]) {
      await a.wallet.exclusive(() => {});
      const records = JSON.parse(JSON.stringify({ ...a.wallet.ops, locks: [], unresolved: [] }));
      a.wallet.storage = { get: async () => null, put: async () => {} };
      await storageOf(a.index).del("state");
      s.accounts.set(a.index, await openAccount(s, a.index, { records }));
    }
    changed();
    s.tick?.();
    return true;
  },
  async checkPassword({ password }) {
    need();
    await guarded(password, await storage.get("vault"));
    return true;
  },
  setAutoLock({ minutes }) {
    if (![1, 5, 10, 30, 60].includes(minutes)) throw Error("Unknown lock time");
    config.autoLockMinutes = minutes;
    touch();
    return true;
  },
  async init(a) {
    config = a.config;
    genesis = a.genesis;
    nodeUrl = a.nodeUrl || config.nodeUrl;
    online = !config.desktop;
    const v = await storage.get("vault");
    return { vault: !!v, walletId: v?.walletId ?? null, unlocked: !!session };
  },
  status: async () => {
    const v = await storage.get("vault");
    return { vault: !!v, walletId: v?.walletId ?? null, unlocked: !!session, prover: proverInfo };
  },
  newPhrase() {
    pending = generatePhrase(platformRandom);
    return { words: pending.split(" ") };
  },
  async createFromPending({ password }) {
    if (!pending) throw Error("Start again: no new phrase is waiting");
    if (await storage.get("vault")) throw Error("A wallet already exists in this browser");
    const keys = await keysFromPhrase(pending),
      record = await vault.createVault({ phrase: pending, password, walletId: keys.walletId, random: platformRandom, iterations: config.kdfIterations });
    wipeKeys(keys);
    await storage.put("vault", record);
    const phrase = pending;
    pending = null;
    return open(phrase);
  },
  async restore({ phrase, password }) {
    if (!isValidPhrase(phrase)) throw Error("Those words are not a valid recovery phrase");
    if (await storage.get("vault")) throw Error("A wallet already exists in this browser; remove it in Settings first");
    const keys = await keysFromPhrase(phrase),
      record = await vault.createVault({ phrase, password, walletId: keys.walletId, random: platformRandom, iterations: config.kdfIterations });
    wipeKeys(keys);
    await storage.put("vault", record);
    return open(phrase, { restored: true });
  },
  async unlock({ password }) {
    const record = await storage.get("vault");
    if (!record) throw Error("No wallet in this browser");
    const phrase = await guarded(password, record);
    return open(phrase);
  },
  lock: () => (lock("requested"), true),
  touch: () => (touch(), !!session),
  async call({ method, args }) {
    if (!Object.hasOwn(CALLS, method)) throw Error("Unknown wallet call");
    touch();
    const result = await CALLS[method](need(), args ?? {});
    changed();
    return result;
  },
  async exportBackup({ password, walletPassword }) {
    need();
    const w = root(),
      record = await storage.get("vault"),
      phrase = await guarded(walletPassword, record); // re-confirm the wallet password
    return vault.exportBackup({ phrase, walletId: record.walletId, records: w.backupRecords(), password, random: platformRandom, iterations: config.kdfIterations });
  },
  async importBackup({ text, password, newPassword }) {
    if (await storage.get("vault")) throw Error("A wallet already exists in this browser; remove it in Settings first");
    const b = await vault.importBackup(text, password),
      keys = await keysFromPhrase(b.phrase),
      record = await vault.createVault({ phrase: b.phrase, password: newPassword, walletId: keys.walletId, random: platformRandom, iterations: config.kdfIterations });
    wipeKeys(keys);
    await storage.put("vault", record);
    await storage.put("records", b.records);
    return open(b.phrase, { restored: true });
  },
  async revealPhrase({ password }) {
    need();
    return { words: (await guarded(password, await storage.get("vault"))).split(" ") };
  },
  async changePassword({ password, newPassword }) {
    need();
    const record = await storage.get("vault"),
      phrase = await guarded(password, record);
    await storage.put("vault", await vault.createVault({ phrase, password: newPassword, walletId: record.walletId, random: platformRandom, iterations: config.kdfIterations }));
    return true;
  },
  async forget({ password }) {
    const record = await storage.get("vault");
    if (record) await guarded(password, record);
    // Let a running sync or save finish first: a late save would leave this wallet's state behind for the next one.
    clearInterval(syncTimer);
    for (const { wallet: w } of session?.accounts.values() ?? []) {
      await w.exclusive(() => {});
      w.storage = { get: async () => null, put: async () => {} };
    }
    for (const key of ["vault", "state", "records", "active", ...Array.from({ length: MAX_ACCOUNTS - 1 }, (_, i) => `state:${i + 1}`)]) await storage.del(key);
    lock("removed");
    return true;
  },
  setNode({ url }) {
    nodeUrl = url;
    for (const a of session?.accounts.values() ?? []) a.wallet.nodeUrl = url.replace(/\/+$/, "");
    return true;
  },
  amount: ({ text, decimals }) => parseUnits(text, decimals).toString(),
  format: ({ units, decimals }) => formatUnits(BigInt(units), decimals),
};

self.onmessage = async (e) => {
  const m = e.data;
  if (m && m.storageRes) {
    const c = storageCalls.get(m.storageRes);
    storageCalls.delete(m.storageRes);
    if (c) m.ok ? c.resolve(m.value) : c.reject(Error(m.error));
    return;
  }
  if (!m || typeof m.id !== "number" || !Object.hasOwn(OPS, m.op)) return;
  try {
    const result = await OPS[m.op](m.args ?? {});
    postMessage({ re: m.id, ok: true, result: JSON.parse(JSON.stringify(result ?? null, (k, v) => (typeof v === "bigint" ? v.toString() : v))) });
  } catch (error) {
    postMessage({ re: m.id, ok: false, error: String(error?.message ?? error).slice(0, 400), category: error?.failure?.category ?? null });
  }
};
