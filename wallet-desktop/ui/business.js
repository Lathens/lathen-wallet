// Business: take payments with the wallet, or connect a platform with a receive-only key.
import { el, icon, busy, money, parseUnits, groupThousands, copyText, secretInput, field } from "/src/ui.js";
import { qrSvg } from "./qr.js";

const STATE = { waiting: "Waiting", partial: "Part paid", paid: "Paid", overpaid: "Overpaid", expired: "Expired", cancelled: "Cancelled" };
let tab = "invoices", asset = null; // asset: null = XLH, else a token from the chooser

export function businessPage(x) {
  const { D, wallet, ui, act, say, btn, row, card, muted, kv, head, when, shortAddress, redraw, confirmBox } = x, view = x.view(), settings = x.settings();
  const biz = settings.business?.index, account = view.accounts.find((a) => a.index === biz);
  if (!account) return el("div", { class: "stack narrow-page" }, head("Business"),
    card(el("h2", { text: "Get paid by customers" }), el("ul", { class: "plain-list" }, ["Invoices with a link and a QR code, matched to payments by themselves.", "Connect your shop or platform: it sees what was paid, and cannot spend.", "Your 24 words and private key never leave this wallet."].map((t) => el("li", { text: t }))),
      row(btn("Create a business address", (e) => busy(e.currentTarget, "Creating…", async () => {
        const v = await act(() => wallet.call("addAccount", { name: "Business" }));
        if (!v) return;
        settings.business = { index: v.account };
        await x.saveSettings();
        x.setView(v);
        redraw();
      }), { primary: true, id: "biz-create" }), view.accounts.length > 1 ? btn("Use the current address", async () => {
        settings.business = { index: view.account };
        await x.saveSettings();
        redraw();
      }, { id: "biz-use" }) : null)));
  if (view.account !== biz) return el("div", { class: "stack narrow-page" }, head("Business"), card(muted(`Business uses the address "${account.name}".`), row(btn(`Switch to ${account.name}`, () => x.switchTo(biz), { primary: true, id: "biz-switch" }))));

  const published = settings.published?.[account.address];
  const tabs = el("nav", { class: "subtabs", "aria-label": "Business" }, [["invoices", "Invoices"], ["payments", "Payments"], ["platform", "Connect your platform"]].map(([k, t]) => el("button", { type: "button", id: "biz-" + k, "aria-current": tab === k ? "page" : null, text: t, onclick: () => ((tab = k), redraw()) })));
  const notice = published ? "" : el("div", { class: "notice" }, "Register this address once so customers can pay its short form. ", btn("Register address", (e) => busy(e.currentTarget, "Registering…", async () => {
    if (!x.link().want) return say("Connect first.", "error");
    if (!(await act(() => wallet.call("publishAddress"), "Address registered."))) return;
    settings.published = { ...settings.published, [account.address]: true };
    await x.saveSettings();
    redraw();
  }), { small: true, id: "biz-register" }));
  return el("div", { class: "stack" }, head("Business"), tabs, notice, tab === "platform" ? platform() : el("div", { id: "biz-body" }, load()));

  function load() {
    const box = el("div", { class: "stack" });
    wallet.call("invoices").then((r) => box.replaceChildren(...(tab === "invoices" ? [create(), table(r.invoices)] : [paymentsTable(r)])), () => {});
    return box;
  }
  function create() {
    const amount = el("input", { id: "inv-amount", inputmode: "decimal", autocomplete: "off", placeholder: "0" }), reference = el("input", { id: "inv-ref", maxlength: "64", autocomplete: "off", placeholder: "Automatic" }), text = el("input", { id: "inv-text", maxlength: "200", autocomplete: "off", placeholder: "Optional" }),
      expiry = el("select", { id: "inv-expiry" }, [["60", "1 hour"], ["1440", "1 day"], ["10080", "7 days"], ["0", "Never"]].map(([v, t]) => el("option", { value: v, text: t, selected: v === "1440" })));
    const pick = el("button", { type: "button", class: "btn", id: "inv-asset", onclick: async () => {
      if (asset) asset = null;
      else asset = (await ui.pickToken()) ?? null;
      label();
    } });
    const label = () => pick.replaceChildren(el("span", { text: asset ? `${asset.ticker} (change to XLH)` : "XLH (change to a token)" }));
    label();
    return card(el("h2", { text: "New invoice" }), el("div", { class: "form-grid" }, field("Amount", amount), el("div", { class: "field" }, el("label", { text: "Paid in" }), pick), field("Your reference", reference, "Order or customer number. Hidden inside the payment."), field("Description", text), field("Expires after", expiry)),
      row(btn("Create invoice", async () => {
        const d = asset ? Number(asset.decimals) : 8, minutes = Number(expiry.value);
        const i = await act(async () => wallet.call("createInvoice", { asset: asset?.tokenDigest ?? view.native, ticker: asset?.ticker ?? "XLH", decimals: d, amount: parseUnits(amount.value, d).toString(), reference: reference.value.trim(), description: text.value.trim(), expiresAt: minutes ? Date.now() + minutes * 60000 : null }));
        if (!i) return;
        amount.blur();
        redraw();
        const all = await wallet.call("invoices");
        details(all.invoices.find((v) => v.id === i.id), all.payments);
      }, { primary: true, id: "inv-create" })));
  }
  function table(list) {
    if (!list.length) return card(muted("No invoices yet."));
    return card(el("table", { class: "table", id: "invoice-list" }, el("thead", null, el("tr", null, ["Created", "Reference", "Description", "Amount", "Status"].map((t) => el("th", { text: t })))), el("tbody", null, list.map((i) => el("tr", { "data-invoice": i.id, "data-state": i.state, onclick: async () => details(i, (await wallet.call("invoices")).payments) }, el("td", { text: when(i.createdAt) }), el("td", { class: "mono", text: i.reference }), el("td", { text: i.description }), el("td", { class: "num", text: `${money(i.amount, i.decimals)} ${i.ticker}` }), el("td", null, el("span", { class: "pill " + i.state, text: STATE[i.state] })))))));
  }
  function details(i, payments) {
    const end = () => (box.close(), box.remove()), mine = payments.filter((p) => i.payments.includes(p.id));
    const box = el("dialog", { class: "ask wide-ask", id: "invoice-details" }, el("h2", { text: i.description || i.reference }), el("div", { class: "invoice-cols" }, el("div", { class: "qr-box" }, qrSvg(i.link)),
      kv(["Amount", `${money(i.amount, i.decimals)} ${i.ticker}`], ["Status", STATE[i.state] + (i.late ? ", after it expired" : "")], i.received !== "0" ? ["Received", `${money(i.received, i.decimals)} ${i.ticker}`] : null, i.due !== "0" && i.received !== "0" ? ["Still due", `${money(i.due, i.decimals)} ${i.ticker}`] : null, ["Reference", i.reference], ["Expires", i.expiresAt ? when(i.expiresAt) : "Never"], i.paidAt ? ["Paid", when(i.paidAt)] : null)),
      el("p", { class: "address", id: "invoice-link", text: i.link }), mine.length ? el("ul", { class: "lines" }, mine.map((p) => el("li", null, el("span", { text: `${money(p.amount, p.decimals)} ${p.ticker ?? ""}` }), el("span", { class: "muted small", text: `block ${groupThousands(p.height)} · ${when(p.time)}` })))) : "",
      row(btn("Close", end), ["waiting", "partial"].includes(i.state) ? btn("Cancel invoice", async () => {
        if (await act(() => wallet.call("cancelInvoice", { id: i.id }), "Invoice cancelled.")) {
          end();
          redraw();
        }
      }, { ghost: true }) : null, btn("Copy link", (e) => copyText(i.link, e.currentTarget.lastElementChild), { primary: true, ic: "copy", id: "invoice-copy" })));
    box.addEventListener("cancel", end);
    document.body.append(box);
    box.showModal();
  }
  function paymentsTable({ payments, invoices }) {
    const name = new Map(invoices.map((i) => [i.id, i.reference]));
    return card(payments.length ? el("table", { class: "table", id: "biz-payments-list" }, el("thead", null, el("tr", null, ["Date", "Reference", "Invoice", "Amount", "Block"].map((t) => el("th", { text: t })))), el("tbody", null, payments.map((p) => el("tr", null, el("td", { text: when(p.time) }), el("td", { class: "mono", text: p.reference || "None" }), el("td", { text: p.invoice ? name.get(p.invoice) : "Not matched" }), el("td", { class: "num in", text: `+${money(p.amount, p.decimals)} ${p.ticker ?? ""}` }), el("td", { text: groupThousands(p.height) }))))) : muted("No payments yet."));
  }
  function platform() {
    const pw = secretInput({ id: "rk-password", autocomplete: "current-password" });
    const step = (n, title, ...c) => card(el("div", { class: "step" }, el("span", { class: "step-n", text: String(n) }), el("div", { class: "stack" }, el("h2", { text: title }), ...c)));
    return el("div", { class: "stack narrow-page" },
      step(1, "Export the receive-only key", muted("Your server uses it to see and verify payments to this address, with their references. It cannot spend, and it sees none of your other addresses."), muted("Keep it private: whoever has it can watch this address. Use this address only for receiving, and move funds on from here."), field("Wallet password", pw), row(btn("Export receive-only key", (e) => busy(e.currentTarget, "Exporting…", async () => {
        const r = await act(() => wallet.rpc("receiveOnlyKey", { password: pw.value }));
        pw.value = "";
        if (r && (await act(() => D.saveText("receive-only.key", r.text + "\n"))) === true) say("Saved. Copy it to your server.");
      }), { primary: true, id: "rk-export" }))),
      step(2, "Run the connector on your server", muted("A small program with a JSON API and signed webhooks. It follows the chain itself and verifies every payment. Needs Node.js 20 or newer, nothing else."), row(btn("Save the connector", () => act(async () => {
        if (await D.saveConnector()) say("Saved.");
      }), { id: "connector-save" })), el("pre", { class: "log code", text: "unzip lathen-connector.zip && cd lathen-connector\n# put receive-only.key here, then:\nnode server.mjs" })),
      step(3, "Create invoices from your platform", el("pre", { class: "log code", text: 'POST /v1/invoices\nAuthorization: Bearer <your API key>\n\n{ "amount": "12.5", "reference": "ORDER-1042", "expiresInMinutes": 60 }\n\n-> { "id": "inv_…", "status": "waiting",\n     "link": "xlh:xlh1…?amount=12.5&ref=ORDER-1042", … }' }), muted("Show the link or its QR code to the customer. Your webhook gets invoice.paid when the payment is in a block; blocks are final. The README in the zip has everything.")));
  }
}
