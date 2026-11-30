// How the wallet reaches the network: used by the first-start setup and by Settings, Node.
// Looking at or changing this form contacts nothing.
import { el, field } from "/src/ui.js";

export const MODE_TEXT = {
  own: ["Run my own node", "Downloads the blockchain and verifies every block and proof on this computer. Nobody else answers for your wallet."],
  remote: ["Use a remote node", "Starts in seconds. The node sees when your wallet asks for blocks, never your keys, balance or addresses."],
  offline: ["Stay offline", "Never connects. For a vault that only holds keys and shows addresses."],
};
export const ROUTE_TEXT = {
  tor: ["Through Tor", "Hides your IP address from every node. Tor is included."],
  proxy: ["Through my own proxy", "A SOCKS5 proxy or a Tor you already run."],
  direct: ["Directly", "Fastest. Nodes can see your IP address."],
};
export function choice(name, value, texts, onPick, order = Object.keys(texts)) {
  return el("div", { class: "choice-list", role: "radiogroup" }, order.map((k) => {
    const input = el("input", { type: "radio", name, value: k, id: `${name}-${k}` });
    input.checked = value === k;
    input.addEventListener("change", () => onPick(k));
    return el("label", { class: "choice", for: input.id }, input, el("span", { class: "op-main" }, el("span", { class: "op-name", text: texts[k][0] }), el("span", { class: "muted small", text: texts[k][1] })));
  }));
}
/** Form over `model` { mode, route, nodeUrl, proxy, nodeDir, autoConnect }; edits it in place. */
export function connectionForm(model, desktop, { onChange = () => {}, defaultNode = "" } = {}) {
  const box = el("div", { class: "stack" });
  const draw = () => {
    const set = (k, v, again = true) => {
      model[k] = v;
      onChange();
      if (again) draw();
    };
    const url = el("input", { id: "con-node", value: model.nodeUrl, placeholder: defaultNode, spellcheck: "false", autocomplete: "off" }),
      proxy = el("input", { id: "con-proxy", value: model.proxy.replace(/^socks5:\/\//, ""), placeholder: "127.0.0.1:9050", spellcheck: "false", autocomplete: "off" }),
      dir = el("input", { id: "con-dir", value: model.nodeDir, placeholder: "Default folder", readonly: true }),
      auto = el("input", { type: "checkbox", id: "con-auto" }), found = el("span", { class: "muted small" });
    auto.checked = model.autoConnect;
    url.addEventListener("input", () => set("nodeUrl", url.value.trim(), false));
    proxy.addEventListener("input", () => set("proxy", proxy.value.trim(), false));
    auto.addEventListener("change", () => set("autoConnect", auto.checked, false));
    box.replaceChildren(
      el("section", { class: "card" }, el("h2", { text: "Node" }), choice("con-mode", model.mode, MODE_TEXT, (v) => set("mode", v))),
      model.mode === "offline" ? "" : el("section", { class: "card" }, el("h2", { text: "Connection" }), choice("con-route", model.route, ROUTE_TEXT, (v) => set("route", v)),
        model.route === "proxy" ? el("div", { class: "inset" }, field("SOCKS5 address", proxy), el("div", { class: "row" }, el("button", { type: "button", class: "btn small", text: "Look for Tor on this computer", onclick: async () => {
          const port = await desktop.findTor();
          if (port) set("proxy", `127.0.0.1:${port}`);
          else found.textContent = "None is running on port 9050 or 9150.";
        } }), found)) : ""),
      model.mode === "offline" ? "" : el("details", { class: "card fold-card" }, el("summary", { text: "More options" }), el("div", { class: "stack" },
        field(model.mode === "own" ? "Where blocks are downloaded from" : "Node address", url, model.mode === "own" ? "Every block is verified here, whoever sends it. Payments are submitted there." : "An https address, an .onion address with Tor, or a node on this computer."),
        model.mode === "own" ? el("div", null, field("Blockchain folder", dir), el("div", { class: "row" }, el("button", { type: "button", class: "btn small", text: "Choose folder", onclick: async () => {
          const f = await desktop.chooseFolder();
          if (f) set("nodeDir", f);
        } }), model.nodeDir ? el("button", { type: "button", class: "btn small ghost", text: "Use default", onclick: () => set("nodeDir", "") }) : "")) : "",
        el("label", { class: "check" }, auto, el("span", { class: "op-main" }, el("span", { text: "Connect when the app starts" }), el("span", { class: "muted small", text: "Off: nothing connects until you press Connect." }))))));
  };
  draw();
  return box;
}
