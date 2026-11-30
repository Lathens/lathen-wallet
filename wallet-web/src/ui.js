// DOM helpers. Every value is written with textContent or a property; no HTML strings, ever.
export function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "text") node.textContent = v;
    else if (k === "class") node.className = v;
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
    else if (k === "value") node.value = v;
    else if (k === "dataset") Object.assign(node.dataset, v);
    else node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat()) if (c != null && c !== false) node.append(c);
  return node;
}
export const $ = (sel, root = document) => root.querySelector(sel);
export const shortId = (id) => (typeof id === "string" && id.length > 18 ? id.slice(0, 8) + "…" + id.slice(-6) : String(id ?? ""));
export function groupThousands(s) {
  const [i, f] = String(s).split(".");
  return i.replace(/\B(?=(\d{3})+(?!\d))/g, ",") + (f ? "." + f : "");
}
/** Base units -> decimal text (BigInt-safe, no floating point). */
export function formatUnits(units, decimals = 8) {
  const v = BigInt(units);
  if (!decimals) return v.toString();
  const s = v.toString().padStart(decimals + 1, "0"),
    frac = s.slice(-decimals).replace(/0+$/, "");
  return s.slice(0, -decimals) + (frac ? "." + frac : "");
}
export function parseUnits(text, decimals = 8) {
  const t = String(text ?? "").trim().replace(/[\s_,]/g, ""),
    m = /^(\d+)(?:\.(\d*))?$/.exec(t);
  if (!m) throw Error("Enter an amount such as 12.5");
  const frac = m[2] ?? "";
  if (frac.length > decimals) throw Error(`At most ${decimals} decimal places`);
  const v = BigInt(m[1]) * 10n ** BigInt(decimals) + BigInt((frac + "0".repeat(decimals)).slice(0, decimals) || "0");
  if (v <= 0n) throw Error("Enter an amount above zero");
  if (v > (1n << 63n) - 1n) throw Error("That amount is too large");
  return v;
}
export const money = (units, decimals, ticker) => `${groupThousands(formatUnits(units, decimals))}${ticker ? " " + ticker : ""}`;
export async function copyText(text, button) {
  let ok = false;
  try {
    if (!text) throw Error("nothing to copy");
    await navigator.clipboard.writeText(text);
    ok = true;
  } catch {
    // A page that frames the wallet may not pass the clipboard permission on: copy a selection instead.
    const box = el("textarea", { class: "offscreen", readonly: true, "aria-hidden": "true", tabindex: "-1", value: text || "" });
    document.body.append(box);
    box.select();
    ok = !!text && document.execCommand("copy");
    box.remove();
  }
  if (button) {
    button.dataset.label ??= button.textContent;
    button.textContent = ok ? "Copied" : "Could not copy";
    clearTimeout(button.copyTimer);
    button.copyTimer = setTimeout(() => (button.textContent = button.dataset.label), 1600);
  }
  return ok;
}
const ICONS = {
  send: "M12 19V5M6 11l6-6 6 6",
  receive: "M12 5v14M6 13l6 6 6-6",
  swap: "M7 4v14M3.5 14.5 7 18l3.5-3.5M17 20V6M13.5 9.5 17 6l3.5 3.5",
  more: "M5.5 12m-.9 0a.9.9 0 1 0 1.8 0 .9.9 0 1 0-1.8 0M12 12m-.9 0a.9.9 0 1 0 1.8 0 .9.9 0 1 0-1.8 0M18.5 12m-.9 0a.9.9 0 1 0 1.8 0 .9.9 0 1 0-1.8 0",
  home: "M4 11.5 12 5l8 6.5V19a1 1 0 0 1-1 1h-4.5v-5h-5v5H5a1 1 0 0 1-1-1z",
  activity: "M3 12h4l3 7 4-14 3 7h4",
  settings: "M4 7h9M17 7h3M4 17h3M11 17h9M15 4.5v5M9 14.5v5",
  lock: "M6.5 11h11a1 1 0 0 1 1 1v7a1 1 0 0 1-1 1h-11a1 1 0 0 1-1-1v-7a1 1 0 0 1 1-1zM8.5 11V8a3.5 3.5 0 0 1 7 0v3",
  eye: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM12 9.2a2.8 2.8 0 1 1 0 5.6 2.8 2.8 0 0 1 0-5.6z",
  eyeOff: "M4 4l16 16M9.9 5.8A9 9 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a16 16 0 0 1-3 3.7M6.3 7.5A15 15 0 0 0 2.5 12S6 18.5 12 18.5a9 9 0 0 0 4-.9M10 10.2a2.8 2.8 0 0 0 3.9 3.9",
  copy: "M9 9h10v11H9zM15 9V4H5v11h4",
  coins: "M12 6.5c3.6 0 6.5 1.1 6.5 2.5s-2.9 2.5-6.5 2.5S5.5 10.4 5.5 9 8.4 6.5 12 6.5zM5.5 9v6c0 1.4 2.9 2.5 6.5 2.5s6.5-1.1 6.5-2.5V9M5.5 12c0 1.4 2.9 2.5 6.5 2.5s6.5-1.1 6.5-2.5",
  tools: "M5 5h6v6H5zM13.5 5H19v6h-5.5zM5 13.5h6V19H5zM16.2 13.5v5.5M13.5 16.2H19",
  refresh: "M19.5 11a7.5 7.5 0 0 0-13.4-3.6L4.5 9.5M4.5 4.5v5h5M4.5 13a7.5 7.5 0 0 0 13.4 3.6l1.6-2.1M19.5 19.5v-5h-5",
  file: "M7 4h7l4 4v12H7zM14 4v4h4",
  shop: "M4 10h16M5.5 10V19h13v-9M4 10l2-5h12l2 5M10 19v-5h4v5",
  close: "M7 7l10 10M17 7 7 17",
  down: "M6 9l6 6 6-6",
  edit: "M4 20h4L19 9l-4-4L4 16zM13 7l4 4",
  back: "M15 5l-7 7 7 7",
  next: "M9 5l7 7-7 7",
  launch: "M12 3c4 3 5.5 7 4.5 12h-9C6.5 10 8 6 12 3zM9 18.5l-1 2.5M15 18.5l1 2.5",
  contacts: "M12 5a3.5 3.5 0 1 1 0 7 3.5 3.5 0 0 1 0-7zM5 20c.5-3.5 3.2-5 7-5s6.5 1.5 7 5",
  external: "M14 4h6v6M20 4l-9 9M18 14v6H4V6h6",
};
/** Line icon: inline SVG built with the DOM (no markup strings, no external files). */
export function icon(name) {
  const svg = document.createElementNS(["http:", "", "www.w3.org", "2000", "svg"].join("/"), "svg"),
    path = document.createElementNS(svg.namespaceURI, "path");
  for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", width: "20", height: "20", fill: "none", stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" })) svg.setAttribute(k, v);
  path.setAttribute("d", ICONS[name]);
  svg.append(path);
  return svg;
}
/** Secret input: no autofill of the phrase into other sites, no spellcheck, no capitalisation. */
export function secretInput(props = {}) {
  return el("input", { type: "password", autocomplete: props.autocomplete ?? "off", spellcheck: "false", autocapitalize: "off", ...props });
}
/** A password field with a button that shows what was typed. */
function withReveal(input) {
  const toggle = el("button", { type: "button", class: "icon-btn", "aria-label": "Show password", onclick: () => {
    const shown = input.type === "password";
    input.type = shown ? "text" : "password";
    toggle.setAttribute("aria-label", shown ? "Hide password" : "Show password");
    toggle.replaceChildren(icon(shown ? "eyeOff" : "eye"));
    input.focus();
  } }, icon("eye"));
  return el("div", { class: "secret" }, input, toggle);
}
/** Runs `fn` while the button is disabled and shows what is going on. */
export async function busy(button, text, fn) {
  if (button.disabled) return;
  const label = button.lastElementChild ?? button,
    was = label.textContent;
  button.disabled = true;
  label.textContent = text;
  try {
    return await fn();
  } finally {
    button.disabled = false;
    label.textContent = was;
  }
}
export function field(label, input, hint) {
  const id = input.id || "f" + Math.random().toString(36).slice(2, 9);
  input.id = id;
  return el("div", { class: "field" }, el("label", { for: id, text: label }), input.type === "password" ? withReveal(input) : input, hint ? el("p", { class: "hint", text: hint }) : null);
}
/** Press-and-hold button: `onConfirm` runs only after `ms` of continuous trusted pressing. */
export function holdButton(text, ms, onConfirm, { isAllowed = () => true } = {}) {
  const fill = el("span", { class: "hold-fill", "aria-hidden": "true" }),
    label = el("span", { class: "hold-label", text }),
    button = el("button", { type: "button", class: "btn primary hold", "aria-label": `${text} (press and hold)` }, fill, label);
  let timer = null,
    started = 0;
  let hintTimer = null;
  const say = (t) => (clearTimeout(hintTimer), (label.textContent = t));
  const cancel = () => {
    // Let go too early: say what the button needs.
    if (timer) {
      say("Keep holding to confirm");
      hintTimer = setTimeout(() => say(text), 1600);
    }
    clearTimeout(timer);
    timer = null;
    button.classList.remove("holding");
    fill.style.transitionDuration = "0ms";
  };
  const start = (e) => {
    if (!e.isTrusted || button.disabled || !isAllowed()) return;
    e.preventDefault();
    started = performance.now();
    fill.style.transitionDuration = ms + "ms";
    button.classList.add("holding");
    say("Keep holding…");
    timer = setTimeout(() => {
      timer = null;
      cancel();
      say(text);
      if (performance.now() - started >= ms - 20 && isAllowed()) onConfirm();
    }, ms);
  };
  button.addEventListener("pointerdown", start);
  for (const ev of ["pointerup", "pointerleave", "pointercancel", "blur"]) button.addEventListener(ev, cancel);
  button.addEventListener("keydown", (e) => {
    if ((e.key === " " || e.key === "Enter") && !e.repeat && !timer) start(e);
  });
  button.addEventListener("keyup", (e) => (e.key === " " || e.key === "Enter") && cancel());
  return button;
}
