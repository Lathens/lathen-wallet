// Invoices: what was asked for, and what arrived for it. Pure functions, shared by the wallet's
// Business section and the platform connector (wallet-business/). A payment belongs to an invoice
// when its hidden reference is the invoice's and its asset matches; amounts add up.
export const REFERENCE = /^[A-Za-z0-9._-]{1,64}$/;
export const INVOICE_STATES = Object.freeze(["waiting", "partial", "paid", "overpaid", "expired", "cancelled"]);

/** invoice: { id, reference, asset, amount (base units), createdAt, expiresAt|null, cancelled } */
export function newInvoice({ id, reference, asset, amount, ticker, decimals, description = "", expiresAt = null, now }) {
  if (!REFERENCE.test(reference)) throw Error("A reference has 1 to 64 letters, digits, dots, dashes or underscores");
  if (!/^[0-9a-f]{64}$/.test(asset)) throw Error("Unknown asset");
  if (!/^[1-9]\d{0,18}$/.test(String(amount)) || BigInt(amount) >= 1n << 63n) throw Error("The amount must be positive");
  if (expiresAt !== null && !(Number.isSafeInteger(expiresAt) && expiresAt > now)) throw Error("The invoice must expire in the future");
  return { id, reference, asset, amount: String(amount), ticker: String(ticker ?? "").slice(0, 12), decimals: Number(decimals) || 0, description: String(description).slice(0, 200), createdAt: now, expiresAt, cancelled: false };
}
/**
 * State of an invoice from the payments that carry its reference.
 * payments: [{ id, asset, amount, reference, time (block time ms), height }]
 * A payment in a block after the expiry still counts as received, and is marked late.
 */
export function invoiceState(invoice, payments, now) {
  const mine = payments.filter((p) => p.reference === invoice.reference && p.asset === invoice.asset),
    received = mine.reduce((s, p) => s + BigInt(p.amount), 0n), due = BigInt(invoice.amount),
    late = invoice.expiresAt !== null && mine.some((p) => p.time !== null && p.time > invoice.expiresAt);
  let state;
  if (received > due) state = "overpaid";
  else if (received === due) state = "paid";
  else if (invoice.cancelled) state = "cancelled";
  else if (invoice.expiresAt !== null && now > invoice.expiresAt) state = "expired";
  else state = received > 0n ? "partial" : "waiting";
  return { state, received: received.toString(), due: (received >= due ? 0n : due - received).toString(), late, payments: mine.map((p) => p.id), paidAt: received >= due ? Math.max(...mine.map((p) => p.time ?? 0)) || null : null };
}
/** Payments whose reference names no invoice (or the wrong asset): shown, never counted. */
export const unmatched = (invoices, payments) => {
  const known = new Set(invoices.map((i) => i.reference + "|" + i.asset));
  return payments.filter((p) => !known.has(p.reference + "|" + p.asset));
};
