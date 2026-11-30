// Amounts are BigInt base units everywhere. XLH has 8 decimals (docs/economics/
// native-coin-implementation.md); other assets carry their own decimals (launch tokens) or are
// shown in base units (plain issued assets).
import { MAX_AMOUNT } from "../v5-codec.mjs";

export const XLH_DECIMALS = 8;
export const XLH_TICKER = "XLH";

/** "12.5" -> 1250000000n for 8 decimals. Refuses more decimals than allowed, signs, exponents. */
export function parseUnits(text, decimals = XLH_DECIMALS) {
  const t = String(text ?? "").trim().replace(/[\s_,]/g, "");
  const m = /^(\d+)(?:\.(\d*))?$/.exec(t);
  if (!m) throw Error("Enter an amount such as 12.5");
  const frac = m[2] ?? "";
  if (frac.length > decimals) throw Error(`At most ${decimals} decimal places`);
  const v = BigInt(m[1]) * 10n ** BigInt(decimals) + BigInt((frac + "0".repeat(decimals)).slice(0, decimals) || "0");
  if (v > MAX_AMOUNT) throw Error("Amount is too large");
  return v;
}
/** 1250000000n -> "12.5" (8 decimals); trailing zeros dropped, at least one integer digit. */
export function formatUnits(units, decimals = XLH_DECIMALS, { minFraction = 0 } = {}) {
  const v = BigInt(units);
  if (v < 0n) throw Error("negative amount");
  if (decimals === 0) return v.toString();
  const s = v.toString().padStart(decimals + 1, "0"),
    int = s.slice(0, -decimals),
    frac = s.slice(-decimals).replace(/0+$/, "").padEnd(minFraction, "0");
  return frac ? `${int}.${frac}` : int;
}
/** Groups thousands for display: "12345.5" -> "12,345.5". */
export const groupThousands = (s) => {
  const [i, f] = String(s).split(".");
  return i.replace(/\B(?=(\d{3})+(?!\d))/g, ",") + (f ? "." + f : "");
};
