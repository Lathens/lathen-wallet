// The native coin XLH of a statement v5 chain. Same economics and the same genesis
// allocation rules as js/v4-native.mjs (1,000,000,000 XLH, 8 decimals, all at genesis, nothing
// can mint more); only what the hash change forces differs (staging/v5/FORMAT.md 3.4, 10.13):
//   NATIVE_ASSET_ID = PB_18("Lathen native coin XLH")                (a canonical Digest)
//   genesis leaf    = H_3(binding ‖ NATIVE_ASSET_ID ‖ amt(amount)),  binding a canonical Digest
// Pure: no I/O, no randomness.
import { NATIVE_ASSET_ID, noteLeaf, isCanonicalDigest } from "./v5-codec.mjs";
import {
  NATIVE_TICKER,
  NATIVE_NAME,
  NATIVE_DECIMALS,
  NATIVE_UNIT,
  NATIVE_TOTAL_SUPPLY,
  MAX_GENESIS_NOTES,
  DEFAULT_GENESIS_NOTES,
  validateNativeWith,
  nativeSupplyV4,
  splitEqualV4,
  formatNativeAmount,
  parseNativeAmount,
} from "./v4-native.mjs";

export {
  NATIVE_ASSET_ID,
  NATIVE_TICKER,
  NATIVE_NAME,
  NATIVE_DECIMALS,
  NATIVE_UNIT,
  NATIVE_TOTAL_SUPPLY,
  MAX_GENESIS_NOTES,
  DEFAULT_GENESIS_NOTES,
  formatNativeAmount,
  parseNativeAmount,
};
export const splitEqualV5 = splitEqualV4;

export const NATIVE_PROFILE_V5 = Object.freeze({
  label: "v5",
  assetId: NATIVE_ASSET_ID,
  leaf: (amount, binding) => noteLeaf(binding, NATIVE_ASSET_ID, BigInt(amount)),
  bindingOk: isCanonicalDigest,
});
/** Strict validation of `genesis.native` of a v5 genesis; returns the leaves (hex, tree order). */
export const validateNativeV5 = (native, options) => validateNativeWith(NATIVE_PROFILE_V5, native, options);
/** Genesis note leaves of a VALIDATED v5 genesis; [] without a native coin. */
export const genesisLeavesV5 = (genesis) =>
  genesis.native ? genesis.native.allocation.map((n) => noteLeaf(n.binding, NATIVE_ASSET_ID, BigInt(n.amount))) : [];
/** The public supply read: identical shape to v4 (a constant of the genesis). */
export const nativeSupplyV5 = nativeSupplyV4;
