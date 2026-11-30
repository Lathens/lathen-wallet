// Statement v5 genesis document: the v4 document (js/v4-genesis.mjs, same validator, same
// consensus / limits / market / time / upgrade rules) with these substitutions only:
//   format "lathen-genesis/v5", version 5, statementVersion 5,
//   proofSuite "plonky3-koalabear-poseidon2-stark/v5",
//   circuitId (64 hex, the SHA-256 circuit identifier of staging/v5/FORMAT.md 12) and
//   parameterSetId (the proof parameter-set label reported by the verifier's info())
//     instead of proofImageId,
//   chainId a canonical Digest (default PB_17 of 32 fresh random bytes), the launch-fee asset a
//   canonical Digest, the native asset id PB_18("Lathen native coin XLH") and v5 genesis leaves.
// domain = PB_16(chain ‖ genesis_hash). genesis_hash is SHA-512 of the canonical JSON, as in v4.
import { randomBytes } from "node:crypto";
import {
  validateGenesisWith,
  buildGenesisWith,
  createGenesisWith,
  genesisHashV4,
  consensusSummaryV4,
  consensusSummaryOfSetV4,
  genesisValidatorSetV4,
  pathTouchesRuntime,
} from "./v4-genesis.mjs";
import { statementDomain, chainIdFromSeed, isCanonicalDigest, MAX_PROOF_BYTES, MAX_PROOF_CHARS } from "./v5-codec.mjs";
import { NATIVE_ASSET_ID, validateNativeV5 } from "./v5-native.mjs";

export const GENESIS_FORMAT_V5 = "lathen-genesis/v5";
export const PROOF_SUITE_V5 = "plonky3-koalabear-poseidon2-stark/v5";
// A parameter-set label as the module's info() reports it, e.g.
// "lathen-v5/koalabear-ext4/keccak256/hiding-fri/blowup4-q44-pow16/1" (FORMAT.md 12): lowercase
// segments separated by single slashes, at most 128 characters.
const PARAMETER_SET = /^(?=.{1,128}$)[a-z0-9][a-z0-9._-]*(\/[a-z0-9][a-z0-9._-]*)*$/;

export const GENESIS_PROFILE_V5 = Object.freeze({
  label: "v5",
  format: GENESIS_FORMAT_V5,
  version: 5,
  proofSuite: PROOF_SUITE_V5,
  proofKeys: ["circuitId"],
  extraKeys: ["parameterSetId"],
  checkExtra(g, bad) {
    if (typeof g.parameterSetId !== "string" || !PARAMETER_SET.test(g.parameterSetId))
      bad("parameterSetId must be a short lowercase label");
    // FORMAT.md 11: a proof is at most 262,144 bytes, so a v5 chain never admits longer text.
    if (g.limits && typeof g.limits === "object" && Number.isSafeInteger(g.limits.maxProofChars) && g.limits.maxProofChars > MAX_PROOF_CHARS)
      bad(`limits.maxProofChars must be at most ${MAX_PROOF_CHARS} (a ${MAX_PROOF_BYTES}-byte proof)`);
  },
  checkChainId: isCanonicalDigest,
  checkAsset: (asset) => asset === "00".repeat(32) || isCanonicalDigest(asset),
  nativeAssetId: NATIVE_ASSET_ID,
  validateNative: validateNativeV5,
  defaultChainId: () => chainIdFromSeed(randomBytes(32)),
});

export const validateGenesisV5 = (genesis) => validateGenesisWith(GENESIS_PROFILE_V5, genesis);
export const genesisHashV5 = genesisHashV4;
/** The `domain` every v5 statement of this chain carries: PB_16(chain ‖ genesis_hash). */
export const genesisDomainV5 = (genesis) => statementDomain(genesis.chainId, genesisHashV5(genesis));
export const consensusSummaryV5 = consensusSummaryV4;
export const consensusSummaryOfSetV5 = consensusSummaryOfSetV4;
export const genesisValidatorSetV5 = genesisValidatorSetV4;
export { pathTouchesRuntime };

/**
 * Pure: builds and validates a v5 genesis. `circuitId` and `parameterSetId` are REQUIRED and
 * come from the reviewed v5 verifier (its info()); they are never invented here. Other
 * parameters as buildGenesisV4; `native` comes from js/v5-native-allocation.mjs.
 */
export const buildGenesisV5 = (parameters = {}) => buildGenesisWith(GENESIS_PROFILE_V5, { maxProofChars: MAX_PROOF_CHARS, ...parameters });

/** createGenesisV4 for v5 (same refusals: `.runtime`, non-empty directory, never overwrite). */
export const createGenesisV5 = (options = {}) =>
  createGenesisWith(
    {
      build: buildGenesisV5,
      domainOf: (genesis) => genesisDomainV5(genesis),
      check: (p) => {
        if (typeof p.circuitId !== "string" || typeof p.parameterSetId !== "string")
          throw Error("The v5 circuit identifier and parameter set must be supplied");
      },
    },
    options,
  );
