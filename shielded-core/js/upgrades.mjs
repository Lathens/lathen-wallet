import fs from "node:fs";
import path from "node:path";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { canonical, bytes, hash512 } from "./primitives.mjs";
const CONTEXT = new TextEncoder().encode("Lathen/proof-upgrade/v1");
export const upgradeDigest = (value) => hash512(Buffer.from(canonical(value)));
// `deterministic` (no added signing entropy) exists for reproducible TEST-ONLY
// fixtures; the default is the library's hedged signing, as before.
export function signUpgrade(payload, key, { deterministic = false } = {}) {
  return {
    payload,
    signature: Buffer.from(
      ml_dsa87.sign(Buffer.from(canonical(payload)), key, {
        context: CONTEXT,
        ...(deterministic ? { extraEntropy: false } : {}),
      }),
    ).toString("base64"),
  };
}
/**
 * Statement versions an upgrade may activate, with the fixed `purpose` string
 * of each. Version 2 is the existing public-swap upgrade; its rules are
 * unchanged. Version 3 (docs/protocol/phase2-wallet-exchange.md section 8.2)
 * may only replace statement version 2.
 */
export const UPGRADE_PURPOSES = Object.freeze({
  2: "Lathen/shielded-swap-upgrade/v2",
  3: "Lathen/shielded-wallet-upgrade/v3",
});
const UPGRADE_VERSIONS = Object.keys(UPGRADE_PURPOSES).map(Number);
/**
 * Validates an ordered upgrade schedule. Every entry is signed by the genesis
 * validator key over its canonical payload and bound to the chain, the
 * genesis document, the image it replaces and the tip/root at the height
 * before it activates (the ledger compares that anchor with its verified
 * history when the height is reached). Across entries the statement version
 * and the activation height both strictly increase, and each entry's
 * `previousImageId` is the image active immediately before it. A list that is
 * not such a sequence is refused as a whole.
 */
export function validateUpgrades(genesis, upgrades) {
  if (!Array.isArray(upgrades) || upgrades.length > UPGRADE_VERSIONS.length)
    throw Error("Unsupported upgrade schedule");
  if (upgrades.length > 1) {
    let last = 0;
    for (const upgrade of upgrades) {
      const version = upgrade?.payload?.statementVersion;
      if (!UPGRADE_VERSIONS.includes(version) || version <= last)
        throw Error("Unsupported upgrade schedule");
      last = version;
    }
  }
  let previous = {
    version: genesis.statementVersion || 1,
    imageId: genesis.proofImageId,
    activationHeight: null,
  };
  for (const upgrade of upgrades) {
    if (
      !upgrade ||
      Object.keys(upgrade).sort().join(",") !== "payload,signature"
    )
      throw Error("Invalid upgrade envelope");
    const p = upgrade.payload;
    if (
      !p ||
      Object.keys(p).sort().join(",") !==
        [
          "purpose",
          "chainId",
          "genesisHash",
          "activationHeight",
          "anchorHeight",
          "anchorRoot",
          "anchorBlock",
          "previousImageId",
          "proofImageId",
          "statementVersion",
        ]
          .sort()
          .join(",")
    )
      throw Error("Invalid upgrade fields");
    if (
      !UPGRADE_VERSIONS.includes(p.statementVersion) ||
      p.purpose !== UPGRADE_PURPOSES[p.statementVersion] ||
      p.chainId !== genesis.chainId ||
      p.genesisHash !== upgradeDigest(genesis) ||
      p.previousImageId !== previous.imageId ||
      !Number.isSafeInteger(p.activationHeight) ||
      p.activationHeight < 2 ||
      p.anchorHeight !== p.activationHeight - 1 ||
      // A later entry activates strictly after the entry before it.
      (previous.activationHeight !== null &&
        p.activationHeight <= previous.activationHeight) ||
      // Statement v3 replaces statement v2 only, and always with a new image.
      (p.statementVersion === 3 &&
        (previous.version !== 2 || p.proofImageId === p.previousImageId))
    )
      throw Error("Invalid upgrade domain or activation");
    bytes(p.proofImageId);
    bytes(p.anchorRoot);
    bytes(p.anchorBlock, 64);
    const signature = Buffer.from(upgrade.signature || "", "base64");
    if (
      signature.toString("base64") !== upgrade.signature ||
      !ml_dsa87.verify(
        signature,
        Buffer.from(canonical(p)),
        Buffer.from(genesis.validatorPublicKey, "base64"),
        { context: CONTEXT },
      )
    )
      throw Error("Required ML-DSA upgrade signature failed");
    previous = {
      version: p.statementVersion,
      imageId: p.proofImageId,
      activationHeight: p.activationHeight,
    };
  }
  return upgrades;
}
/**
 * State directory an entry point should use when it was given none: the
 * LATHEN_STATE_DIR variable, else the historical working-directory-relative
 * `.runtime`. A set-but-empty variable is an error, never a silent fallback.
 */
export function defaultStateDir(env = process.env) {
  const value = env.LATHEN_STATE_DIR;
  if (value === undefined) return ".runtime";
  if (String(value).trim() === "") throw Error("LATHEN_STATE_DIR is set but empty");
  return String(value);
}
/** The upgrade manifest of a state directory. */
export const upgradesFile = (stateDir = defaultStateDir()) =>
  path.join(stateDir, "upgrades.json");
// With no `file` this reads <state dir>/upgrades.json, where the state
// directory follows LATHEN_STATE_DIR and is `.runtime` when that is unset
// (the historical default, unchanged).
export function readUpgrades(genesis, file = upgradesFile()) {
  return validateUpgrades(
    genesis,
    fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : [],
  );
}
