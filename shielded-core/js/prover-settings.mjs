import fs from "node:fs";
import { fileURLToPath } from "node:url";
export const DEFAULT_PROVER_SETTINGS = Object.freeze({
  threads: 8,
  segment: 17,
  backend: "official",
});
// Optional settings for the statement v3 proof host. Neither has a default: nothing about
// the v3 host or its image is built into the code.
//   v3Host     absolute path of the v3 proof host binary as seen where it runs (on Windows
//              the host runs inside WSL, so a Linux path, or a drive path that is mapped
//              to /mnt/<drive>/...).
//   v3ImageId  optional operator pin: the image ID the host must report.
// The environment variables LATHEN_PROOF_V3_HOST and LATHEN_PROOF_V3_IMAGE take precedence.
export const V3_HOST_ENV = "LATHEN_PROOF_V3_HOST",
  V3_IMAGE_ENV = "LATHEN_PROOF_V3_IMAGE";
const HOST_PATH = /^(?:\/|[A-Za-z]:[\\/])[A-Za-z0-9_.+\-\/\\]{1,480}$/,
  IMAGE_ID = /^[0-9a-f]{64}$/;
export const validV3HostPath = (value) =>
  typeof value === "string" && HOST_PATH.test(value) && !value.includes("..");
export const validImageId = (value) =>
  typeof value === "string" && IMAGE_ID.test(value);
export function validateProverSettings(value) {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).some(
      (k) =>
        !["threads", "segment", "backend", "v3Host", "v3ImageId", "v4Host", "v4ImageId"].includes(k),
    )
  )
    throw Error("Invalid local prover settings");
  const settings = { ...DEFAULT_PROVER_SETTINGS, ...value };
  if (
    !Number.isInteger(settings.threads) ||
    settings.threads < 1 ||
    settings.threads > 16 ||
    !Number.isInteger(settings.segment) ||
    settings.segment < 16 ||
    settings.segment > 19 ||
    !["official", "native-cpu"].includes(settings.backend) ||
    ("v3Host" in settings && !validV3HostPath(settings.v3Host)) ||
    ("v3ImageId" in settings && !validImageId(settings.v3ImageId)) ||
    ("v4Host" in settings && !validV3HostPath(settings.v4Host)) ||
    ("v4ImageId" in settings && !validImageId(settings.v4ImageId))
  )
    throw Error("Invalid local prover settings");
  return settings;
}
export function readProverSettings(
  file = fileURLToPath(
    new URL("../.runtime/prover-settings.json", import.meta.url),
  ),
) {
  if (!fs.existsSync(file)) return { ...DEFAULT_PROVER_SETTINGS };
  if (fs.statSync(file).size > 4096)
    throw Error("Local prover settings too large");
  return validateProverSettings(JSON.parse(fs.readFileSync(file, "utf8")));
}
/**
 * Where the statement v3 proof host is and which image the operator pins, from the
 * environment first and the validated settings second. Returns {host, imageId} with
 * `null` for anything not configured; a malformed value throws (fail closed).
 */
export function resolveV3Host(settings = {}, env = {}) {
  const host = env[V3_HOST_ENV] || settings.v3Host || null,
    imageId = env[V3_IMAGE_ENV] || settings.v3ImageId || null;
  if (host !== null && !validV3HostPath(host))
    throw Error("Invalid local prover configuration");
  if (imageId !== null && !validImageId(imageId))
    throw Error("Invalid local prover configuration");
  return { host, imageId };
}
// Statement v4 proof host: exactly parallel to v3. Nothing is built in.
//   v4Host     absolute path of the v4 proof host binary as seen where it runs.
//   v4ImageId  optional operator pin: the image ID the host must report.
// LATHEN_PROOF_V4_HOST and LATHEN_PROOF_V4_IMAGE take precedence. The image a v4 proof must
// carry is the `proofImageId` of the v4 genesis document and is supplied by the caller.
export const V4_HOST_ENV = "LATHEN_PROOF_V4_HOST",
  V4_IMAGE_ENV = "LATHEN_PROOF_V4_IMAGE";
export function resolveV4Host(settings = {}, env = {}) {
  const host = env[V4_HOST_ENV] || settings.v4Host || null,
    imageId = env[V4_IMAGE_ENV] || settings.v4ImageId || null;
  if (host !== null && !validV3HostPath(host))
    throw Error("Invalid local prover configuration");
  if (imageId !== null && !validImageId(imageId))
    throw Error("Invalid local prover configuration");
  return { host, imageId };
}
/** True when the environment asks the proof SDK for development (fake-receipt) mode. */
export const developmentModeRequested = (env = {}) =>
  Object.keys(env).some((name) => name.toUpperCase() === "RISC0_DEV_MODE");
