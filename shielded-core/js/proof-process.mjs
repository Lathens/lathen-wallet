import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import {
  readProverSettings,
  validateProverSettings,
  DEFAULT_PROVER_SETTINGS,
  resolveV3Host,
  resolveV4Host,
  validImageId,
  developmentModeRequested,
} from "./prover-settings.mjs";
import { encodeWitness } from "./v3-codec.mjs";
import { encodeWitness as encodeWitnessV4 } from "./v4-codec.mjs";
const ROOT = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
function linuxPath(p) {
  const match = p.match(/^([A-Za-z]):[\\/](.*)$/);
  return match
    ? "/mnt/" + match[1].toLowerCase() + "/" + match[2].replaceAll("\\", "/")
    : p;
}
export const PROOF_ERROR_DETAIL_CHARS = 2000;
/**
 * One bounded line without control characters, for a local operator log.
 * Process output is never trusted as text for a client.
 */
export function sanitizeProofDetail(text, max = PROOF_ERROR_DETAIL_CHARS) {
  return String(text ?? "")
    .replace(/[^\x20-\x7e]+/g, " ")
    .trim()
    .slice(-max);
}
/**
 * An Error whose `message` is one of a few fixed strings. What the prover or
 * verifier process wrote to stderr (or how spawning failed) is kept only on
 * the NON-ENUMERABLE `detail` property, bounded and sanitised, so it is not
 * serialised, spread or forwarded with the error by accident. Callers that
 * answer clients must send `message` at most; an operator log may add
 * `proofErrorDetail(error)`.
 */
function proofError(message, detail) {
  const error = Error(message),
    text = sanitizeProofDetail(detail);
  if (text)
    Object.defineProperty(error, "detail", {
      value: text,
      enumerable: false,
      writable: false,
      configurable: false,
    });
  return error;
}
/** The operator-only detail of an error thrown by proofProcess, or "". */
export const proofErrorDetail = (error) =>
  typeof error === "object" && error !== null && typeof error.detail === "string"
    ? error.detail
    : "";
/**
 * Collects the result of a spawned proof host. Exported so the plumbing can
 * be tested with a stand-in child object; proofProcess is its only caller.
 * Every failure rejects, as before:
 *  - deadline (15 min for prove, 2 min otherwise): child killed,
 *    "Proof process timed out; ..."
 *  - more than 48 MiB of stdout: child killed, "Proof response too large"
 *  - the process cannot be started: "Proof process could not be started"
 *  - non-zero exit: "Proof operation rejected"
 *  - exit 0 with anything but one JSON document: "Malformed proof process response"
 */
export function collectProofChild(
  child,
  command,
  {
    timeoutMs = command === "prove" ? 900000 : 120000,
    maxBytes = 48 * 1024 * 1024,
  } = {},
) {
  return new Promise((resolve, reject) => {
    let stdout = "",
      stderr = "";
    let size = 0;
    const timer = setTimeout(() => {
      child.kill();
      reject(
        proofError(
          "Proof process timed out; no transaction was automatically resubmitted.",
          stderr,
        ),
      );
    }, timeoutMs);
    child.stdout.on("data", (data) => {
      size += data.length;
      if (size > maxBytes) {
        child.kill();
        return reject(Error("Proof response too large"));
      }
      stdout += data;
    });
    child.stderr.on("data", (data) => {
      if (stderr.length < 8000) stderr += data.toString();
    });
    child.on("error", (error) => {
      clearTimeout(timer);
      reject(
        proofError("Proof process could not be started", error?.code ?? error?.message),
      );
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (code !== 0)
        return reject(
          proofError(
            "Proof operation rejected",
            `exit ${code}: ${stderr.slice(-4000)}`,
          ),
        );
      try {
        resolve(JSON.parse(stdout.trim()));
      } catch {
        reject(Error("Malformed proof process response"));
      }
    });
  });
}
/**
 * Statement v3 proof host (same stdin-JSON protocol as the staged host in
 * staging/v3/host: `info`, `prove`, `execute`, `verify`).
 *
 * Nothing about the v3 host is built in. Its path comes from the environment variable
 * LATHEN_PROOF_V3_HOST or the `v3Host` prover setting; without one every v3 call is
 * refused ("Invalid local prover configuration"). The image a result must carry comes from
 * the caller, who takes it from the signed upgrade schedule (`expectedImage`), and
 * optionally from the operator pin (LATHEN_PROOF_V3_IMAGE / `v3ImageId`):
 *  - `prove` without an expected image is refused before anything is spawned;
 *  - a pin that differs from the expected image is refused before anything is spawned;
 *  - a result whose `imageId` differs from the expected (or pinned) image is refused.
 * A ledger that calls `verify` without an expected image still compares the reported
 * image with its schedule itself.
 *
 * `prove` and `execute` send the 1774 canonical witness bytes as
 * {"witness_wire": "<hex>"}; `verify` sends {"proof": "<base64 receipt>"}.
 * `spawnChild`, `env`, `platform` and `exists` are injectable for tests only.
 */
export function proofProcessV3(
  command,
  input = {},
  {
    settings = DEFAULT_PROVER_SETTINGS,
    expectedImage,
    env = process.env,
    platform = process.platform,
    spawnChild = spawn,
    exists = fs.existsSync,
  } = {},
) {
  return new Promise((resolve, reject) => {
    const refuse = () => reject(Error("Invalid local prover configuration"));
    if (!["info", "prove", "verify", "execute"].includes(command))
      return reject(Error("Invalid proof command"));
    // Fake receipts are never an option: refuse to start anything if the environment
    // asks the proof SDK for its development mode (the host refuses it as well).
    if (developmentModeRequested(env))
      return reject(Error("Development mode is forbidden"));
    let configured, checked;
    try {
      checked = validateProverSettings({ ...settings });
      configured = resolveV3Host(checked, env);
    } catch {
      return refuse();
    }
    const { threads, backend } = checked,
      // The staged host accepts a segment limit of 2^17 to 2^19 only.
      segment = Math.max(17, checked.segment);
    if (!configured.host) return refuse();
    if (expectedImage !== undefined && !validImageId(expectedImage))
      return refuse();
    if (command === "prove" && expectedImage === undefined) return refuse();
    if (
      expectedImage !== undefined &&
      configured.imageId &&
      configured.imageId !== expectedImage
    )
      return reject(
        Error("Configured v3 proof image differs from the scheduled image"),
      );
    const required = expectedImage ?? configured.imageId ?? null;
    let payload;
    if (command === "prove" || command === "execute") {
      try {
        payload = { witness_wire: encodeWitness(input).toString("hex") };
      } catch {
        return reject(Error("Invalid v3 witness"));
      }
    } else if (command === "verify") {
      if (!input || typeof input.proof !== "string")
        return reject(Error("Invalid proof"));
      payload = { proof: input.proof };
    } else payload = {};
    const root = linuxPath(ROOT),
      windows = platform === "win32",
      host = windows ? linuxPath(configured.host) : configured.host,
      r0vm =
        backend === "native-cpu"
          ? `${root}/.tools/native-r0vm/bin/r0vm`
          : `${root}/.tools/risc0/extensions/v3.1.0-cargo-risczero-x86_64-unknown-linux-gnu/r0vm`,
      localArgs = [
        "--kill-after=5s",
        command === "prove" ? "14m" : "110s",
        host,
        command,
      ],
      variables = {
        RAYON_NUM_THREADS: "2",
        LATHEN_PROVER_THREADS: String(threads),
        LATHEN_SEGMENT_PO2: String(segment),
        RISC0_HOME: `${root}/.tools/risc0`,
        LATHEN_R0VM: r0vm,
      },
      args = windows
        ? [
            "-d",
            "Ubuntu-22.04",
            "--",
            "env",
            ...Object.entries(variables).map(([k, v]) => `${k}=${v}`),
            "timeout",
            ...localArgs,
          ]
        : localArgs;
    if (
      (command === "prove" || command === "execute") &&
      backend === "native-cpu" &&
      !exists(path.join(ROOT, ".tools/native-r0vm/bin/r0vm"))
    )
      return reject(Error("Native CPU prover has not been built"));
    let child;
    try {
      child = spawnChild(windows ? "wsl" : "timeout", args, {
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
        env: { ...env, ...variables },
      });
    } catch (error) {
      return reject(
        proofError("Proof process could not be started", error?.code),
      );
    }
    collectProofChild(child, command).then((result) => {
      if (
        !result ||
        typeof result !== "object" ||
        typeof result.imageId !== "string"
      )
        return reject(Error("Malformed proof process response"));
      if (required !== null && result.imageId !== required)
        return reject(
          Error("Proof host image does not match the scheduled v3 image"),
        );
      resolve(result);
    }, reject);
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify(payload));
  });
}
/**
 * Statement v4 proof host (stdin-JSON protocol of staging/v4/host: `info`, `prove`,
 * `execute`, `verify`). Exactly parallel to proofProcessV3.
 *
 * Nothing about the v4 host is built in. Its path comes from the environment variable
 * LATHEN_PROOF_V4_HOST or the `v4Host` prover setting; without one every v4 call is refused
 * ("Invalid local prover configuration"). The image a result must carry comes from the
 * caller, who takes it from the v4 GENESIS document (`expectedImage`), and optionally from
 * the operator pin (LATHEN_PROOF_V4_IMAGE / `v4ImageId`):
 *  - `prove` and `verify` without an expected image are refused before anything is spawned;
 *  - a pin that differs from the expected image is refused before anything is spawned;
 *  - a result whose `imageId` differs from the expected image is refused.
 * The host accepts a segment limit of 2^17 to 2^19 only (at 2^16 the proof shape would
 * change), so a smaller configured value is raised to 17. Development mode is refused.
 *
 * `prove` and `execute` send the 3584 canonical witness bytes as {"witness_wire": "<hex>"};
 * `verify` sends {"proof": "<base64 receipt>"}; the `journal` of a result (1336 hex) is the
 * authoritative statement encoding. What the host wrote to stderr is never part of an
 * error message. `spawnChild`, `env`, `platform` and `exists` are injectable for tests only.
 */
export function proofProcessV4(
  command,
  input = {},
  {
    settings = DEFAULT_PROVER_SETTINGS,
    expectedImage,
    env = process.env,
    platform = process.platform,
    spawnChild = spawn,
    exists = fs.existsSync,
  } = {},
) {
  return new Promise((resolve, reject) => {
    const refuse = () => reject(Error("Invalid local prover configuration"));
    if (!["info", "prove", "verify", "execute"].includes(command))
      return reject(Error("Invalid proof command"));
    if (developmentModeRequested(env))
      return reject(Error("Development mode is forbidden"));
    let configured, checked;
    try {
      checked = validateProverSettings({ ...settings });
      configured = resolveV4Host(checked, env);
    } catch {
      return refuse();
    }
    const { threads, backend } = checked,
      segment = Math.max(17, checked.segment);
    if (!configured.host) return refuse();
    if (expectedImage !== undefined && !validImageId(expectedImage))
      return refuse();
    // A v4 chain always knows its image (it is in the genesis): proving or verifying
    // without naming it is refused before anything is spawned.
    if ((command === "prove" || command === "verify") && expectedImage === undefined)
      return refuse();
    if (
      expectedImage !== undefined &&
      configured.imageId &&
      configured.imageId !== expectedImage
    )
      return reject(
        Error("Configured v4 proof image differs from the genesis image"),
      );
    const required = expectedImage ?? configured.imageId ?? null;
    let payload;
    if (command === "prove" || command === "execute") {
      try {
        payload = { witness_wire: encodeWitnessV4(input).toString("hex") };
      } catch {
        return reject(Error("Invalid v4 witness"));
      }
    } else if (command === "verify") {
      if (!input || typeof input.proof !== "string")
        return reject(Error("Invalid proof"));
      payload = { proof: input.proof };
    } else payload = {};
    const root = linuxPath(ROOT),
      windows = platform === "win32",
      host = windows ? linuxPath(configured.host) : configured.host,
      r0vm =
        backend === "native-cpu"
          ? `${root}/.tools/native-r0vm/bin/r0vm`
          : `${root}/.tools/risc0/extensions/v3.1.0-cargo-risczero-x86_64-unknown-linux-gnu/r0vm`,
      localArgs = [
        "--kill-after=5s",
        command === "prove" ? "14m" : "110s",
        host,
        command,
      ],
      variables = {
        RAYON_NUM_THREADS: "2",
        LATHEN_PROVER_THREADS: String(threads),
        LATHEN_SEGMENT_PO2: String(segment),
        RISC0_HOME: `${root}/.tools/risc0`,
        LATHEN_R0VM: r0vm,
      },
      args = windows
        ? [
            "-d",
            "Ubuntu-22.04",
            "--",
            "env",
            ...Object.entries(variables).map(([k, v]) => `${k}=${v}`),
            "timeout",
            ...localArgs,
          ]
        : localArgs;
    if (
      (command === "prove" || command === "execute") &&
      backend === "native-cpu" &&
      !exists(path.join(ROOT, ".tools/native-r0vm/bin/r0vm"))
    )
      return reject(Error("Native CPU prover has not been built"));
    let child;
    try {
      child = spawnChild(windows ? "wsl" : "timeout", args, {
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
        env: { ...env, ...variables },
      });
    } catch (error) {
      return reject(
        proofError("Proof process could not be started", error?.code),
      );
    }
    collectProofChild(child, command).then((result) => {
      if (
        !result ||
        typeof result !== "object" ||
        typeof result.imageId !== "string"
      )
        return reject(Error("Malformed proof process response"));
      if (required !== null && result.imageId !== required)
        return reject(
          Error("Proof host image does not match the v4 genesis image"),
        );
      // The 668-byte journal is the authoritative statement encoding of a v4 result.
      if (
        (command === "prove" || command === "verify") &&
        (typeof result.journal !== "string" ||
          !/^[0-9a-f]{1336}$/.test(result.journal))
      )
        return reject(Error("Malformed proof process response"));
      resolve(result);
    }, reject);
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify(payload));
  });
}
export function proofProcess(command, input = {}, options = {}) {
  return new Promise((resolve, reject) => {
    if (!["info", "prove", "verify", "execute"].includes(command))
      return reject(Error("Invalid proof command"));
    const { version = 2, ...given } = options;
    // Only a statement v3 or v4 call may name the image the chain expects; where a proof
    // host is can never be given per call.
    const { imageId: expectedImage, ...v3Overrides } = given,
      overrides = version === 3 || version === 4 ? v3Overrides : given;
    if (
      ["v3Host", "v3ImageId", "v4Host", "v4ImageId"].some((key) => key in overrides)
    )
      return reject(Error("Invalid local prover settings"));
    const settings = validateProverSettings({
        ...(command === "prove" || command === "execute"
          ? readProverSettings()
          : DEFAULT_PROVER_SETTINGS),
        ...overrides,
      }),
      { threads, segment, backend } = settings;
    if (version === 3)
      return proofProcessV3(command, input, { settings, expectedImage }).then(
        resolve,
        reject,
      );
    // Statement v4 (a fresh v4 chain): the same dispatch with its own host and the image
    // of the v4 genesis document.
    if (version === 4)
      return proofProcessV4(command, input, { settings, expectedImage }).then(
        resolve,
        reject,
      );
    if (
      ![1, 2].includes(version) ||
      !Number.isInteger(threads) ||
      threads < 1 ||
      threads > 16 ||
      !Number.isInteger(segment) ||
      segment < 16 ||
      segment > 19
    )
      return reject(Error("Invalid local prover configuration"));
    const root = linuxPath(ROOT),
      r0vm =
        backend === "native-cpu"
          ? `${root}/.tools/native-r0vm/bin/r0vm`
          : `${root}/.tools/risc0/extensions/v3.1.0-cargo-risczero-x86_64-unknown-linux-gnu/r0vm`,
      localArgs = [
        "--kill-after=5s",
        command === "prove" ? "14m" : "110s",
        `${root}/.tools/lathen-proof-v${version}`,
        command,
      ],
      args =
        process.platform === "win32"
          ? [
              "-d",
              "Ubuntu-22.04",
              "--",
              "env",
              "RAYON_NUM_THREADS=2",
              `LATHEN_PROVER_THREADS=${threads}`,
              `LATHEN_SEGMENT_PO2=${segment}`,
              `RISC0_HOME=${root}/.tools/risc0`,
              `LATHEN_R0VM=${r0vm}`,
              "timeout",
              ...localArgs,
            ]
          : localArgs;
    const executable = process.platform === "win32" ? "wsl" : "timeout";
    if (
      (command === "prove" || command === "execute") &&
      backend === "native-cpu" &&
      !fs.existsSync(path.join(ROOT, ".tools/native-r0vm/bin/r0vm"))
    )
      return reject(Error("Native CPU prover has not been built"));
    const child = spawn(executable, args, {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      env: {
        ...process.env,
        RAYON_NUM_THREADS: "2",
        LATHEN_PROVER_THREADS: String(threads),
        LATHEN_SEGMENT_PO2: String(segment),
        RISC0_HOME: `${root}/.tools/risc0`,
        LATHEN_R0VM: r0vm,
      },
    });
    collectProofChild(child, command).then(resolve, reject);
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify(input));
  });
}
