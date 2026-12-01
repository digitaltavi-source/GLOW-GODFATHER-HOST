#!/usr/bin/env node
/**
 * Fail-Closed Private Runtime Assembly Verifier & Launcher for GLOW-GODFATHER-HOST.
 *
 * Incorporates cross-factory scars from GLOW-VIDEO-HOST & GLOW-WEB-HOST (GWF-AUD-207-10):
 * - Uses lstatSync everywhere to reject symlinks and non-regular files.
 * - Verifies exact factory_repository, 40-char source_commit, 64-char manifest SHA-256,
 *   every declared file digest, and rejects undeclared extra files (ASSEMBLY_UNDECLARED_FILE).
 * - Never executes private-runtime code if any integrity check fails (exit code 2).
 */
import { createHash, timingSafeEqual } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { dirname, posix, relative, resolve, sep } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
export const PACKAGE_ROOT = resolve(__dirname, "..");

const SHA256_RE = /^[0-9a-f]{64}$/;
const COMMIT_RE = /^[0-9a-f]{40}$/;

function fail(code) {
  const err = new Error(code);
  err.code = code;
  throw err;
}

function sha256Bytes(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function safeEqualHex(a, b) {
  const ba = Buffer.from(String(a || "").toLowerCase(), "utf8");
  const bb = Buffer.from(String(b || "").toLowerCase(), "utf8");
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

function validRelativePath(rel) {
  if (typeof rel !== "string" || !rel || rel.startsWith("/") || rel.includes("\\") || rel.includes("\0")) {
    return false;
  }
  const normalized = posix.normalize(rel);
  if (normalized !== rel || normalized === "." || normalized === ".." || normalized.startsWith("../")) {
    return false;
  }
  return true;
}

function isOwnedWithin(root, candidate) {
  const rel = relative(root, candidate);
  return rel !== "" && !rel.startsWith("..") && !rel.startsWith(sep);
}

function walkRegularFiles(rootDir, currentDir = rootDir, out = []) {
  const entries = readdirSync(currentDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const abs = resolve(currentDir, entry.name);
    const st = lstatSync(abs);
    if (st.isSymbolicLink()) {
      fail(`ASSEMBLY_SYMLINK_FORBIDDEN:${relative(rootDir, abs)}`);
    }
    if (st.isDirectory()) {
      if (entry.name === "__pycache__") {
        fail("ASSEMBLY_UNDECLARED_PYCACHE");
      }
      walkRegularFiles(rootDir, abs, out);
    } else if (st.isFile()) {
      const rel = relative(rootDir, abs).split(sep).join("/");
      out.push(rel);
    } else {
      fail(`ASSEMBLY_NON_REGULAR_FILE:${relative(rootDir, abs)}`);
    }
  }
  return out;
}

export function verifyAssembly({
  bundleDir = resolve(PACKAGE_ROOT, "private-runtime"),
  env = process.env,
} = {}) {
  const bundle = resolve(bundleDir);
  if (!existsSync(bundle)) {
    fail("ASSEMBLY_PRIVATE_RUNTIME_MISSING");
  }
  const bundleStat = lstatSync(bundle);
  if (bundleStat.isSymbolicLink() || !bundleStat.isDirectory()) {
    fail("ASSEMBLY_PRIVATE_RUNTIME_NOT_DIRECTORY");
  }

  const manifestPath = resolve(bundle, "assembly-manifest.json");
  if (!existsSync(manifestPath)) {
    fail("ASSEMBLY_MANIFEST_MISSING");
  }
  const manifestStat = lstatSync(manifestPath);
  if (manifestStat.isSymbolicLink() || !manifestStat.isFile()) {
    fail("ASSEMBLY_MANIFEST_UNSAFE");
  }

  const rawManifest = readFileSync(manifestPath);
  const manifestSha = sha256Bytes(rawManifest);

  const isProd = String(env.GLOW_GATEWAY_PROFILE || "").trim().toUpperCase() === "PRODUCTION";
  const expectedManifestSha = (env.GLOW_GODFATHER_ASSEMBLY_MANIFEST_SHA256 || "").trim().toLowerCase();
  if (isProd) {
    if (!expectedManifestSha || expectedManifestSha === "0".repeat(64)) {
      fail("ASSEMBLY_PRODUCTION_MANIFEST_PIN_REQUIRED");
    }
  }
  if (expectedManifestSha && expectedManifestSha !== "0".repeat(64)) {
    if (!SHA256_RE.test(expectedManifestSha) || !safeEqualHex(manifestSha, expectedManifestSha)) {
      fail("ASSEMBLY_MANIFEST_SHA256_MISMATCH");
    }
  }

  let manifest;
  try {
    manifest = JSON.parse(rawManifest.toString("utf8"));
  } catch {
    fail("ASSEMBLY_MANIFEST_INVALID_JSON");
  }

  if (!manifest || typeof manifest !== "object") {
    fail("ASSEMBLY_MANIFEST_INVALID_OBJECT");
  }
  const expectedRepo = (env.GLOW_FACTORY_REPOSITORY || "digitaltavi-source/GLOW-GODFATHER-CAPABILITY").trim();
  if (manifest.factory_repository !== expectedRepo) {
    fail("ASSEMBLY_FACTORY_IDENTITY_MISMATCH");
  }
  if (!COMMIT_RE.test(String(manifest.source_commit || ""))) {
    fail("ASSEMBLY_SOURCE_COMMIT_INVALID");
  }
  if (isProd && String(manifest.source_commit) === "0".repeat(40)) {
    fail("ASSEMBLY_PLACEHOLDER_SOURCE_COMMIT_FORBIDDEN");
  }
  const expectedCommit = (env.GLOW_GODFATHER_APPROVED_SOURCE_SHA || "").trim().toLowerCase();
  if (isProd) {
    if (!expectedCommit || expectedCommit === "0".repeat(40)) {
      fail("ASSEMBLY_PRODUCTION_SOURCE_SHA_PIN_REQUIRED");
    }
  }
  if (expectedCommit && expectedCommit !== "0".repeat(40)) {
    if (!COMMIT_RE.test(expectedCommit) || !safeEqualHex(manifest.source_commit, expectedCommit)) {
      fail("ASSEMBLY_APPROVED_SOURCE_SHA_MISMATCH");
    }
  }
  if (manifest.remote_profile !== "brain_only") {
    fail("ASSEMBLY_REMOTE_PROFILE_MUST_BE_BRAIN_ONLY");
  }
  if (!validRelativePath(manifest.entry) || !/\.(?:py|mjs|js)$/i.test(manifest.entry)) {
    fail("ASSEMBLY_ENTRY_INVALID");
  }
  if (!Array.isArray(manifest.files) || manifest.files.length === 0) {
    fail("ASSEMBLY_FILES_MISSING");
  }

  const seen = new Set();
  for (const rec of manifest.files) {
    if (
      !rec ||
      !validRelativePath(rec.path) ||
      !SHA256_RE.test(String(rec.sha256 || "")) ||
      seen.has(rec.path) ||
      rec.path === "assembly-manifest.json"
    ) {
      fail("ASSEMBLY_FILE_RECORD_INVALID");
    }
    seen.add(rec.path);
    const absPath = resolve(bundle, rec.path);
    if (!isOwnedWithin(bundle, absPath) || !existsSync(absPath)) {
      fail(`ASSEMBLY_FILE_MISSING:${rec.path}`);
    }
    const st = lstatSync(absPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      fail(`ASSEMBLY_FILE_UNSAFE:${rec.path}`);
    }
    const actualSha = sha256Bytes(readFileSync(absPath));
    if (!safeEqualHex(actualSha, rec.sha256)) {
      fail(`ASSEMBLY_FILE_HASH_MISMATCH:${rec.path}`);
    }
  }

  if (!seen.has(manifest.entry)) {
    fail("ASSEMBLY_ENTRY_NOT_ATTESTED");
  }

  const actualFiles = walkRegularFiles(bundle).filter((p) => p !== "assembly-manifest.json");
  if (actualFiles.length !== seen.size || actualFiles.some((p) => !seen.has(p))) {
    fail("ASSEMBLY_UNDECLARED_FILE");
  }

  return {
    status: "ASSEMBLY_BYTES_VERIFIED_NOT_RUNTIME_ATTESTED",
    factory_repository: manifest.factory_repository,
    version: String(manifest.version || "unknown"),
    remote_profile: manifest.remote_profile,
    source_commit: manifest.source_commit,
    manifest_sha256: manifestSha,
    files: actualFiles.length,
    entry: resolve(bundle, manifest.entry),
    bundle_dir: bundle,
  };
}

function main() {
  const mode = process.argv[2];
  if (!["--verify", "--start"].includes(mode)) {
    fail("MODE_UNSUPPORTED");
  }
  const result = verifyAssembly();
  if (mode === "--verify") {
    process.stdout.write(
      JSON.stringify({
        status: result.status,
        factory_repository: result.factory_repository,
        version: result.version,
        remote_profile: result.remote_profile,
        source_commit: result.source_commit,
        manifest_sha256: result.manifest_sha256,
        files: result.files,
      }) + "\n"
    );
    return;
  }

  const serverEntry = resolve(PACKAGE_ROOT, "src", "server.mjs");
  const child = spawn(process.execPath, [serverEntry], {
    cwd: PACKAGE_ROOT,
    env: {
      ...process.env,
      GLOW_ASSEMBLY_VERIFIED_MANIFEST_SHA256: result.manifest_sha256,
      GLOW_ASSEMBLY_VERIFIED_SOURCE_COMMIT: result.source_commit,
      GLOW_PRIVATE_RUNTIME_ENTRY: result.entry,
    },
    stdio: "inherit",
    shell: false,
  });
  for (const sig of ["SIGTERM", "SIGINT"]) {
    process.on(sig, () => {
      if (!child.killed) child.kill(sig);
    });
  }
  child.on("error", () => {
    process.stderr.write("HOST_SERVER_START_FAILED\n");
    process.exitCode = 2;
  });
  child.on("exit", (code, signal) => {
    process.exitCode = Number.isInteger(code) ? code : signal ? 1 : 1;
  });
}

if (process.argv[1] && resolve(process.argv[1]) === __filename) {
  try {
    main();
  } catch (err) {
    process.stderr.write(`HOST_ASSEMBLY_BLOCKED ${err instanceof Error ? err.message : "UNKNOWN"}\n`);
    process.exitCode = 2;
  }
}
