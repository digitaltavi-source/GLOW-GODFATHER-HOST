import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { verifyAssembly } from "../scripts/assembly.mjs";

function sha256(content) {
  return createHash("sha256").update(content).digest("hex");
}

function makeTempBundle() {
  const dir = mkdtempSync(join(tmpdir(), "glow-gf-asm-"));
  const entryContent = "#!/usr/bin/env python3\nprint('ok')\n";
  writeFileSync(join(dir, "run_remote_brain_stdio.py"), entryContent, "utf8");
  mkdirSync(join(dir, "runtime"), { recursive: true });
  const modContent = "VERSION = '1.1.2'\n";
  writeFileSync(join(dir, "runtime", "mod.py"), modContent, "utf8");

  const manifest = {
    schema_id: "GLOW_HOST_ASSEMBLY_MANIFEST_V2",
    factory_repository: "digitaltavi-source/GLOW-GODFATHER-CAPABILITY",
    version: "1.1.2",
    remote_profile: "brain_only",
    entry: "run_remote_brain_stdio.py",
    source_commit: "a".repeat(40),
    files: [
      { path: "run_remote_brain_stdio.py", sha256: sha256(entryContent) },
      { path: "runtime/mod.py", sha256: sha256(modContent) },
    ],
  };
  const manifestRaw = JSON.stringify(manifest, null, 2) + "\n";
  writeFileSync(join(dir, "assembly-manifest.json"), manifestRaw, "utf8");
  return { dir, manifestSha: sha256(manifestRaw), commit: "a".repeat(40) };
}

test("NORMAL: valid private-runtime bundle passes fail-closed SHA-256 verification", () => {
  const { dir, manifestSha, commit } = makeTempBundle();
  try {
    const res = verifyAssembly({
      bundleDir: dir,
      env: {
        GLOW_FACTORY_REPOSITORY: "digitaltavi-source/GLOW-GODFATHER-CAPABILITY",
        GLOW_GODFATHER_APPROVED_SOURCE_SHA: commit,
        GLOW_GODFATHER_ASSEMBLY_MANIFEST_SHA256: manifestSha,
      },
    });
    assert.equal(res.status, "ASSEMBLY_BYTES_VERIFIED_NOT_RUNTIME_ATTESTED");
    assert.equal(res.files, 2);
    assert.equal(res.source_commit, commit);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ADVERSARIAL: tampered file hash, undeclared file, and symlink are all hard-blocked", () => {
  // 1. Tampered file hash
  const t1 = makeTempBundle();
  try {
    writeFileSync(join(t1.dir, "runtime", "mod.py"), "VERSION = 'tampered'\n", "utf8");
    assert.throws(() => verifyAssembly({ bundleDir: t1.dir, env: {} }), /ASSEMBLY_FILE_HASH_MISMATCH/);
  } finally {
    rmSync(t1.dir, { recursive: true, force: true });
  }

  // 2. Undeclared extra file
  const t2 = makeTempBundle();
  try {
    writeFileSync(join(t2.dir, "sneaky.py"), "print('evil')\n", "utf8");
    assert.throws(() => verifyAssembly({ bundleDir: t2.dir, env: {} }), /ASSEMBLY_UNDECLARED_FILE/);
  } finally {
    rmSync(t2.dir, { recursive: true, force: true });
  }

  // 3. Symlink inside bundle (GWF-AUD-207-10 scar)
  const t3 = makeTempBundle();
  try {
    symlinkSync("/etc/hostname", join(t3.dir, "evil_link"));
    assert.throws(() => verifyAssembly({ bundleDir: t3.dir, env: {} }), /ASSEMBLY_SYMLINK_FORBIDDEN/);
  } finally {
    rmSync(t3.dir, { recursive: true, force: true });
  }
});

test("FAILURE: mismatched approved source SHA or manifest SHA blocks boot", () => {
  const { dir, manifestSha } = makeTempBundle();
  try {
    assert.throws(
      () =>
        verifyAssembly({
          bundleDir: dir,
          env: { GLOW_GODFATHER_APPROVED_SOURCE_SHA: "b".repeat(40) },
        }),
      /ASSEMBLY_APPROVED_SOURCE_SHA_MISMATCH/
    );
    assert.throws(
      () =>
        verifyAssembly({
          bundleDir: dir,
          env: { GLOW_GODFATHER_ASSEMBLY_MANIFEST_SHA256: "c".repeat(64) },
        }),
      /ASSEMBLY_MANIFEST_SHA256_MISMATCH/
    );
    assert.ok(manifestSha.length === 64);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("F-07 PRODUCTION PINNING: PRODUCTION profile rejects unpinned or all-zero source/manifest SHAs", () => {
  const { dir, manifestSha, commit } = makeTempBundle();
  try {
    assert.throws(
      () =>
        verifyAssembly({
          bundleDir: dir,
          env: { GLOW_GATEWAY_PROFILE: "PRODUCTION" },
        }),
      /ASSEMBLY_PRODUCTION_MANIFEST_PIN_REQUIRED/
    );
    assert.throws(
      () =>
        verifyAssembly({
          bundleDir: dir,
          env: {
            GLOW_GATEWAY_PROFILE: "PRODUCTION",
            GLOW_GODFATHER_ASSEMBLY_MANIFEST_SHA256: manifestSha,
            GLOW_GODFATHER_APPROVED_SOURCE_SHA: "0".repeat(40),
          },
        }),
      /ASSEMBLY_PRODUCTION_SOURCE_SHA_PIN_REQUIRED/
    );
    const ok = verifyAssembly({
      bundleDir: dir,
      env: {
        GLOW_GATEWAY_PROFILE: "PRODUCTION",
        GLOW_GODFATHER_ASSEMBLY_MANIFEST_SHA256: manifestSha,
        GLOW_GODFATHER_APPROVED_SOURCE_SHA: commit,
      },
    });
    assert.equal(ok.status, "ASSEMBLY_BYTES_VERIFIED_NOT_RUNTIME_ATTESTED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
