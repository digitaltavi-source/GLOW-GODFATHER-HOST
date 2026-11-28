import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, lstatSync } from "node:fs";
import { join, relative, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const FORBIDDEN_SNIPPETS = [
  "02_PRODUCTS/SKILL/canonical/",
  "GLOW_SGM_BROKER_SECRET",
  "BEGIN PRIVATE KEY",
  "BEGIN RSA PRIVATE KEY",
  "PRIVATE_FACTORY_INTERNAL_SECRET",
];

function walkFiles(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if ([".git", "private-runtime", "node_modules"].includes(entry.name)) continue;
    const abs = join(dir, entry.name);
    const st = lstatSync(abs);
    assert.ok(!st.isSymbolicLink(), `Public repo must not contain symlinks: ${relative(REPO_ROOT, abs)}`);
    if (st.isDirectory()) {
      walkFiles(abs, out);
    } else if (st.isFile()) {
      out.push(abs);
    }
  }
  return out;
}

test("PUBLIC DISCLOSURE BOUNDARY: public host repo contains zero private skill dumps, secrets, or symlinks", () => {
  const files = walkFiles(REPO_ROOT);
  assert.ok(files.length >= 8, "Expected core public host files to exist");
  for (const file of files) {
    const rel = relative(REPO_ROOT, file);
    if (rel === "tests/public-disclosure-boundary.test.mjs") continue;
    const text = readFileSync(file, "utf8");
    for (const bad of FORBIDDEN_SNIPPETS) {
      assert.ok(!text.includes(bad), `Forbidden private/secret snippet ${bad} leaked into ${rel}`);
    }
  }
});

test("GITIGNORE GUARD: private-runtime and .env are strictly gitignored", () => {
  const gi = readFileSync(join(REPO_ROOT, ".gitignore"), "utf8");
  assert.match(gi, /^private-runtime\/$/m);
  assert.match(gi, /^\.env$/m);
  assert.match(gi, /^\*\.pem$/m);
});
