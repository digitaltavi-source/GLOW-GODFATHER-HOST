/**
 * Single-Listener Internal Stdio Bridge from Public Node Host -> Private Brain Runtime.
 *
 * Enforces:
 * - Zero second public HTTP port (Hostinger single-listener constraint).
 * - Supports BOTH Pure-Node (.mjs/.js — zero Python needed on Hostinger Shared Node!)
 *   AND Python stdlib (.py — run_remote_brain_stdio.py) under GLOW_MCP_REMOTE_PROFILE=brain_only.
 * - Fail-closed 503 BACKEND_UNAVAILABLE on missing runtime, crash, or timeout (never simulates backend).
 */
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { createInterface } from "node:readline";

const CHILD_ENV_ALLOWLIST = ["PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP", "NODE_ENV"];

function buildMinimalChildEnv(parentEnv = process.env) {
  const clean = {
    GLOW_MCP_REMOTE_PROFILE: "brain_only",
    PYTHONUNBUFFERED: "1",
  };
  for (const key of CHILD_ENV_ALLOWLIST) {
    if (typeof parentEnv[key] === "string" && parentEnv[key].length > 0) {
      clean[key] = parentEnv[key];
    }
  }
  return clean;
}

export function createBrainBridge({
  pythonBin = "python3",
  nodeBin = process.execPath,
  entryPath,
  cwd,
  requestTimeoutMs = 15_000,
}) {
  let child = null;
  let rl = null;
  const pending = new Map();
  let nextInternalId = 1;
  let closed = false;
  let stderrTail = "";

  const isNodeEntry = Boolean(entryPath && /\.(?:m|c)?js$/i.test(entryPath));

  function rejectAllPending(code) {
    for (const [, waiter] of pending) {
      clearTimeout(waiter.timer);
      waiter.reject(Object.assign(new Error(code), { httpStatus: 503 }));
    }
    pending.clear();
  }

  function ensureStarted() {
    if (closed) {
      throw Object.assign(new Error("BACKEND_BRIDGE_CLOSED"), { httpStatus: 503 });
    }
    if (child && !child.killed && child.exitCode === null) {
      return;
    }
    if (!entryPath || !existsSync(entryPath)) {
      throw Object.assign(new Error("BACKEND_UNAVAILABLE"), { httpStatus: 503 });
    }

    const cmd = isNodeEntry ? nodeBin : pythonBin;
    const args = isNodeEntry ? [entryPath] : ["-O", "-B", entryPath];

    child = spawn(cmd, args, {
      cwd,
      env: buildMinimalChildEnv(process.env),
      stdio: ["pipe", "pipe", "pipe"],
      shell: false,
    });

    if (child.stderr) {
      child.stderr.on("data", (chunk) => {
        // Continuously drain stderr to prevent 64 KiB pipe deadlock; retain only bounded 4 KiB tail.
        const text = Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
        stderrTail = (stderrTail + text).slice(-4096);
      });
    }

    rl = createInterface({ input: child.stdout });
    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let doc;
      try {
        doc = JSON.parse(trimmed);
      } catch {
        return;
      }
      if (doc && typeof doc === "object" && !("id" in doc) && typeof doc.method === "string") {
        return;
      }
      const key = doc && typeof doc === "object" ? doc.id : null;
      const waiter = pending.get(key);
      if (!waiter) return;
      pending.delete(key);
      clearTimeout(waiter.timer);
      waiter.resolve(doc);
    });

    child.on("error", () => {
      child = null;
      rejectAllPending("BACKEND_UNAVAILABLE");
    });

    child.on("exit", () => {
      child = null;
      rejectAllPending("BACKEND_UNAVAILABLE");
    });
  }

  async function sendJsonRpc(msg) {
    ensureStarted();
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
      return {
        jsonrpc: "2.0",
        id: msg && typeof msg === "object" ? msg.id ?? null : null,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
      };
    }
    if (typeof msg.method === "string" && msg.method.startsWith("notifications/") && !("id" in msg)) {
      child.stdin.write(JSON.stringify(msg) + "\n");
      return null;
    }

    const origId = msg.id ?? null;
    const internalId = `bridge-${nextInternalId++}`;
    const wireMsg = { ...msg, id: internalId };

    return new Promise((resolvePromise, rejectPromise) => {
      const timer = setTimeout(() => {
        pending.delete(internalId);
        rejectPromise(Object.assign(new Error("BACKEND_TIMEOUT"), { httpStatus: 504 }));
      }, requestTimeoutMs);

      pending.set(internalId, {
        timer,
        resolve: (resp) => resolvePromise({ ...resp, id: origId }),
        reject: rejectPromise,
      });

      try {
        child.stdin.write(JSON.stringify(wireMsg) + "\n");
      } catch {
        pending.delete(internalId);
        clearTimeout(timer);
        rejectPromise(Object.assign(new Error("BACKEND_UNAVAILABLE"), { httpStatus: 503 }));
      }
    });
  }

  function close() {
    closed = true;
    rejectAllPending("BACKEND_BRIDGE_CLOSED");
    if (rl) {
      rl.close();
      rl = null;
    }
    if (child && !child.killed) {
      child.kill("SIGTERM");
    }
    child = null;
  }

  function isReady() {
    return Boolean(entryPath && existsSync(entryPath));
  }

  return { sendJsonRpc, close, isReady, runtimeEngine: isNodeEntry ? "node" : "python" };
}

export const createPythonBrainBridge = createBrainBridge;
