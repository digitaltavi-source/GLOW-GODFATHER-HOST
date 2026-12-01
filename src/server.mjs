#!/usr/bin/env node
/**
 * GLOW-GODFATHER-HOST — Single-Listener Public Streamable HTTP MCP & GLOW Native Auth Gateway.
 *
 * Security & Cross-Factory Scars Enforced:
 * - Single HTTP listener (Hostinger compliant; bridges privately over stdio to Python brain).
 * - ASVS 5.0 security headers, Host allowlist (DNS-rebinding shield), 512 KiB body cap (413).
 * - RFC 9728 (both root and path-scoped), RFC 8414, RFC 7591 DCR, OAuth 2.0 + PKCE S256,
 *   RFC 8707 strict resource audience (403 on mismatch), optional RFC 6238 TOTP 2FA.
 * - WWW-Authenticate Bearer resource_metadata hint on 401 (required by ChatGPT/Claude/Antigravity).
 * - Never simulates private backend when private-runtime is missing (returns 503 BACKEND_UNAVAILABLE).
 */
import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { loadHostConfig } from "./config.mjs";
import { createGlowNativeAuth } from "./oauth.mjs";
import { createPythonBrainBridge } from "./python-bridge.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const PACKAGE_ROOT = resolve(__dirname, "..");

const HOST_ADAPTER_VERSION = "1.0.0";

function escapeHtml(raw) {
  return String(raw || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function applySecurityHeaders(res, { isHtml = false } = {}) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  if (isHtml) {
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'none'; style-src 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
    );
  }
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const raw = Buffer.from(JSON.stringify(payload), "utf8");
  applySecurityHeaders(res);
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Length", String(raw.length));
  res.setHeader("Cache-Control", "no-store");
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v);
  }
  res.writeHead(status);
  res.end(raw);
}

function beginSseStream(res, extraHeaders = {}) {
  applySecurityHeaders(res);
  res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
  res.setHeader("Cache-Control", "no-cache, no-store");
  res.setHeader("X-Accel-Buffering", "no");
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v);
  }
  res.writeHead(200);
  res.write(": ping\n\n");
}

function clientPrefersSse(req) {
  const streamHdr = String(req.headers["x-glow-stream"] || "").trim().toLowerCase();
  if (streamHdr === "sse") return true;
  const accept = String(req.headers.accept || "").toLowerCase();
  return accept.includes("text/event-stream") && !accept.includes("application/json");
}

function sendHtml(res, status, htmlText) {
  const raw = Buffer.from(htmlText, "utf8");
  applySecurityHeaders(res, { isHtml: true });
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Content-Length", String(raw.length));
  res.setHeader("Cache-Control", "no-store");
  res.writeHead(status);
  res.end(raw);
}

async function readBodyLimited(req, maxBytes) {
  const rawCl = req.headers["content-length"];
  if (rawCl !== undefined) {
    const parsedCl = Number.parseInt(String(rawCl), 10);
    if (!Number.isInteger(parsedCl) || parsedCl < 0) {
      throw Object.assign(new Error("INVALID_CONTENT_LENGTH"), { httpStatus: 400 });
    }
    if (parsedCl > maxBytes) {
      throw Object.assign(new Error("PAYLOAD_TOO_LARGE"), { httpStatus: 413 });
    }
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      throw Object.assign(new Error("PAYLOAD_TOO_LARGE"), { httpStatus: 413 });
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function parseHostHeaderHostname(rawHost) {
  const h = String(rawHost || "").trim().toLowerCase();
  if (!h) return "";
  if (h.startsWith("[")) {
    const end = h.indexOf("]");
    return end > 0 ? h.slice(0, end + 1) : "";
  }
  return h.split(":", 1)[0];
}

function renderAuthorizePage({ config, params, errorMsg = "" }) {
  const actionUrl = `${config.basePath}/oauth/authorize`;
  const hiddenKeys = ["client_id", "redirect_uri", "response_type", "code_challenge", "code_challenge_method", "state", "resource", "scope"];
  const hiddenInputs = hiddenKeys
    .map((k) => `<input type="hidden" name="${k}" value="${escapeHtml(params[k] || "")}">`)
    .join("\n");
  const totpField = config.totpSecret
    ? `<label>Mã TOTP 6 số (2FA)<input type="text" name="totp_code" inputmode="numeric" pattern="[0-9]{6}" required autocomplete="one-time-code" placeholder="123456"></label>`
    : "";
  const errBox = errorMsg ? `<p class="err">${escapeHtml(errorMsg)}</p>` : "";

  return `<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>GLOW Godfather Capability — Operator Authorization</title>
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#0b1020;color:#e5e7eb;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:16px}
  .card{max-width:420px;width:100%;background:#131b31;border:1px solid #263252;border-radius:14px;padding:24px;box-shadow:0 12px 32px rgba(0,0,0,.4)}
  h1{font-size:1.2rem;margin:0 0 8px;color:#fff}
  p.sub{font-size:.9rem;color:#9ca3af;margin:0 0 18px;line-height:1.45}
  label{display:block;font-size:.85rem;margin-bottom:14px;color:#cbd5e1}
  input[type=password],input[type=text]{width:100%;box-sizing:border-box;margin-top:6px;padding:11px 12px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#fff;font-size:1rem}
  button{width:100%;padding:12px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-weight:600;font-size:1rem;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:10px 12px;border-radius:8px;font-size:.85rem;margin-bottom:14px}
  .meta{font-size:.78rem;color:#64748b;margin-top:14px;word-break:break-all}
</style>
</head>
<body>
  <form class="card" method="POST" action="${escapeHtml(actionUrl)}">
    <h1>GLOW Godfather Capability</h1>
    <p class="sub">Xác thực chủ sở hữu để cấp quyền kết nối MCP (OAuth 2.0 + PKCE S256).</p>
    ${errBox}
    ${hiddenInputs}
    <label>Mật mã vận hành (Operator Passcode)
      <input type="password" name="passcode" required autocomplete="current-password" placeholder="Nhập passcode">
    </label>
    ${totpField}
    <button type="submit">Cấp quyền kết nối MCP</button>
    <p class="meta">Resource: ${escapeHtml(config.mcpResourceUrl)}</p>
  </form>
</body>
</html>`;
}

export function createHostServer({ env = process.env, packageRoot = PACKAGE_ROOT, bridgeOverride = null } = {}) {
  const config = loadHostConfig(env, { packageRoot });
  const auth = createGlowNativeAuth(config);
  const bridge =
    bridgeOverride ||
    createPythonBrainBridge({
      pythonBin: config.pythonBin,
      entryPath: config.privateRuntimeEntry,
      cwd: config.privateRuntimeDir,
    });

  const sessions = new Map();
  const revokedSessions = new Set();
  const MAX_SESSIONS = 1024;
  const base = config.basePath;
  const wellKnownProtectedRoot = "/.well-known/oauth-protected-resource";
  const wellKnownProtectedScoped = `/.well-known/oauth-protected-resource${config.mcpPath}`;
  const wellKnownAuthServer = "/.well-known/oauth-authorization-server";
  const wellKnownAuthServerBase = base ? `${base}/.well-known/oauth-authorization-server` : "";

  const server = createServer(async (req, res) => {
    try {
      // 1. DNS-Rebinding Host Header Validation
      const reqHostname = parseHostHeaderHostname(req.headers.host);
      if (!reqHostname || !config.allowedHosts.includes(reqHostname)) {
        sendJson(res, 403, { error: "dns_rebinding_blocked", status_code: 403 });
        return;
      }

      const urlObj = new URL(req.url || "/", `http://${reqHostname}`);
      const pathname = urlObj.pathname;
      const method = (req.method || "GET").toUpperCase();

      // 2. Public Health & Public Introduction (zero private leaks)
      if (method === "GET" && (pathname === "/healthz" || pathname === `${base}/healthz`)) {
        sendJson(res, 200, {
          status: "ok",
          service: "glow-godfather-host",
          adapter_version: HOST_ADAPTER_VERSION,
          profile: config.profile,
          topology: config.topologyMode,
          auth_profile: config.authProfile,
          runtime_engine: config.runtimeEngine,
          backend_ready: bridge.isReady(),
          owns_factory_flow: false,
        });
        return;
      }

      if (method === "GET" && (pathname === "/" || (base && pathname === base))) {
        sendHtml(
          res,
          200,
          `<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>GLOW Godfather Capability Host</title></head><body style="font-family:system-ui,sans-serif;max-width:680px;margin:48px auto;padding:0 16px;line-height:1.6"><h1>GLOW Godfather Capability — Public MCP Host</h1><p>Public-safe MCP gateway adapter (<code>PUBLIC HOST != PROTECTED BACKEND</code>). Connect your AI client to <code>${escapeHtml(config.mcpResourceUrl)}</code> using OAuth 2.0 + PKCE.</p><ul><li>Health: <code>${escapeHtml(base)}/healthz</code></li><li>Protected Resource Metadata: <code>/.well-known/oauth-protected-resource</code></li><li>Authorization Server Metadata: <code>/.well-known/oauth-authorization-server</code></li></ul></body></html>`
        );
        return;
      }

      // 3. RFC 9728 Protected Resource Metadata (root + path-scoped)
      if (method === "GET" && (pathname === wellKnownProtectedRoot || pathname === wellKnownProtectedScoped)) {
        sendJson(res, 200, auth.getProtectedResourceMetadata(), {
          "Access-Control-Allow-Origin": "*",
        });
        return;
      }

      // 4. RFC 8414 OAuth Authorization Server Metadata
      if (method === "GET" && (pathname === wellKnownAuthServer || (wellKnownAuthServerBase && pathname === wellKnownAuthServerBase))) {
        sendJson(res, 200, auth.getAuthorizationServerMetadata(), {
          "Access-Control-Allow-Origin": "*",
        });
        return;
      }

      // 5. RFC 7591 Dynamic Client Registration (required by ChatGPT/Claude/Antigravity)
      if (pathname === `${base}/oauth/register`) {
        if (method === "OPTIONS") {
          res.writeHead(204, {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type",
          });
          res.end();
          return;
        }
        if (method === "POST") {
          const raw = await readBodyLimited(req, 32_768);
          let body;
          try {
            body = JSON.parse(raw.toString("utf8"));
          } catch {
            sendJson(res, 400, { error: "invalid_client_metadata" });
            return;
          }
          const rateKey = String(req.socket?.remoteAddress || "global");
          const registered = auth.registerDynamicClient(body, { rateKey });
          sendJson(res, 201, registered, { "Access-Control-Allow-Origin": "*" });
          return;
        }
      }

      // 6. OAuth 2.0 Authorization Endpoint (GET form + POST approval)
      if (pathname === `${base}/oauth/authorize`) {
        if (method === "GET") {
          const params = Object.fromEntries(urlObj.searchParams.entries());
          try {
            auth.validateAuthorizeRequest(params);
          } catch (err) {
            sendHtml(res, err.httpStatus || 400, `<h1>Authorization Error</h1><p>${escapeHtml(err.message)}</p>`);
            return;
          }
          sendHtml(res, 200, renderAuthorizePage({ config, params }));
          return;
        }
        if (method === "POST") {
          const raw = await readBodyLimited(req, 16_384);
          const ct = String(req.headers["content-type"] || "").toLowerCase();
          let form;
          try {
            form = ct.includes("application/json")
              ? JSON.parse(raw.toString("utf8"))
              : Object.fromEntries(new URLSearchParams(raw.toString("utf8")).entries());
          } catch {
            sendJson(res, 400, { error: "invalid_request", status_code: 400 });
            return;
          }
          if (!form || typeof form !== "object" || Array.isArray(form)) {
            sendJson(res, 400, { error: "invalid_request", status_code: 400 });
            return;
          }
          try {
            const rateKey = String(req.socket?.remoteAddress || "global");
            const issued = auth.issueAuthorizationCode(form, {
              passcode: form.passcode,
              totpCode: form.totp_code,
              rateKey,
            });
            res.writeHead(302, {
              Location: issued.redirectUrl,
              "Cache-Control": "no-store",
            });
            res.end();
          } catch (err) {
            const status = err.httpStatus || 401;
            if (ct.includes("application/json")) {
              sendJson(res, status, { error: err.message });
            } else {
              sendHtml(res, status, renderAuthorizePage({ config, params: form, errorMsg: err.message }));
            }
          }
          return;
        }
      }

      // 7. OAuth 2.0 Token Endpoint (PKCE S256 -> HS256 JWT with strict RFC 8707 aud)
      if (pathname === `${base}/oauth/token`) {
        if (method === "OPTIONS") {
          res.writeHead(204, {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Authorization",
          });
          res.end();
          return;
        }
        if (method === "POST") {
          const raw = await readBodyLimited(req, 16_384);
          const ct = String(req.headers["content-type"] || "").toLowerCase();
          let body;
          try {
            body = ct.includes("application/json")
              ? JSON.parse(raw.toString("utf8"))
              : Object.fromEntries(new URLSearchParams(raw.toString("utf8")).entries());
          } catch {
            sendJson(res, 400, { error: "invalid_request" });
            return;
          }
          const tokenResp = auth.exchangeToken(body);
          sendJson(res, 200, tokenResp, { "Access-Control-Allow-Origin": "*" });
          return;
        }
      }

      // 7b. OAuth 2.0 Token Revocation Endpoint (RFC 7009)
      if (pathname === `${base}/oauth/revoke`) {
        if (method === "OPTIONS") {
          res.writeHead(204, {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Authorization",
          });
          res.end();
          return;
        }
        if (method === "POST") {
          const raw = await readBodyLimited(req, 8_192);
          const ct = String(req.headers["content-type"] || "").toLowerCase();
          let body;
          try {
            body = ct.includes("application/json")
              ? JSON.parse(raw.toString("utf8"))
              : Object.fromEntries(new URLSearchParams(raw.toString("utf8")).entries());
          } catch {
            sendJson(res, 400, { error: "invalid_request" });
            return;
          }
          const revRes = auth.revokeToken(body);
          sendJson(res, 200, revRes, { "Access-Control-Allow-Origin": "*" });
          return;
        }
      }

      // 8. Streamable HTTP MCP Endpoint (/mcp)
      if (pathname === config.mcpPath) {
        const corsHeaders = {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "POST, DELETE, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version, X-Glow-Stream",
          "Access-Control-Expose-Headers": "Mcp-Session-Id",
        };
        if (method === "OPTIONS") {
          res.writeHead(204, corsHeaders);
          res.end();
          return;
        }
        if (method === "GET") {
          sendJson(res, 405, { error: "method_not_allowed", detail: "Use POST for Streamable HTTP MCP JSON-RPC" }, {
            ...corsHeaders,
            Allow: "POST, DELETE, OPTIONS",
          });
          return;
        }

        // Authenticate every MCP POST / DELETE request
        let principal;
        try {
          principal = auth.authenticateAuthorizationHeader(req.headers.authorization);
        } catch (err) {
          const status = err.httpStatus || 401;
          const headers = { ...corsHeaders };
          if (status === 401) {
            headers["WWW-Authenticate"] = `Bearer resource_metadata="${config.publicOrigin}${wellKnownProtectedScoped}"`;
          }
          sendJson(res, status, { error: err.message, status_code: status }, headers);
          return;
        }

        if (method === "DELETE") {
          const sid = String(req.headers["mcp-session-id"] || "").trim();
          if (sid) {
            sessions.delete(sid);
            if (revokedSessions.size >= MAX_SESSIONS) {
              const firstRevoked = revokedSessions.values().next().value;
              if (firstRevoked) revokedSessions.delete(firstRevoked);
            }
            revokedSessions.add(sid);
          }
          res.writeHead(204, corsHeaders);
          res.end();
          return;
        }

        if (method === "POST") {
          const raw = await readBodyLimited(req, config.maxBodyBytes);
          let rpcMsg;
          try {
            rpcMsg = JSON.parse(raw.toString("utf8"));
          } catch {
            sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, corsHeaders);
            return;
          }

          let sessionId = String(req.headers["mcp-session-id"] || "").trim();
          if (sessionId) {
            if (revokedSessions.has(sessionId) || !sessions.has(sessionId)) {
              sendJson(res, 404, { error: "SESSION_NOT_FOUND", status_code: 404 }, corsHeaders);
              return;
            }
            sessions.set(sessionId, Date.now());
          } else if (rpcMsg && rpcMsg.method === "initialize") {
            sessionId = randomUUID();
            if (sessions.size >= MAX_SESSIONS) {
              const oldestSid = sessions.keys().next().value;
              if (oldestSid) sessions.delete(oldestSid);
            }
            sessions.set(sessionId, Date.now());
          }

          const respHeaders = { ...corsHeaders };
          if (sessionId) {
            respHeaders["Mcp-Session-Id"] = sessionId;
          }
          // Principal verified; never leak raw token or secret into backend or logs
          void principal;

          if (clientPrefersSse(req) && !(rpcMsg && typeof rpcMsg.method === "string" && rpcMsg.method.startsWith("notifications/") && !("id" in rpcMsg))) {
            if (!bridge.isReady()) {
              sendJson(res, 503, { error: "BACKEND_UNAVAILABLE", status_code: 503 }, respHeaders);
              return;
            }
            beginSseStream(res, respHeaders);
            const hbTimer = setInterval(() => {
              if (!res.writableEnded) {
                res.write(": ping\n\n");
              }
            }, config.sseHeartbeatMs);
            res.on("close", () => clearInterval(hbTimer));
            try {
              const rpcResp = await bridge.sendJsonRpc(rpcMsg);
              clearInterval(hbTimer);
              if (!res.writableEnded) {
                if (rpcResp !== null) {
                  res.write(`event: message\ndata: ${JSON.stringify(rpcResp)}\n\n`);
                }
                res.end();
              }
            } catch (err) {
              clearInterval(hbTimer);
              if (!res.writableEnded) {
                const errCode = err instanceof Error ? err.message : "BACKEND_ERROR";
                const errRpc = {
                  jsonrpc: "2.0",
                  id: rpcMsg && typeof rpcMsg === "object" ? rpcMsg.id ?? null : null,
                  error: { code: -32000, message: errCode },
                };
                res.write(`event: message\ndata: ${JSON.stringify(errRpc)}\n\n`);
                res.end();
              }
            }
            return;
          }

          const rpcResp = await bridge.sendJsonRpc(rpcMsg);
          if (rpcResp === null) {
            res.writeHead(202, respHeaders);
            res.end();
            return;
          }
          sendJson(res, 200, rpcResp, respHeaders);
          return;
        }
      }

      sendJson(res, 404, { error: "not_found" });
    } catch (err) {
      const status = err && Number.isInteger(err.httpStatus) ? err.httpStatus : 500;
      const code = status >= 500 && !(err && Number.isInteger(err.httpStatus))
        ? "INTERNAL_ERROR"
        : err instanceof Error
          ? err.message
          : "INTERNAL_ERROR";
      if (!res.headersSent) {
        sendJson(res, status, { error: code, status_code: status });
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  });

  return {
    server,
    config,
    auth,
    bridge,
    closeAll() {
      bridge.close();
      return new Promise((resolveClose) => {
        server.close(() => resolveClose());
        server.closeAllConnections?.();
      });
    },
  };
}

if (process.argv[1] && resolve(process.argv[1]) === __filename) {
  const instance = createHostServer();
  if (
    instance.config.profile === "PRODUCTION" &&
    (!instance.config.verifiedManifestSha256 || !instance.config.verifiedSourceCommit) &&
    process.env.GLOW_ALLOW_UNVERIFIED_DIRECT_START !== "1"
  ) {
    process.stderr.write("HOST_ASSEMBLY_REQUIRED_IN_PRODUCTION\n");
    process.exit(2);
  }
  instance.server.listen(instance.config.port, instance.config.host, () => {
    process.stdout.write(
      JSON.stringify({
        event: "GLOW_GODFATHER_HOST_LISTENING",
        host: instance.config.host,
        port: instance.config.port,
        profile: instance.config.profile,
        mcp_resource_url: instance.config.mcpResourceUrl,
        backend_ready: instance.bridge.isReady(),
      }) + "\n"
    );
  });
  for (const sig of ["SIGTERM", "SIGINT"]) {
    process.on(sig, () => {
      void instance.closeAll().then(() => process.exit(0));
    });
  }
}
