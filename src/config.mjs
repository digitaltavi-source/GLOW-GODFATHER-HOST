/**
 * Host Domain Topology & Security Profile Loader for GLOW-GODFATHER-HOST.
 *
 * Cross-factory scars enforced:
 * - GWF-AUD-207-06: STANDALONE_DOMAIN with GLOW_PUBLIC_ORIGIN never falls back to 127.0.0.1.
 * - GLOW-WEB-HOST Gateway Profile Guard: DEMO/PRODUCTION require HTTPS public origin,
 *   OAuth-only mode, and action scopes (forbidding bare openid/email/profile).
 * - K01: Optional 0o600 persistent OAuth state file for DCR clients & rotating refresh tokens.
 * - K02: Dual-runtime auto-detection supporting both Pure-Node (.mjs/.js) and Python (.py) private-runtime.
 */
import { existsSync } from "node:fs";
import { resolve } from "node:path";

const BARE_IDENTITY_SCOPES = new Set(["openid", "email", "profile"]);

function isLoopbackHost(hostname) {
  const h = String(hostname || "").toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
}

export function normalizeBasePath(raw) {
  const s = String(raw || "").trim();
  if (!s || s === "/") return "";
  const cleaned = "/" + s.replace(/^\/+|\/+$/g, "");
  if (cleaned.includes("..") || cleaned.includes("//")) {
    throw new Error("CONFIG_BASE_PATH_INVALID");
  }
  return cleaned;
}

export function loadHostConfig(env = process.env, { packageRoot = process.cwd() } = {}) {
  const profile = (env.GLOW_GATEWAY_PROFILE || "DEVELOPMENT").trim().toUpperCase();
  if (!["DEVELOPMENT", "DEMO", "PRODUCTION"].includes(profile)) {
    throw new Error("GATEWAY_PROFILE_INVALID");
  }

  const host = (env.HOST || "127.0.0.1").trim() || "127.0.0.1";
  const port = Number.parseInt(String(env.PORT || "3000"), 10);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error("CONFIG_PORT_INVALID");
  }

  const basePath = normalizeBasePath(env.GLOW_BASE_PATH || "");
  const rawOrigin = (env.GLOW_PUBLIC_ORIGIN || "").trim();
  const publicOrigin = rawOrigin
    ? new URL(rawOrigin).origin
    : `http://127.0.0.1:${port || 3000}`;

  const parsedOrigin = new URL(publicOrigin);
  if (profile !== "DEVELOPMENT" && parsedOrigin.protocol !== "https:" && !isLoopbackHost(parsedOrigin.hostname)) {
    throw new Error("CONFIG_PUBLIC_ORIGIN_HTTPS_REQUIRED");
  }

  const mcpPath = `${basePath}/mcp`;
  const mcpResourceUrl = (env.GLOW_PUBLIC_MCP_URL || "").trim() || `${publicOrigin}${mcpPath}`;
  const parsedResource = new URL(mcpResourceUrl);
  if (profile !== "DEVELOPMENT" && parsedResource.protocol !== "https:" && !isLoopbackHost(parsedResource.hostname)) {
    throw new Error("RESOURCE_HTTPS_REQUIRED");
  }

  const authProfile = (env.GLOW_OAUTH_AUTHORIZATION_PROFILE || "GLOW_NATIVE_GRANT").trim().toUpperCase();
  if (!["GLOW_NATIVE_GRANT"].includes(authProfile)) {
    throw new Error("CONFIG_OAUTH_PROFILE_UNSUPPORTED");
  }

  const authMode = (env.GLOW_AUTH_MODE || (profile === "DEVELOPMENT" ? "hybrid" : "oauth")).trim().toLowerCase();
  if (!["oauth", "static_bearer", "hybrid"].includes(authMode)) {
    throw new Error("CONFIG_AUTH_MODE_INVALID");
  }
  if (profile !== "DEVELOPMENT" && authMode !== "oauth") {
    throw new Error("GATEWAY_OAUTH_ONLY_REQUIRED");
  }

  const requiredScopes = (env.GLOW_OAUTH_REQUIRED_SCOPES || "cap.route cap.verify")
    .split(/\s+/)
    .map((v) => v.trim())
    .filter(Boolean);
  if (requiredScopes.length === 0) {
    throw new Error("GATEWAY_ACTION_SCOPE_REQUIRED");
  }
  if (profile !== "DEVELOPMENT" && requiredScopes.some((s) => BARE_IDENTITY_SCOPES.has(s))) {
    throw new Error("GATEWAY_ACTION_SCOPE_REQUIRED");
  }

  const oauthSecret = (env.GLOW_NATIVE_OAUTH_SECRET || "").trim();
  if (authMode !== "static_bearer" && oauthSecret.length < 32) {
    throw new Error("CONFIG_NATIVE_OAUTH_SECRET_MIN_32_CHARS");
  }

  const operatorPasscode = (env.GLOW_NATIVE_OPERATOR_PASSCODE || "").trim();
  if (authMode !== "static_bearer" && operatorPasscode.length < 16) {
    throw new Error("CONFIG_OPERATOR_PASSCODE_MIN_16_CHARS");
  }

  const totpSecret = (env.GLOW_NATIVE_OPERATOR_TOTP_SECRET || "").trim();
  const staticBearerToken = (env.GLOW_STATIC_BEARER_TOKEN || "").trim();
  if ((authMode === "static_bearer" || authMode === "hybrid") && staticBearerToken.length < 32) {
    throw new Error("CONFIG_STATIC_BEARER_TOKEN_MIN_32_CHARS");
  }

  const oauthStateFileRaw = (env.GLOW_OAUTH_STATE_FILE || "").trim();
  const oauthStateFile = oauthStateFileRaw ? resolve(packageRoot, oauthStateFileRaw) : "";

  const refreshTokenTtlSec = Number.parseInt(String(env.GLOW_REFRESH_TOKEN_TTL_SEC || String(30 * 24 * 3600)), 10);
  if (!Number.isInteger(refreshTokenTtlSec) || refreshTokenTtlSec < 300 || refreshTokenTtlSec > 365 * 24 * 3600) {
    throw new Error("CONFIG_REFRESH_TTL_INVALID");
  }

  const maxDcrClients = Number.parseInt(String(env.GLOW_OAUTH_MAX_DCR_CLIENTS || "256"), 10);
  if (!Number.isInteger(maxDcrClients) || maxDcrClients < 1 || maxDcrClients > 10000) {
    throw new Error("CONFIG_MAX_DCR_CLIENTS_INVALID");
  }

  const dcrRateLimitPerMin = Number.parseInt(String(env.GLOW_OAUTH_DCR_RATE_LIMIT_PER_MIN || "20"), 10);
  if (!Number.isInteger(dcrRateLimitPerMin) || dcrRateLimitPerMin < 1 || dcrRateLimitPerMin > 1000) {
    throw new Error("CONFIG_DCR_RATE_LIMIT_INVALID");
  }

  const authMaxFailuresPerMin = Number.parseInt(String(env.GLOW_OAUTH_AUTH_MAX_FAILURES_PER_MIN || "5"), 10);
  if (!Number.isInteger(authMaxFailuresPerMin) || authMaxFailuresPerMin < 1 || authMaxFailuresPerMin > 100) {
    throw new Error("CONFIG_AUTH_MAX_FAILURES_INVALID");
  }

  const sseHeartbeatMs = Number.parseInt(String(env.GLOW_SSE_HEARTBEAT_MS || "15000"), 10);
  if (!Number.isInteger(sseHeartbeatMs) || sseHeartbeatMs < 20 || sseHeartbeatMs > 120000) {
    throw new Error("CONFIG_SSE_HEARTBEAT_MS_INVALID");
  }

  const rawAllowedHosts = (env.GLOW_ALLOWED_HOSTS || "").trim();
  const allowedHosts = rawAllowedHosts
    ? rawAllowedHosts.split(",").map((h) => h.trim().toLowerCase()).filter(Boolean)
    : [parsedOrigin.hostname.toLowerCase(), "127.0.0.1", "localhost"];

  const maxBodyBytes = Number.parseInt(String(env.GLOW_MAX_HTTP_BODY_BYTES || "524288"), 10);
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1024 || maxBodyBytes > 1048576) {
    throw new Error("CONFIG_MAX_BODY_BYTES_INVALID");
  }

  const privateRuntimeDir = resolve(packageRoot, "private-runtime");
  let privateRuntimeEntry = (env.GLOW_PRIVATE_RUNTIME_ENTRY || "").trim();
  if (!privateRuntimeEntry) {
    const nodeCand = resolve(privateRuntimeDir, "run_remote_brain_node.mjs");
    const pyCand = resolve(privateRuntimeDir, "run_remote_brain_stdio.py");
    privateRuntimeEntry = existsSync(nodeCand) ? nodeCand : pyCand;
  }
  const runtimeEngine = /\.(?:m|c)?js$/i.test(privateRuntimeEntry) ? "node" : "python";
  const pythonBin = (env.GLOW_PYTHON_BIN || "python3").trim() || "python3";

  return {
    profile,
    host,
    port,
    topologyMode: basePath ? "SHARED_ECOSYSTEM_GATEWAY" : "STANDALONE_DOMAIN",
    basePath,
    publicOrigin,
    mcpPath,
    mcpResourceUrl: parsedResource.toString(),
    authProfile,
    authMode,
    requiredScopes,
    oauthSecret,
    operatorPasscode,
    totpSecret,
    staticBearerToken,
    oauthStateFile,
    refreshTokenTtlSec,
    maxDcrClients,
    dcrRateLimitPerMin,
    authMaxFailuresPerMin,
    sseHeartbeatMs,
    allowedHosts: [...new Set(allowedHosts)],
    maxBodyBytes,
    privateRuntimeDir,
    privateRuntimeEntry,
    runtimeEngine,
    pythonBin,
    verifiedManifestSha256: (env.GLOW_ASSEMBLY_VERIFIED_MANIFEST_SHA256 || "").trim(),
    verifiedSourceCommit: (env.GLOW_ASSEMBLY_VERIFIED_SOURCE_COMMIT || "").trim(),
  };
}
