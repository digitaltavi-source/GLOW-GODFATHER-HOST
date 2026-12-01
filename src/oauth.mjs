/**
 * Self-Hosted GLOW Native Auth (OAuth 2.0 + PKCE S256 + RFC 7591 DCR + RFC 8414 + RFC 9728
 * + RFC 8707 Strict Resource Audience + Rotating Refresh Tokens + RFC 7009 Revocation
 * + Atomic 0o600 Persistence + Optional RFC 6238 TOTP 2FA).
 *
 * Zero external dependencies (node:crypto + node:fs only).
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function b64urlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), "utf8");
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64urlDecode(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  return Buffer.from(padded, "base64");
}

function sha256Hex(raw) {
  return createHash("sha256").update(String(raw || ""), "utf8").digest("hex");
}

export function constantTimeEqual(a, b) {
  const ba = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

export function decodeBase32(raw) {
  const clean = String(raw || "").toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = "";
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) continue;
    bits += idx.toString(2).padStart(5, "0");
  }
  const out = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    out.push(Number.parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(out);
}

export function generateTotpCode(secretBase32, timestampMs = Date.now(), stepSec = 30) {
  const key = decodeBase32(secretBase32);
  if (key.length === 0) throw new Error("TOTP_SECRET_INVALID");
  const counter = Math.floor(timestampMs / 1000 / stepSec);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter));
  const hmac = createHmac("sha1", key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const bin =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(bin % 1_000_000).padStart(6, "0");
}

export function verifyTotpCode(secretBase32, code, timestampMs = Date.now(), windowSteps = 1) {
  const step = findMatchingTotpStep(secretBase32, code, timestampMs, windowSteps);
  return step !== null;
}

export function findMatchingTotpStep(secretBase32, code, timestampMs = Date.now(), windowSteps = 1) {
  const clean = String(code || "").trim();
  if (!/^\d{6}$/.test(clean)) return null;
  const baseStep = Math.floor(timestampMs / 1000 / 30);
  for (let delta = -windowSteps; delta <= windowSteps; delta += 1) {
    const candidateMs = (baseStep + delta) * 30_000;
    const expected = generateTotpCode(secretBase32, candidateMs);
    if (constantTimeEqual(clean, expected)) return baseStep + delta;
  }
  return null;
}

export function signHs256Jwt(payload, secret) {
  const headerB64 = b64urlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payloadB64 = b64urlEncode(JSON.stringify(payload));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = b64urlEncode(createHmac("sha256", secret).update(signingInput).digest());
  return `${signingInput}.${sig}`;
}

export function verifyHs256Jwt(token, secret, { expectedIssuer, expectedAudience, nowSec = Math.floor(Date.now() / 1000) }) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) {
    throw Object.assign(new Error("INVALID_TOKEN_FORMAT"), { httpStatus: 401 });
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(b64urlDecode(headerB64).toString("utf8"));
    payload = JSON.parse(b64urlDecode(payloadB64).toString("utf8"));
  } catch {
    throw Object.assign(new Error("INVALID_TOKEN_ENCODING"), { httpStatus: 401 });
  }
  if (!header || header.alg !== "HS256") {
    throw Object.assign(new Error("INVALID_TOKEN_ALG"), { httpStatus: 401 });
  }
  const expectedSig = b64urlEncode(createHmac("sha256", secret).update(`${headerB64}.${payloadB64}`).digest());
  if (!constantTimeEqual(sigB64, expectedSig)) {
    throw Object.assign(new Error("INVALID_TOKEN_SIGNATURE"), { httpStatus: 401 });
  }
  if (!payload || typeof payload !== "object" || typeof payload.sub !== "string" || !payload.sub) {
    throw Object.assign(new Error("TOKEN_MISSING_SUB"), { httpStatus: 401 });
  }
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) {
    throw Object.assign(new Error("TOKEN_EXPIRED"), { httpStatus: 401 });
  }
  if (expectedIssuer && payload.iss !== expectedIssuer) {
    throw Object.assign(new Error("TOKEN_ISSUER_MISMATCH"), { httpStatus: 401 });
  }
  // RFC 8707 strict resource audience check -> 403 on mismatch
  if (expectedAudience && payload.aud !== expectedAudience) {
    throw Object.assign(new Error("INSUFFICIENT_RESOURCE_AUDIENCE"), { httpStatus: 403 });
  }
  return payload;
}

export function computeS256Challenge(verifier) {
  return b64urlEncode(createHash("sha256").update(String(verifier || ""), "utf8").digest());
}

function atomicWritePrivateJson(filePath, obj) {
  const dir = dirname(filePath);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  if (lstatSync(dir).isSymbolicLink()) {
    throw new Error("OAUTH_STATE_DIR_SYMLINK_FORBIDDEN");
  }
  if (existsSync(filePath) && lstatSync(filePath).isSymbolicLink()) {
    throw new Error("OAUTH_STATE_SYMLINK_FORBIDDEN");
  }
  const tmpPath = `${filePath}.partial.${process.pid}.${randomBytes(4).toString("hex")}`;
  const rawBuf = Buffer.from(JSON.stringify(obj, null, 2) + "\n", "utf8");
  const fd = openSync(tmpPath, "wx", 0o600);
  try {
    writeSync(fd, rawBuf, 0, rawBuf.length);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    chmodSync(tmpPath, 0o600);
  } catch {
    // Non-POSIX filesystems
  }
  renameSync(tmpPath, filePath);
}

export function createGlowNativeAuth(config) {
  const issuer = `${config.publicOrigin}${config.basePath}`.replace(/\/+$/, "");
  const stateFile = config.oauthStateFile || "";
  const refreshTtlMs = (config.refreshTokenTtlSec || 30 * 24 * 3600) * 1000;
  const maxDcrClients = config.maxDcrClients || 256;
  const dcrRateLimitPerMin = config.dcrRateLimitPerMin || 20;
  const authMaxFailuresPerMin = config.authMaxFailuresPerMin || 5;

  const clients = new Map();
  const authCodes = new Map();
  // Map<tokenSha256, { familyId, clientId, sub, resource, scopes, expiresAt, used, revoked }>
  const refreshTokens = new Map();
  const dcrTimestamps = new Map();
  const authFailureTimestamps = new Map();
  const usedTotpSteps = new Set();

  function pruneWindow(map, key, windowMs, nowMs) {
    const arr = (map.get(key) || []).filter((ts) => nowMs - ts < windowMs);
    if (arr.length === 0) map.delete(key);
    else map.set(key, arr);
    return arr;
  }

  function pruneExpiredAuthCodes(nowMs) {
    for (const [k, rec] of authCodes.entries()) {
      if (rec.expiresAt <= nowMs) authCodes.delete(k);
    }
  }

  function loadPersistedState() {
    if (!stateFile || !existsSync(stateFile)) return;
    if (lstatSync(stateFile).isSymbolicLink()) {
      throw new Error("OAUTH_STATE_SYMLINK_FORBIDDEN");
    }
    const parsed = JSON.parse(readFileSync(stateFile, "utf8"));
    if (parsed && typeof parsed === "object") {
      if (parsed.clients && typeof parsed.clients === "object") {
        for (const [cid, rec] of Object.entries(parsed.clients)) {
          if (rec && typeof rec === "object" && rec.client_id === cid) {
            clients.set(cid, rec);
          }
        }
      }
      if (parsed.refresh_tokens && typeof parsed.refresh_tokens === "object") {
        const now = Date.now();
        for (const [thash, rec] of Object.entries(parsed.refresh_tokens)) {
          if (rec && typeof rec === "object" && Number(rec.expiresAt || 0) > now) {
            refreshTokens.set(thash, rec);
          }
        }
      }
    }
  }

  function persistState() {
    if (!stateFile) return;
    const now = Date.now();
    const activeRefresh = {};
    for (const [thash, rec] of refreshTokens.entries()) {
      if (rec.expiresAt > now && !rec.revoked) {
        activeRefresh[thash] = rec;
      }
    }
    atomicWritePrivateJson(stateFile, {
      schema_id: "GLOW_NATIVE_OAUTH_STATE_V1",
      issuer,
      updated_at_utc: new Date().toISOString(),
      clients: Object.fromEntries(clients.entries()),
      refresh_tokens: activeRefresh,
    });
  }

  loadPersistedState();

  function revokeFamily(familyId) {
    let changed = false;
    for (const rec of refreshTokens.values()) {
      if (rec.familyId === familyId && !rec.revoked) {
        rec.revoked = true;
        changed = true;
      }
    }
    if (changed) persistState();
  }

  function mintTokenPair({ sub, clientId, resource, scopes, familyId = `fam_${randomBytes(12).toString("hex")}` }) {
    const nowSec = Math.floor(Date.now() / 1000);
    const expiresIn = 3600;
    const accessToken = signHs256Jwt(
      {
        iss: issuer,
        sub,
        aud: resource,
        client_id: clientId,
        scope: scopes.join(" "),
        iat: nowSec,
        exp: nowSec + expiresIn,
        jti: randomBytes(12).toString("hex"),
      },
      config.oauthSecret
    );
    const refreshToken = `glow_rt_${randomBytes(32).toString("hex")}`;
    refreshTokens.set(sha256Hex(refreshToken), {
      familyId,
      clientId,
      sub,
      resource,
      scopes,
      expiresAt: Date.now() + refreshTtlMs,
      used: false,
      revoked: false,
    });
    persistState();
    return {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: expiresIn,
      refresh_token: refreshToken,
      scope: scopes.join(" "),
    };
  }

  function getProtectedResourceMetadata() {
    const meta = {
      resource: config.mcpResourceUrl,
      scopes_supported: config.requiredScopes,
      bearer_methods_supported: ["header"],
    };
    if (config.authMode !== "static_bearer") {
      meta.authorization_servers = [issuer];
    }
    return meta;
  }

  function getAuthorizationServerMetadata() {
    return {
      issuer,
      authorization_endpoint: `${issuer}/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
      registration_endpoint: `${issuer}/oauth/register`,
      revocation_endpoint: `${issuer}/oauth/revoke`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
      scopes_supported: config.requiredScopes,
    };
  }

  function registerDynamicClient(body, { rateKey = "global" } = {}) {
    if (!body || typeof body !== "object") {
      throw Object.assign(new Error("INVALID_CLIENT_METADATA"), { httpStatus: 400 });
    }
    const nowMs = Date.now();
    const recent = pruneWindow(dcrTimestamps, rateKey, 60_000, nowMs);
    if (recent.length >= dcrRateLimitPerMin) {
      throw Object.assign(new Error("DCR_RATE_LIMIT_EXCEEDED"), { httpStatus: 429 });
    }
    if (clients.size >= maxDcrClients) {
      throw Object.assign(new Error("DCR_CLIENT_CAPACITY_EXCEEDED"), { httpStatus: 429 });
    }
    const redirectUris = Array.isArray(body.redirect_uris)
      ? body.redirect_uris.filter((u) => typeof u === "string" && u.trim())
      : [];
    if (redirectUris.length === 0) {
      throw Object.assign(new Error("REDIRECT_URIS_REQUIRED"), { httpStatus: 400 });
    }
    for (const rawUri of redirectUris) {
      let parsed;
      try {
        parsed = new URL(rawUri);
      } catch {
        throw Object.assign(new Error("INVALID_REDIRECT_URI"), { httpStatus: 400 });
      }
      const isLocal = ["127.0.0.1", "localhost"].includes(parsed.hostname.toLowerCase());
      if (parsed.protocol !== "https:" && !isLocal) {
        throw Object.assign(new Error("REDIRECT_URI_HTTPS_REQUIRED"), { httpStatus: 400 });
      }
    }
    const clientId = `glow_cli_${randomBytes(12).toString("hex")}`;
    const clientName = typeof body.client_name === "string" ? body.client_name.slice(0, 120) : "MCP Client";
    const record = {
      client_id: clientId,
      client_name: clientName,
      redirect_uris: redirectUris,
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      created_at: Math.floor(nowMs / 1000),
    };
    recent.push(nowMs);
    dcrTimestamps.set(rateKey, recent);
    clients.set(clientId, record);
    persistState();
    return record;
  }

  function validateAuthorizeRequest(params) {
    const clientId = String(params.client_id || "").trim();
    const redirectUri = String(params.redirect_uri || "").trim();
    const responseType = String(params.response_type || "").trim();
    const codeChallenge = String(params.code_challenge || "").trim();
    const codeChallengeMethod = String(params.code_challenge_method || "").trim();
    const state = String(params.state || "").trim();
    const resource = String(params.resource || config.mcpResourceUrl).trim();
    const scope = String(params.scope || config.requiredScopes.join(" ")).trim();

    const client = clients.get(clientId);
    if (!client) {
      throw Object.assign(new Error("UNKNOWN_CLIENT_ID"), { httpStatus: 400 });
    }
    if (!client.redirect_uris.includes(redirectUri)) {
      throw Object.assign(new Error("REDIRECT_URI_MISMATCH"), { httpStatus: 400 });
    }
    if (responseType !== "code") {
      throw Object.assign(new Error("UNSUPPORTED_RESPONSE_TYPE"), { httpStatus: 400 });
    }
    if (codeChallengeMethod !== "S256" || codeChallenge.length < 32) {
      throw Object.assign(new Error("PKCE_S256_REQUIRED"), { httpStatus: 400 });
    }
    if (resource !== config.mcpResourceUrl) {
      throw Object.assign(new Error("RESOURCE_AUDIENCE_MISMATCH"), { httpStatus: 400 });
    }
    return { client, clientId, redirectUri, codeChallenge, state, resource, scope };
  }

  function issueAuthorizationCode(params, { passcode, totpCode, rateKey = "global" }) {
    const nowMs = Date.now();
    const recentFails = pruneWindow(authFailureTimestamps, rateKey, 60_000, nowMs);
    if (recentFails.length >= authMaxFailuresPerMin) {
      throw Object.assign(new Error("TOO_MANY_AUTH_ATTEMPTS"), { httpStatus: 429 });
    }
    const req = validateAuthorizeRequest(params);
    if (!constantTimeEqual(passcode, config.operatorPasscode)) {
      recentFails.push(nowMs);
      authFailureTimestamps.set(rateKey, recentFails);
      throw Object.assign(new Error("INVALID_OPERATOR_CREDENTIALS"), { httpStatus: 401 });
    }
    if (config.totpSecret) {
      const matchedStep = findMatchingTotpStep(config.totpSecret, totpCode, nowMs);
      if (matchedStep === null) {
        recentFails.push(nowMs);
        authFailureTimestamps.set(rateKey, recentFails);
        throw Object.assign(new Error("INVALID_TOTP_CODE"), { httpStatus: 401 });
      }
      if (usedTotpSteps.has(matchedStep)) {
        recentFails.push(nowMs);
        authFailureTimestamps.set(rateKey, recentFails);
        throw Object.assign(new Error("TOTP_CODE_REPLAYED"), { httpStatus: 401 });
      }
      usedTotpSteps.add(matchedStep);
      const minKeepStep = matchedStep - 4;
      for (const s of usedTotpSteps) {
        if (s < minKeepStep) usedTotpSteps.delete(s);
      }
    }
    authFailureTimestamps.delete(rateKey);
    pruneExpiredAuthCodes(nowMs);
    if (authCodes.size >= 1024) {
      const oldestKey = authCodes.keys().next().value;
      if (oldestKey) authCodes.delete(oldestKey);
    }
    const requestedScopes = req.scope.split(/\s+/).filter(Boolean);
    const grantedScopes = [...new Set([...config.requiredScopes, ...requestedScopes.filter((s) => config.requiredScopes.includes(s))])];

    const code = `glow_code_${randomBytes(24).toString("hex")}`;
    authCodes.set(code, {
      clientId: req.clientId,
      redirectUri: req.redirectUri,
      codeChallenge: req.codeChallenge,
      resource: req.resource,
      scopes: grantedScopes,
      sub: "founder-operator",
      expiresAt: nowMs + 120_000,
    });
    const redirect = new URL(req.redirectUri);
    redirect.searchParams.set("code", code);
    if (req.state) redirect.searchParams.set("state", req.state);
    return { code, redirectUrl: redirect.toString() };
  }

  function exchangeToken(body) {
    const grantType = String(body.grant_type || "").trim();
    if (grantType === "authorization_code") {
      const code = String(body.code || "").trim();
      const clientId = String(body.client_id || "").trim();
      const redirectUri = String(body.redirect_uri || "").trim();
      const codeVerifier = String(body.code_verifier || "").trim();
      const resource = String(body.resource || config.mcpResourceUrl).trim();

      const record = authCodes.get(code);
      authCodes.delete(code);
      if (!record || record.expiresAt <= Date.now()) {
        throw Object.assign(new Error("INVALID_OR_EXPIRED_CODE"), { httpStatus: 400 });
      }
      if (record.clientId !== clientId || record.redirectUri !== redirectUri) {
        throw Object.assign(new Error("CLIENT_OR_REDIRECT_MISMATCH"), { httpStatus: 400 });
      }
      if (resource !== record.resource) {
        throw Object.assign(new Error("RESOURCE_AUDIENCE_MISMATCH"), { httpStatus: 400 });
      }
      const computedChallenge = computeS256Challenge(codeVerifier);
      if (!constantTimeEqual(computedChallenge, record.codeChallenge)) {
        throw Object.assign(new Error("PKCE_VERIFIER_MISMATCH"), { httpStatus: 400 });
      }
      return mintTokenPair({
        sub: record.sub,
        clientId: record.clientId,
        resource: record.resource,
        scopes: record.scopes,
      });
    }

    if (grantType === "refresh_token") {
      const rawRt = String(body.refresh_token || "").trim();
      const clientId = String(body.client_id || "").trim();
      const resource = String(body.resource || config.mcpResourceUrl).trim();
      const tokenHash = sha256Hex(rawRt);
      const record = refreshTokens.get(tokenHash);
      if (!record || record.revoked || record.expiresAt <= Date.now()) {
        throw Object.assign(new Error("INVALID_OR_EXPIRED_REFRESH_TOKEN"), { httpStatus: 400 });
      }
      // Single-use rotation reuse detection -> revoke entire family!
      if (record.used) {
        revokeFamily(record.familyId);
        throw Object.assign(new Error("REFRESH_TOKEN_REUSE_DETECTED"), { httpStatus: 400 });
      }
      if (!clientId || record.clientId !== clientId) {
        throw Object.assign(new Error("CLIENT_ID_MISMATCH"), { httpStatus: 400 });
      }
      if (resource !== record.resource) {
        throw Object.assign(new Error("RESOURCE_AUDIENCE_MISMATCH"), { httpStatus: 400 });
      }
      record.used = true;
      return mintTokenPair({
        sub: record.sub,
        clientId: record.clientId,
        resource: record.resource,
        scopes: record.scopes,
        familyId: record.familyId,
      });
    }

    throw Object.assign(new Error("UNSUPPORTED_GRANT_TYPE"), { httpStatus: 400 });
  }

  function revokeToken(body) {
    const rawTok = String(body?.token || "").trim();
    if (!rawTok) return { revoked: false };
    const rec = refreshTokens.get(sha256Hex(rawTok));
    if (rec) {
      revokeFamily(rec.familyId);
      return { revoked: true };
    }
    return { revoked: false };
  }

  function authenticateAuthorizationHeader(authHeader) {
    const raw = String(authHeader || "").trim();
    if (!raw.toLowerCase().startsWith("bearer ")) {
      throw Object.assign(new Error("MISSING_BEARER_TOKEN"), { httpStatus: 401 });
    }
    const token = raw.slice(7).trim();
    if (!token) {
      throw Object.assign(new Error("EMPTY_BEARER_TOKEN"), { httpStatus: 401 });
    }

    if ((config.authMode === "static_bearer" || config.authMode === "hybrid") && config.staticBearerToken) {
      if (constantTimeEqual(token, config.staticBearerToken)) {
        return {
          sub: "dev-static-operator",
          clientId: "static-dev-client",
          scopes: config.requiredScopes,
          authType: "STATIC_BEARER_DEV",
        };
      }
      if (config.authMode === "static_bearer") {
        throw Object.assign(new Error("INVALID_STATIC_BEARER_TOKEN"), { httpStatus: 401 });
      }
    }

    const claims = verifyHs256Jwt(token, config.oauthSecret, {
      expectedIssuer: issuer,
      expectedAudience: config.mcpResourceUrl,
    });
    const scopes = String(claims.scope || "").split(/\s+/).filter(Boolean);
    if (!config.requiredScopes.every((req) => scopes.includes(req))) {
      throw Object.assign(new Error("INSUFFICIENT_SCOPE"), { httpStatus: 403 });
    }
    return {
      sub: claims.sub,
      clientId: String(claims.client_id || claims.sub),
      scopes,
      authType: "GLOW_NATIVE_OAUTH_JWT",
    };
  }

  return {
    issuer,
    getProtectedResourceMetadata,
    getAuthorizationServerMetadata,
    registerDynamicClient,
    validateAuthorizeRequest,
    issueAuthorizationCode,
    exchangeAuthorizationCode: exchangeToken,
    exchangeToken,
    revokeToken,
    authenticateAuthorizationHeader,
  };
}
