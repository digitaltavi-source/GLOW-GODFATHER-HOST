/**
 * Self-Hosted GLOW Native Auth (OAuth 2.0 + PKCE S256 + RFC 7591 DCR + RFC 8414 + RFC 9728
 * + RFC 8707 Strict Resource Audience + Optional RFC 6238 TOTP 2FA).
 *
 * Zero external dependencies (node:crypto only). Eliminates Supabase/Auth0 external dependency ceilings.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function b64urlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), "utf8");
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64urlDecode(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  return Buffer.from(padded, "base64");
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
  const clean = String(code || "").trim();
  if (!/^\d{6}$/.test(clean)) return false;
  for (let delta = -windowSteps; delta <= windowSteps; delta += 1) {
    const expected = generateTotpCode(secretBase32, timestampMs + delta * 30_000);
    if (constantTimeEqual(clean, expected)) return true;
  }
  return false;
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

export function createGlowNativeAuth(config) {
  const issuer = `${config.publicOrigin}${config.basePath}`.replace(/\/+$/, "");
  const clients = new Map();
  const authCodes = new Map();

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
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
      scopes_supported: config.requiredScopes,
    };
  }

  function registerDynamicClient(body) {
    if (!body || typeof body !== "object") {
      throw Object.assign(new Error("INVALID_CLIENT_METADATA"), { httpStatus: 400 });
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
      grant_types: ["authorization_code"],
      response_types: ["code"],
      created_at: Math.floor(Date.now() / 1000),
    };
    clients.set(clientId, record);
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

  function issueAuthorizationCode(params, { passcode, totpCode }) {
    const req = validateAuthorizeRequest(params);
    if (!constantTimeEqual(passcode, config.operatorPasscode)) {
      throw Object.assign(new Error("INVALID_OPERATOR_CREDENTIALS"), { httpStatus: 401 });
    }
    if (config.totpSecret && !verifyTotpCode(config.totpSecret, totpCode)) {
      throw Object.assign(new Error("INVALID_TOTP_CODE"), { httpStatus: 401 });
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
      expiresAt: Date.now() + 120_000,
    });
    const redirect = new URL(req.redirectUri);
    redirect.searchParams.set("code", code);
    if (req.state) redirect.searchParams.set("state", req.state);
    return { code, redirectUrl: redirect.toString() };
  }

  function exchangeAuthorizationCode(body) {
    const grantType = String(body.grant_type || "").trim();
    if (grantType !== "authorization_code") {
      throw Object.assign(new Error("UNSUPPORTED_GRANT_TYPE"), { httpStatus: 400 });
    }
    const code = String(body.code || "").trim();
    const clientId = String(body.client_id || "").trim();
    const redirectUri = String(body.redirect_uri || "").trim();
    const codeVerifier = String(body.code_verifier || "").trim();
    const resource = String(body.resource || config.mcpResourceUrl).trim();

    const record = authCodes.get(code);
    // Single-use code consumption (always delete on attempt)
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

    const nowSec = Math.floor(Date.now() / 1000);
    const expiresIn = 3600;
    const accessToken = signHs256Jwt(
      {
        iss: issuer,
        sub: record.sub,
        aud: record.resource,
        client_id: record.clientId,
        scope: record.scopes.join(" "),
        iat: nowSec,
        exp: nowSec + expiresIn,
        jti: randomBytes(12).toString("hex"),
      },
      config.oauthSecret
    );
    return {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: expiresIn,
      scope: record.scopes.join(" "),
    };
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
    exchangeAuthorizationCode,
    authenticateAuthorizationHeader,
  };
}
