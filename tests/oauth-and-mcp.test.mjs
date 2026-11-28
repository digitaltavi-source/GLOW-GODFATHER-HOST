import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { loadHostConfig } from "../src/config.mjs";
import { computeS256Challenge, generateTotpCode, signHs256Jwt } from "../src/oauth.mjs";
import { createHostServer } from "../src/server.mjs";

const TEST_SECRET = "glow-native-test-secret-0123456789abcdef";
const TEST_PASSCODE = "founder-passcode-123456";
const TEST_TOTP = "JBSWY3DPEHPK3PXP";

function makeBaseEnv(overrides = {}) {
  return {
    GLOW_GATEWAY_PROFILE: "DEVELOPMENT",
    GLOW_AUTH_MODE: "oauth",
    GLOW_OAUTH_AUTHORIZATION_PROFILE: "GLOW_NATIVE_GRANT",
    GLOW_OAUTH_REQUIRED_SCOPES: "cap.route cap.verify",
    GLOW_NATIVE_OAUTH_SECRET: TEST_SECRET,
    GLOW_NATIVE_OPERATOR_PASSCODE: TEST_PASSCODE,
    GLOW_NATIVE_OPERATOR_TOTP_SECRET: TEST_TOTP,
    GLOW_ALLOWED_HOSTS: "127.0.0.1,localhost",
    HOST: "127.0.0.1",
    PORT: "0",
    ...overrides,
  };
}

test("CONFIG SCARS: PRODUCTION rejects http, static_bearer, bare identity scopes; GWF-AUD-207-06 preserves GLOW_PUBLIC_ORIGIN", () => {
  assert.throws(
    () =>
      loadHostConfig({
        ...makeBaseEnv(),
        GLOW_GATEWAY_PROFILE: "PRODUCTION",
        GLOW_PUBLIC_ORIGIN: "http://mcp.glow.example.com",
      }),
    /CONFIG_PUBLIC_ORIGIN_HTTPS_REQUIRED/
  );
  assert.throws(
    () =>
      loadHostConfig({
        ...makeBaseEnv(),
        GLOW_GATEWAY_PROFILE: "PRODUCTION",
        GLOW_PUBLIC_ORIGIN: "https://mcp.glow.example.com",
        GLOW_AUTH_MODE: "static_bearer",
        GLOW_STATIC_BEARER_TOKEN: "x".repeat(32),
      }),
    /GATEWAY_OAUTH_ONLY_REQUIRED/
  );
  assert.throws(
    () =>
      loadHostConfig({
        ...makeBaseEnv(),
        GLOW_GATEWAY_PROFILE: "PRODUCTION",
        GLOW_PUBLIC_ORIGIN: "https://mcp.glow.example.com",
        GLOW_OAUTH_REQUIRED_SCOPES: "openid email",
      }),
    /GATEWAY_ACTION_SCOPE_REQUIRED/
  );

  // GWF-AUD-207-06: STANDALONE_DOMAIN with empty GLOW_BASE_PATH keeps GLOW_PUBLIC_ORIGIN/mcp
  const prodCfg = loadHostConfig({
    ...makeBaseEnv(),
    GLOW_GATEWAY_PROFILE: "PRODUCTION",
    GLOW_PUBLIC_ORIGIN: "https://mcp.glow.example.com",
    GLOW_BASE_PATH: "",
  });
  assert.equal(prodCfg.topologyMode, "STANDALONE_DOMAIN");
  assert.equal(prodCfg.mcpResourceUrl, "https://mcp.glow.example.com/mcp");
});

test("END-TO-END OAuth 2.0 + PKCE S256 + RFC 7591 DCR + TOTP 2FA + Streamable HTTP MCP + Adversarial Guards", async () => {
  // Stub bridge simulating verified private-runtime (also tested with real Python runtime in CI/sandbox)
  const stubBridge = {
    isReady: () => true,
    close: () => {},
    async sendJsonRpc(msg) {
      if (msg.method === "initialize") {
        return {
          jsonrpc: "2.0",
          id: msg.id,
          result: { protocolVersion: "2025-03-26", capabilities: { tools: {}, prompts: {} } },
        };
      }
      if (msg.method === "tools/call" && msg.params?.name === "glow_get_step_directive") {
        return {
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            isError: false,
            structuredContent: {
              schema_id: "GLOW_STEP_DIRECTIVE_V1",
              exposure: "MODEL_SESSION_PRIVATE",
              owns_factory_flow: false,
              selected_capabilities: ["01-glow-mindset", "02-glow-truth", "05-glow-review"],
            },
            content: [{ type: "text", text: "{\"ok\":true}" }],
          },
        };
      }
      return { jsonrpc: "2.0", id: msg.id, result: { ok: true } };
    },
  };

  // Start server on ephemeral loopback port, then re-bind public origin to actual port
  const tmpRoot = mkdtempSync(join(tmpdir(), "glow-host-test-"));
  const preServer = createHostServer({
    env: makeBaseEnv({ GLOW_PUBLIC_ORIGIN: "http://127.0.0.1:1" }),
    packageRoot: tmpRoot,
    bridgeOverride: stubBridge,
  });
  await new Promise((r) => preServer.server.listen(0, "127.0.0.1", r));
  const actualPort = preServer.server.address().port;
  await preServer.closeAll();

  const origin = `http://127.0.0.1:${actualPort}`;
  const inst = createHostServer({
    env: makeBaseEnv({ GLOW_PUBLIC_ORIGIN: origin, PORT: String(actualPort) }),
    packageRoot: tmpRoot,
    bridgeOverride: stubBridge,
  });
  await new Promise((r) => inst.server.listen(actualPort, "127.0.0.1", r));

  try {
    // 1. Health check & ASVS 5.0 headers
    const health = await fetch(`${origin}/healthz`);
    assert.equal(health.status, 200);
    assert.equal(health.headers.get("x-content-type-options"), "nosniff");
    assert.equal(health.headers.get("x-frame-options"), "SAMEORIGIN");
    const healthDoc = await health.json();
    assert.equal(healthDoc.status, "ok");
    assert.equal(healthDoc.backend_ready, true);

    // 2. RFC 9728 Protected Resource Metadata (root + path-scoped) & RFC 8414 Auth Server Metadata
    const prm = await (await fetch(`${origin}/.well-known/oauth-protected-resource/mcp`)).json();
    assert.equal(prm.resource, `${origin}/mcp`);
    assert.deepEqual(prm.authorization_servers, [origin]);

    const asm = await (await fetch(`${origin}/.well-known/oauth-authorization-server`)).json();
    assert.equal(asm.registration_endpoint, `${origin}/oauth/register`);
    assert.deepEqual(asm.code_challenge_methods_supported, ["S256"]);

    // 3. Unauthenticated /mcp returns 401 + WWW-Authenticate resource_metadata hint
    const unauth = await fetch(`${origin}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
    });
    assert.equal(unauth.status, 401);
    assert.match(unauth.headers.get("www-authenticate") || "", /resource_metadata=/);

    // 4. GET /mcp returns 405 Method Not Allowed per Streamable HTTP spec
    const getMcp = await fetch(`${origin}/mcp`);
    assert.equal(getMcp.status, 405);

    // 5. RFC 7591 Dynamic Client Registration
    const regResp = await fetch(`${origin}/oauth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Antigravity Mobile Test",
        redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
      }),
    });
    assert.equal(regResp.status, 201);
    const client = await regResp.json();
    assert.ok(client.client_id.startsWith("glow_cli_"));

    // 6. Authorize with PKCE S256 + wrong TOTP (401) -> valid TOTP (302)
    const verifier = "pkce-verifier-0123456789abcdef0123456789abcdef";
    const challenge = computeS256Challenge(verifier);
    const baseAuthForm = {
      client_id: client.client_id,
      redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
      response_type: "code",
      code_challenge: challenge,
      code_challenge_method: "S256",
      state: "st-42",
      resource: `${origin}/mcp`,
      scope: "cap.route cap.verify",
      passcode: TEST_PASSCODE,
    };

    const badTotp = await fetch(`${origin}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...baseAuthForm, totp_code: "000000" }),
      redirect: "manual",
    });
    assert.equal(badTotp.status, 401);

    const validTotp = generateTotpCode(TEST_TOTP);
    const okAuth = await fetch(`${origin}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...baseAuthForm, totp_code: validTotp }),
      redirect: "manual",
    });
    assert.equal(okAuth.status, 302);
    const loc = new URL(okAuth.headers.get("location"));
    const code = loc.searchParams.get("code");
    assert.ok(code && code.startsWith("glow_code_"));
    assert.equal(loc.searchParams.get("state"), "st-42");

    // 7. Exchange code for JWT (PKCE verified) and verify single-use replay rejection
    const tokResp = await fetch(`${origin}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: client.client_id,
        redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
        code_verifier: verifier,
        resource: `${origin}/mcp`,
      }),
    });
    assert.equal(tokResp.status, 200);
    const tokDoc = await tokResp.json();
    assert.equal(tokDoc.token_type, "Bearer");

    const replayResp = await fetch(`${origin}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: client.client_id,
        redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
        code_verifier: verifier,
        resource: `${origin}/mcp`,
      }),
    });
    assert.equal(replayResp.status, 400);

    // 8. Authenticated Streamable HTTP MCP initialize + tools/call
    const initResp = await fetch(`${origin}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${tokDoc.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(initResp.status, 200);
    const mcpSessionId = initResp.headers.get("mcp-session-id");
    assert.ok(mcpSessionId);

    const callResp = await fetch(`${origin}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${tokDoc.access_token}`,
        "Mcp-Session-Id": mcpSessionId,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "glow_get_step_directive", arguments: { prompt: "Review PR" } },
      }),
    });
    assert.equal(callResp.status, 200);
    const callDoc = await callResp.json();
    assert.equal(callDoc.result.structuredContent.schema_id, "GLOW_STEP_DIRECTIVE_V1");

    // 9. ADVERSARIAL: RFC 8707 wrong audience token -> 403
    const wrongAudJwt = signHs256Jwt(
      {
        iss: origin,
        sub: "founder-operator",
        aud: "https://glow.internal/glow-video-factory",
        scope: "cap.route cap.verify",
        exp: Math.floor(Date.now() / 1000) + 600,
      },
      TEST_SECRET
    );
    const audResp = await fetch(`${origin}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${wrongAudJwt}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "ping" }),
    });
    assert.equal(audResp.status, 403);

    // 10. ADVERSARIAL: Oversized payload -> 413
    const huge = await fetch(`${origin}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${tokDoc.access_token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "ping", pad: "A".repeat(600_000) }),
    });
    assert.equal(huge.status, 413);
  } finally {
    await inst.closeAll();
    rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("FAILURE / DEGRADED MODE: missing private-runtime returns 503 BACKEND_UNAVAILABLE without simulating backend", async () => {
  const tmpRoot = mkdtempSync(join(tmpdir(), "glow-host-missing-"));
  const token = "dev-static-token-0123456789abcdef0123456789";
  const inst = createHostServer({
    env: makeBaseEnv({
      GLOW_AUTH_MODE: "static_bearer",
      GLOW_STATIC_BEARER_TOKEN: token,
      GLOW_PUBLIC_ORIGIN: "http://127.0.0.1:0",
    }),
    packageRoot: tmpRoot,
  });
  await new Promise((r) => inst.server.listen(0, "127.0.0.1", r));
  const port = inst.server.address().port;
  try {
    const resp = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
    });
    assert.equal(resp.status, 503);
    const doc = await resp.json();
    assert.equal(doc.error, "BACKEND_UNAVAILABLE");
  } finally {
    await inst.closeAll();
    rmSync(tmpRoot, { recursive: true, force: true });
  }
});
