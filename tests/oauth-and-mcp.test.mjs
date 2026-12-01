import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { loadHostConfig } from "../src/config.mjs";
import { computeS256Challenge, generateTotpCode, signHs256Jwt } from "../src/oauth.mjs";
import { createBrainBridge } from "../src/python-bridge.mjs";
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

test("K01 + K06: Persistent OAuth DCR survives restart, rotating refresh_token revokes family on reuse, RFC 7009 revoke, and SSE POST /mcp", async () => {
  const tmpRoot = mkdtempSync(join(tmpdir(), "glow-host-k01-"));
  const statePath = join(tmpRoot, "state", "oauth-state.json");
  const stubBridge = {
    isReady: () => true,
    close: () => {},
    async sendJsonRpc(msg) {
      return { jsonrpc: "2.0", id: msg.id, result: { pong: true, method: msg.method } };
    },
  };

  // Pick free port
  const probe = createHostServer({
    env: makeBaseEnv({ GLOW_PUBLIC_ORIGIN: "http://127.0.0.1:1" }),
    packageRoot: tmpRoot,
    bridgeOverride: stubBridge,
  });
  await new Promise((r) => probe.server.listen(0, "127.0.0.1", r));
  const port = probe.server.address().port;
  await probe.closeAll();

  const origin = `http://127.0.0.1:${port}`;
  const env = makeBaseEnv({
    GLOW_PUBLIC_ORIGIN: origin,
    PORT: String(port),
    GLOW_OAUTH_STATE_FILE: statePath,
  });

  // Boot #1: Register client + issue code + get access_token & refresh_token
  const inst1 = createHostServer({ env, packageRoot: tmpRoot, bridgeOverride: stubBridge });
  await new Promise((r) => inst1.server.listen(port, "127.0.0.1", r));
  let clientId;
  let rt1;
  let at1;
  try {
    const asm = await (await fetch(`${origin}/.well-known/oauth-authorization-server`)).json();
    assert.ok(asm.grant_types_supported.includes("refresh_token"));
    assert.equal(asm.revocation_endpoint, `${origin}/oauth/revoke`);

    const reg = await (
      await fetch(`${origin}/oauth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: "Persistent Mobile Client",
          redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
        }),
      })
    ).json();
    clientId = reg.client_id;

    const verifier = "persistent-pkce-verifier-0123456789abcdef0123456789";
    const challenge = computeS256Challenge(verifier);
    const authResp = await fetch(`${origin}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: clientId,
        redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: `${origin}/mcp`,
        scope: "cap.route cap.verify",
        passcode: TEST_PASSCODE,
        totp_code: generateTotpCode(TEST_TOTP),
      }),
      redirect: "manual",
    });
    assert.equal(authResp.status, 302);
    const code = new URL(authResp.headers.get("location")).searchParams.get("code");
    const tokDoc = await (
      await fetch(`${origin}/oauth/token`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Connection: "close",
        },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          client_id: clientId,
          redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
          code_verifier: verifier,
          resource: `${origin}/mcp`,
        }),
      })
    ).json();
    assert.ok(tokDoc.refresh_token && tokDoc.refresh_token.startsWith("glow_rt_"));
    rt1 = tokDoc.refresh_token;
    at1 = tokDoc.access_token;
  } finally {
    await inst1.closeAll();
  }

  // Boot #2 (simulating Hostinger process restart on fresh listener with identical GLOW_PUBLIC_ORIGIN & persisted state)
  const inst2 = createHostServer({ env, packageRoot: tmpRoot, bridgeOverride: stubBridge });
  await new Promise((r) => inst2.server.listen(0, "127.0.0.1", r));
  const port2 = inst2.server.address().port;
  const base2 = `http://127.0.0.1:${port2}`;
  try {
    // Rotate refresh token rt1 -> rt2
    const refResp = await fetch(`${base2}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: rt1,
        client_id: clientId,
        resource: `${origin}/mcp`,
      }),
    });
    assert.equal(refResp.status, 200);
    const refDoc = await refResp.json();
    assert.ok(refDoc.refresh_token && refDoc.refresh_token !== rt1);
    const rt2 = refDoc.refresh_token;

    // K06: Streamable HTTP SSE negotiation on POST /mcp
    const sseResp = await fetch(`${base2}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "text/event-stream",
        Authorization: `Bearer ${refDoc.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "ping" }),
    });
    assert.equal(sseResp.status, 200);
    assert.match(sseResp.headers.get("content-type") || "", /text\/event-stream/);
    assert.equal(sseResp.headers.get("x-accel-buffering"), "no");
    const sseText = await sseResp.text();
    assert.match(sseText, /^: ping/m);
    assert.match(sseText, /^event: message/m);
    assert.match(sseText, /"pong":true/);

    // ADVERSARIAL: Replaying rotated rt1 triggers family revocation -> rt2 becomes invalid too!
    const reuseResp = await fetch(`${base2}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: rt1,
        client_id: clientId,
        resource: `${origin}/mcp`,
      }),
    });
    assert.equal(reuseResp.status, 400);

    const rt2AfterReuse = await fetch(`${base2}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: rt2,
        client_id: clientId,
        resource: `${origin}/mcp`,
      }),
    });
    assert.equal(rt2AfterReuse.status, 400);

    // RFC 7009 revoke endpoint responds 200 cleanly
    const revResp = await fetch(`${base2}/oauth/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: rt2 }),
    });
    assert.equal(revResp.status, 200);
    void at1;
  } finally {
    await inst2.closeAll();
    rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("F-07 SECURITY & PROTOCOL CLOSURE: 400 malformed JSON, strict refresh client_id, DELETE session 404, TOTP replay, rate limits, live SSE heartbeat, child env isolation & stderr drain", async () => {
  const tmpRoot = mkdtempSync(join(tmpdir(), "glow-host-f07-"));
  const slowBridge = {
    isReady: () => true,
    close: () => {},
    async sendJsonRpc(msg) {
      if (msg.method === "slow_ping") {
        await new Promise((r) => setTimeout(r, 110));
      }
      return { jsonrpc: "2.0", id: msg.id, result: { ok: true, method: msg.method } };
    },
  };

  const probe = createHostServer({
    env: makeBaseEnv({ GLOW_PUBLIC_ORIGIN: "http://127.0.0.1:1" }),
    packageRoot: tmpRoot,
    bridgeOverride: slowBridge,
  });
  await new Promise((r) => probe.server.listen(0, "127.0.0.1", r));
  const port = probe.server.address().port;
  await probe.closeAll();

  const origin = `http://127.0.0.1:${port}`;
  const inst = createHostServer({
    env: makeBaseEnv({
      GLOW_PUBLIC_ORIGIN: origin,
      PORT: String(port),
      GLOW_OAUTH_MAX_DCR_CLIENTS: "2",
      GLOW_OAUTH_AUTH_MAX_FAILURES_PER_MIN: "3",
      GLOW_SSE_HEARTBEAT_MS: "35",
    }),
    packageRoot: tmpRoot,
    bridgeOverride: slowBridge,
  });
  await new Promise((r) => inst.server.listen(port, "127.0.0.1", r));

  try {
    // 1. Malformed JSON on /oauth/authorize -> 400 (never 500 leaking V8 parser internals)
    const badJson = await fetch(`${origin}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad-json",
    });
    assert.equal(badJson.status, 400);
    const badDoc = await badJson.json();
    assert.equal(badDoc.error, "invalid_request");

    // 2. DCR cap (max 2 clients -> 3rd gets 429)
    const regBody = JSON.stringify({ redirect_uris: ["https://chatgpt.com/cb"] });
    const c1 = await (await fetch(`${origin}/oauth/register`, { method: "POST", headers: { "Content-Type": "application/json" }, body: regBody })).json();
    const c2Resp = await fetch(`${origin}/oauth/register`, { method: "POST", headers: { "Content-Type": "application/json" }, body: regBody });
    assert.equal(c2Resp.status, 201);
    const c3Resp = await fetch(`${origin}/oauth/register`, { method: "POST", headers: { "Content-Type": "application/json" }, body: regBody });
    assert.equal(c3Resp.status, 429);

    // 3. Authorize once with valid TOTP -> 302; immediate TOTP replay -> 401 TOTP_CODE_REPLAYED
    const verifier = "f07-pkce-verifier-0123456789abcdef0123456789abcd";
    const challenge = computeS256Challenge(verifier);
    const totp = generateTotpCode(TEST_TOTP);
    const authPayload = {
      client_id: c1.client_id,
      redirect_uri: "https://chatgpt.com/cb",
      response_type: "code",
      code_challenge: challenge,
      code_challenge_method: "S256",
      resource: `${origin}/mcp`,
      passcode: TEST_PASSCODE,
      totp_code: totp,
    };
    const a1 = await fetch(`${origin}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(authPayload),
      redirect: "manual",
    });
    assert.equal(a1.status, 302);
    const code = new URL(a1.headers.get("location")).searchParams.get("code");

    const replayTotp = await fetch(`${origin}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(authPayload),
      redirect: "manual",
    });
    assert.equal(replayTotp.status, 401);
    assert.equal((await replayTotp.json()).error, "TOTP_CODE_REPLAYED");

    // 4. Brute-force lockout after 3 failed auth attempts -> 429 TOO_MANY_AUTH_ATTEMPTS
    await fetch(`${origin}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...authPayload, passcode: "wrong-passcode-123456" }),
    });
    await fetch(`${origin}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...authPayload, passcode: "wrong-passcode-123456" }),
    });
    const locked = await fetch(`${origin}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...authPayload, passcode: "wrong-passcode-123456" }),
    });
    assert.equal(locked.status, 429);

    // 5. Exchange code -> refresh_token WITHOUT client_id MUST fail with 400
    const tokDoc = await (
      await fetch(`${origin}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          client_id: c1.client_id,
          redirect_uri: "https://chatgpt.com/cb",
          code_verifier: verifier,
          resource: `${origin}/mcp`,
        }),
      })
    ).json();
    const refMissingCid = await fetch(`${origin}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: tokDoc.refresh_token,
        resource: `${origin}/mcp`,
      }),
    });
    assert.equal(refMissingCid.status, 400);

    // 6. DELETE /mcp invalidates session -> reuse returns 404 SESSION_NOT_FOUND
    const init = await fetch(`${origin}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${tokDoc.access_token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
    });
    const sid = init.headers.get("mcp-session-id");
    assert.ok(sid);
    const del = await fetch(`${origin}/mcp`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${tokDoc.access_token}`, "Mcp-Session-Id": sid },
    });
    assert.equal(del.status, 204);
    const reuse = await fetch(`${origin}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${tokDoc.access_token}`, "Mcp-Session-Id": sid },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }),
    });
    assert.equal(reuse.status, 404);

    // 7. Live streaming SSE emits >= 2 ': ping' heartbeats during a 110ms slow call (35ms heartbeat)
    const sseResp = await fetch(`${origin}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "text/event-stream",
        Authorization: `Bearer ${tokDoc.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "slow_ping" }),
    });
    assert.equal(sseResp.status, 200);
    assert.equal(sseResp.headers.get("content-length"), null);
    const sseText = await sseResp.text();
    const pingCount = (sseText.match(/^: ping$/gm) || []).length;
    assert.ok(pingCount >= 2, `Expected >=2 live SSE heartbeats, got ${pingCount}`);
    assert.match(sseText, /^event: message/m);

    // 8. Bridge child env secret isolation + >80 KiB stderr drain (zero deadlock)
    const workerPath = join(tmpRoot, "echo_worker.mjs");
    writeFileSync(
      workerPath,
      [
        'import { createInterface } from "node:readline";',
        'const rl = createInterface({ input: process.stdin });',
        'rl.on("line", (ln) => {',
        '  const msg = JSON.parse(ln);',
        '  process.stderr.write("E".repeat(90000) + "\\n");',
        '  const leaked = Object.keys(process.env).filter((k) => k.includes("SECRET") || k.includes("PASSCODE") || k.includes("TOKEN"));',
        '  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { leaked, profile: process.env.GLOW_MCP_REMOTE_PROFILE } }) + "\\n");',
        '});',
      ].join("\n"),
      "utf8"
    );
    const prevSecret = process.env.GLOW_NATIVE_OAUTH_SECRET;
    process.env.GLOW_NATIVE_OAUTH_SECRET = "should-never-reach-child-0123456789abcdef";
    const bridge = createBrainBridge({ entryPath: workerPath, cwd: tmpRoot, requestTimeoutMs: 5000 });
    try {
      const resp = await bridge.sendJsonRpc({ jsonrpc: "2.0", id: 77, method: "check_env" });
      assert.deepEqual(resp.result.leaked, []);
      assert.equal(resp.result.profile, "brain_only");
    } finally {
      bridge.close();
      if (prevSecret === undefined) delete process.env.GLOW_NATIVE_OAUTH_SECRET;
      else process.env.GLOW_NATIVE_OAUTH_SECRET = prevSecret;
    }
  } finally {
    await inst.closeAll();
    rmSync(tmpRoot, { recursive: true, force: true });
  }
});
