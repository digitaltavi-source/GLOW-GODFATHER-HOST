# Privacy Policy — GLOW Godfather Capability Host

1. **Purpose:** This host provides authenticated MCP orchestration access (`GLOW Native Auth`, OAuth 2.0 + PKCE `S256`) to the private GLOW Godfather Capability runtime.
2. **Data Handling:** Request payloads sent to `/mcp` are forwarded exclusively in-process over stdio to the verified `private-runtime/` worker for the active request and are never written to public logs.
3. **Secrets & Credentials:** Operator passcodes, OAuth signing keys, and optional TOTP seeds are injected via server environment variables only and are never persisted in source control or returned in API responses.
4. **Contact:** Managed exclusively by the GLOW Ecosystem Founder / Operator.
