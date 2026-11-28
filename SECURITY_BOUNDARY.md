# GLOW Godfather Host — Public Security Boundary

## Public-Safe Content (Allowed in This Repository)
- Public transport adapter (`src/server.mjs`, `src/config.mjs`, `src/oauth.mjs`, `src/python-bridge.mjs`)
- Fail-closed SHA-256 assembly verifier (`scripts/assembly.mjs`)
- Public-safe documentation, deployment profiles, `.env.example`, and automated boundary tests

## Protected Content (Strictly Forbidden in This Repository)
Private capability runtime source code, the 7 canonical specialist skill packages, internal evaluation suites, private evidence, operator passcodes, OAuth signing secrets, TOTP seeds, and compiled `private-runtime/` bundles **must never be committed** to this repository.

## Invariant Security Laws
- `PUBLIC HOST != PROTECTED BACKEND`
- `PUBLIC GIT SOURCE != PRIVATE DEPLOYMENT ARTIFACT`
- `MODEL_SESSION_PRIVATE != PUBLIC_DECLASSIFIED`
- `HOST SUPPORT != USER AUTHORITY`
- `TOOL EXPOSED != TOOL AUTHORIZED`
- `owns_factory_flow == false`

## Remote Brain-Only Hardening
- `private-runtime/run_remote_brain_stdio.py` runs strictly under `GLOW_MCP_REMOTE_PROFILE=brain_only`.
- Local filesystem & destructive tools (`glow_trash_artifact`, `glow_vet_candidate`, `glow_inspect_repo_provenance`, `glow_verify_handoff_against_diff`) are hidden and hard-denied on remote gateways.
- `glow_get_step_directive` returns bounded `MODEL_SESSION_PRIVATE` step directives without dumping raw proprietary `SKILL.md` files wholesale.

## Failure & Degraded Behavior
- If `private-runtime/` is absent, contains symlinks, contains undeclared files, or fails SHA-256 verification, `scripts/assembly.mjs` fails closed (`exit 2`).
- If the private Python worker is unavailable or crashes, the public host returns `503 BACKEND_UNAVAILABLE` — it **never** simulates private orchestration logic locally.
