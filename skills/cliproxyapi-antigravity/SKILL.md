---
name: cliproxyapi-antigravity
description: "Antigravity Gemini via CLIProxyAPI in Hermes: setup/debug."
version: 1.2.0
author: Hermes Agent (zoro)
license: MIT
platforms: [linux]
metadata:
  hermes:
    tags: [antigravity, gemini, cliproxyapi, hermes, provider]
    related_skills: [hermes-agent]
---

# Antigravity (Google AI Pro) via CLIProxyAPI in Hermes

## When to Use

Load when installing or setting up the Antigravity/Gemini provider on this VPS from scratch, bridging it into Hermes (any profile), debugging "fallback to Codex" behavior, or monitoring account quota. Covers the full path: Docker install -> Antigravity OAuth -> Hermes provider bridge -> debug.

Current install on this VPS: CLIProxyAPI v8.1.34, container `cli-proxy-api`, localhost-only `:8317`, install root `/opt/CLIProxyAPI`.

## 1. Install CLIProxyAPI (Docker)

1. Pull and run with host networking, bound to localhost only:

   ```bash
   docker pull eceasy/cli-proxy-api:latest
   docker run -d --name cli-proxy-api --network host \
     -v /opt/CLIProxyAPI/config.yaml:/CLIProxyAPI/config.yaml \
     -v /opt/CLIProxyAPI/logs:/CLIProxyAPI/logs \
     -v /opt/CLIProxyAPI/plugins:/CLIProxyAPI/plugins \
     -v /opt/CLIProxyAPI/auths:/root/.cli-proxy-api \
     eceasy/cli-proxy-api:latest
   ```

   Host mode + `server.host: 127.0.0.1` keeps the API off the network. Verify: `ss -tlnp | grep 8317` shows `127.0.0.1:8317` only.

2. Seed `config.yaml` from the v8 template shipped in `/opt/CLIProxyAPI`. Key fields: `config-version: 8`, `server.host: 127.0.0.1`, `server.port: 8317`, `management.secret-key` (a plaintext value is bcrypt-hashed on startup; empty disables the Management API), `auth-dir` (the auths mount).

3. Client keys are NOT upstream keys: the `access` section holds the proxy's own API keys. This VPS keeps them in `/opt/CLIProxyAPI/.cpa-keys`:
   - `CPA_LOCAL_API_KEY` — client key for `/v1/*` inference calls
   - `CPA_LOCAL_MANAGEMENT_KEY` — admin key for `/v8/management/*` (full admin; never print it)

4. Health check: `curl -s http://127.0.0.1:8317/v1/models` with the client key returns the catalog (401 without a key).

## 2. Connect the Antigravity account (OAuth)

1. Open the management panel: `http://127.0.0.1:8317/management.html` and sign in with the management key.
2. Choose Antigravity login. On a headless VPS use the **manual callback URL method**: open the auth URL in a browser that can reach Google, complete the login, then copy the redirected callback URL from the browser's address bar and paste it back into the panel. (Underlying endpoint: `/v0/management/auth-url` on the management API.)
3. CPA stores the credential persistently as `/opt/CLIProxyAPI/auths/antigravity-<hash>.json` — survives container restarts; never copy it out or print it.
4. Verify: `GET /v8/management/credentials` (management key) lists the account with `provider: antigravity`, `status: active`; `/v1/models` lists the Antigravity model IDs (45 on this install, all `gemini-*`).

## 3. Bridge into Hermes (per profile/home checklist)

1. Copy `CPA_LOCAL_API_KEY`, `CPA_LOCAL_BASE_URL`, `CPA_LOCAL_MANAGEMENT_KEY` into the home's `.env` (values never printed).
2. Install the plugin INTO that home: `HERMES_HOME=<home> hermes plugins install cliproxyapi-provider` — plugin copies are per profile home, never inherited. `cpa-status` additionally needs `hermes plugins enable cpa-status`.
3. Add the config section (cpa-status reads it too):

   ```yaml
   cliproxyapi:
     instances:
       local:
         base_url: http://127.0.0.1:8317
         key_env: CPA_LOCAL_API_KEY
         mgmt_key_env: CPA_LOCAL_MANAGEMENT_KEY
   ```

4. Restart the gateway, then verify by BILLED MODEL, not by menu: state.db `session_model_usage` must show `cpa-local-antigravity`.

## Two gotchas that cause "fallback to Codex" (2026-12 incident)

- **Stale gateway**: a running gateway only registers model-provider plugins present at its start. `hermes model` runs a fresh process, so it can show a provider the RUNNING gateway doesn't have. After any plugin install/enable: restart the gateway. Graceful path: send SIGUSR1 to the gateway main PID (restart-when-idle; lifecycle commands from inside are guard-blocked). Verify via `systemctl --user show hermes-gateway -p ExecMainStartTimestamp`.
- **Missing `cliproxyapi:` section**: without it the provider plugin still works on defaults, but `/cpa` sees NO instances. `mgmt_key_env` is what makes account/quota monitoring possible.

## Antigravity quota behavior (the actual failure mode)

- `/v1/models` advertises 45 IDs, but quota is per tier/variant. CPA maps `reasoning_effort` onto tiered variants (e.g. gemini-4-neon + effort=medium routes upstream to `gemini-4-neon-medium`); each variant has its OWN Google quota bucket.
- Upstream 429 `RESOURCE_EXHAUSTED` -> CPA marks the credential `model_cooldown` and locally rejects further requests for a window. Probe results right after 429s are contaminated (cooldown errors are CPA-local, not upstream).
- Hermes turns are heavy: big context, ~19 tool schemas, `max_tokens: 262144`, `stream: true`, `reasoning_effort: medium`, with 3 retries x CPA's internal upstream retries. Bursts of these exhaust the small Antigravity plan buckets — small spaced probes may pass while real Hermes turns 429.
- `gemini-3.8-flash-tiered` in a response is CPA's upstream route-alias echo — cosmetic.
- Monitor live with `/cpa` and `/cpa quota` in any chat (reads the same `cliproxyapi:` section; management key is admin — never print it).

## Debugging workflow

1. Real error first: `grep 'Fallback activated\|API call failed' /root/.hermes/logs/agent.log` — fallback is NOT Gemini success. Billing truth: state.db `session_model_usage` for the session id.
2. Baseline probe: `curl 127.0.0.1:8317/v1/chat/completions` with the client key (read from `.cpa-keys`, never echoed).
3. If direct works but Hermes doesn't: capture the wire — `observability.logs.request-log: true` in `/opt/CLIProxyAPI/config.yaml`, `docker restart cli-proxy-api`, reproduce, read `/opt/CLIProxyAPI/logs/error-v1-chat-completions-*.log` (mask Authorization), diff Hermes's request vs the passing probe parameter by parameter. Restore `request-log: false` after.
4. Distinguish error classes: real upstream `429 RESOURCE_EXHAUSTED` (quota, wait for window) vs CPA-local `model_cooldown` (probe later) vs `Unknown provider` (plugin/gateway staleness — restart) vs 401 on `/v0/management/*` (missing/invalid management key).
5. OAuth issues: re-check `auths/` for the `antigravity-<hash>.json`; a missing/expired file means redo the panel login (step 2). CPA bans an IP after 5 failed management logins — a rejected key is never retried by cpa-status.

## Don'ts

- Don't judge the integration by `hermes model` output or provider discovery — only by billed model in state.db.
- Don't run large probe matrices back-to-back; you'll cooldown the account and chase phantom failures.
- Don't expose the management key or the OAuth credential file in chat, logs, or reports.
