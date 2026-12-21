---
name: cliproxyapi-antigravity
description: "Antigravity Gemini via CLIProxyAPI in Hermes: setup/debug."
version: 1.1.0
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

Load when setting up, debugging, or extending the Antigravity/Gemini provider on this VPS: the Google AI Pro (Antigravity OAuth) account served by CLIProxyAPI (CPA) at `127.0.0.1:8317` and bridged into Hermes as provider `cpa-local-antigravity` by the `cliproxyapi-provider` plugin.

## Setup for a new profile/home (reusable checklist)

1. CPA side: container `cli-proxy-api` (host mode, localhost-only `:8317`), OAuth creds persist in `/opt/CLIProxyAPI/auths/`, client + management keys in `/opt/CLIProxyAPI/.cpa-keys` (`CPA_LOCAL_API_KEY`, `CPA_LOCAL_MANAGEMENT_KEY`).
2. Copy `CPA_LOCAL_API_KEY`, `CPA_LOCAL_BASE_URL`, `CPA_LOCAL_MANAGEMENT_KEY` into the home's `.env` (values never printed).
3. Install the plugin INTO that home: `HERMES_HOME=<home> hermes plugins install cliproxyapi-provider` — plugin copies are per profile home, never inherited. `cpa-status` additionally needs `hermes plugins enable cpa-status`.
4. Add the config section (cpa-status reads it too):

   ```yaml
   cliproxyapi:
     instances:
       local:
         base_url: http://127.0.0.1:8317
         key_env: CPA_LOCAL_API_KEY
         mgmt_key_env: CPA_LOCAL_MANAGEMENT_KEY
   ```

5. Restart the gateway, then verify by BILLED MODEL, not by menu: state.db `session_model_usage` must show `cpa-local-antigravity`.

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
4. Distinguish error classes: real upstream `429 RESOURCE_EXHAUSTED` (quota, wait for window) vs CPA-local `model_cooldown` (probe later) vs `Unknown provider` (plugin/gateway staleness — restart).

## Don'ts

- Don't judge the integration by `hermes model` output or provider discovery — only by billed model in state.db.
- Don't run large probe matrices back-to-back; you'll cooldown the account and chase phantom failures.
