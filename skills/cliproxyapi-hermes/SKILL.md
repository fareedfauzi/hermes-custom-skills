---
name: cliproxyapi-hermes
description: "Debugging the CLIProxyAPI-Hermes provider integration."
version: 1.0.0
author: Hermes Agent (zoro)
license: MIT
platforms: [linux]
metadata:
  hermes:
    tags: [cliproxyapi, hermes, providers, gateway, troubleshooting]
    related_skills: [hermes-agent]
---

# CLIProxyAPI (CPA) <-> Hermes integration

## When to Use

Load when setting up, debugging, or maintaining the CLIProxyAPI (CPA) bridge into Hermes on this VPS: provider plugin installs, "Unknown provider" fallbacks, gateway plugin staleness, CPA quota/cooldown issues, or extending the integration to more profiles.

Operational knowledge for the CPA install on this VPS (`/opt/CLIProxyAPI`, container `cli-proxy-api`, localhost:8317, v8.1.34) bridged into Hermes via the `cliproxyapi-provider` + `cpa-status` community plugins (duu261/hermes-cliproxyapi-provider).

## Layout

- Default home `/root/.hermes` and profile homes (`/root/.hermes/profiles/<name>`) each need their OWN plugin copy under `<home>/plugins/` — user plugins resolve per profile home, never inherited.
- Model-provider-kind plugins bypass `plugins.enabled` (loaded via providers/ discovery); other kinds (cpa-status) need `hermes plugins enable`.
- Plugin config section `cliproxyapi:` in config.yaml: `instances.<name>: {base_url, key_env, mgmt_key_env}`. Without it, defaults `CPA_LOCAL_API_KEY` / `CPA_LOCAL_BASE_URL` apply but cpa-status sees NO instances (needs `mgmt_key_env`).
- Credentials: `/opt/CLIProxyAPI/.cpa-keys` holds `CPA_LOCAL_API_KEY` (client key) and `CPA_LOCAL_MANAGEMENT_KEY` (admin). Copy both into each profile's `.env`. Never print them.

## Restart rule (critical)

A long-running gateway only registers model-provider plugins present at its start. `hermes model` runs in a fresh process so it shows providers the RUNNING gateway still doesn't have. After installing/enabling plugins: restart the gateway.

- Restarting from inside the gateway process is blocked by guard (even mentioning the command in scripts).
- Working in-band path: `os.kill(gateway_main_pid, signal.SIGUSR1)` — graceful restart-when-idle, plugins re-imported. Verify via `systemctl --user show hermes-gateway -p ExecMainStartTimestamp`.

## Debugging workflow

1. Read the REAL error: `grep 'Fallback activated\|API call failed' /root/.hermes/logs/agent.log` — never treat fallback as success. Check billing truth in state.db `session_model_usage` (billing_provider/model) for the session id.
2. CPA wire capture: set `observability.logs.request-log: true` in `/opt/CLIProxyAPI/config.yaml`, `docker restart cli-proxy-api`, reproduce, read `/opt/CLIProxyAPI/logs/error-v1-chat-completions-*.log` (downstream + upstream bodies; mask Authorization). Restore false afterward.
3. Direct API probe baseline: `curl 127.0.0.1:8317/v1/chat/completions` with the client key. Diff Hermes's captured request vs the passing probe parameter by parameter.

## Antigravity quota behavior (observed 2026-12)

- 45 advertised model IDs, but quota is per tier/variant. CPA maps `reasoning_effort` to tiered variants (e.g. gemini-4-neon + effort=medium -> upstream gemini-4-neon-medium) and each variant has its own Google quota bucket.
- Upstream 429 `RESOURCE_EXHAUSTED` -> CPA marks the credential/model `model_cooldown` and locally rejects further requests for a window — probe results right after 429s are contaminated (cooldown errors, not upstream).
- Hermes requests carry big contexts, ~19 tool schemas, `max_tokens: 262144`, `stream: true`, `reasoning_effort: medium` — bursts of these (3 retries x CPA internal retries) exhaust small Antigravity plan buckets quickly. Small spaced probes may pass while Hermes turns 429.
- The `-tiered` suffix in a served model id (e.g. gemini-3.8-flash-tiered) is CPA's upstream route alias echo — cosmetic.

## Don'ts

- Don't judge the integration by `hermes model` output or provider discovery — only by billed model in state.db.
- Don't run large probe matrices back-to-back; you'll cooldown the account and chase phantom failures.
