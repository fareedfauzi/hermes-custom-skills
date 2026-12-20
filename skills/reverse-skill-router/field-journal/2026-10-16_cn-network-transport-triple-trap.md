---
name: cn-network-transport-triple-trap
description: Three transport-layer traps when reaching an overseas API from mainland China: Node fetch ignores proxies, CF TLS fingerprinting, execFile mangling UTF-8 bodies through GBK
metadata:
  type: project
---

# Three transport-layer traps when reaching an overseas API from mainland China

**Date**: 2026-10-16
**Scenario category**: Packet capture analysis / Other (network transport layer)
**Target**: `{target_domain}` (overseas API, accessed through a local proxy)

## Background

Direct connections to the overseas target were unusable from this host, so requests had to go through a local proxy (`127.0.0.1:{port}`). During the same window,
`curl` requests succeeded reliably while Node's native `fetch` reported `fetch failed`. After investigating one by one, it turned out to be **three independent problems stacked together**.

## The three traps and their criteria

### Trap 1: Node's fetch (undici) **does not read** the `HTTPS_PROXY` / `HTTP_PROXY` environment variables by default

| Invocation method | Reads proxy env vars? |
|---|---|
| `curl` | ✅ yes |
| Node `fetch` | ❌ **not by default** → `fetch failed` |

**Fix (Node 24+)**: `NODE_USE_ENV_PROXY=1 node app.js` or `node --use-env-proxy app.js`

### Trap 2: Even with the proxy configured, Node's undici **TLS fingerprint fails against Cloudflare** (403 Just a moment)

At the same moment `curl` returned 200 -- so it was not an IP or proxy problem, it was the **client fingerprint**.
⇒ **Conclusion: for CF-protected overseas endpoints, do not use Node fetch; use curl directly.**

### Trap 3: On Windows, arguments to `execFile('curl', args)` are **converted through the system code page (GBK/CP936)**, corrupting UTF-8 request bodies

The symptoms are extremely misleading:

| Request body content | Result |
|---|---|
| Pure ASCII | **Success** |
| Contains Chinese | Upstream returns `illegal parameter` (server-side UTF-8 decoding fails) |
| **Contains Korean** | **"Unexpectedly" succeeds** -- because GBK cannot represent Korean, it is replaced with `?` and degrades to ASCII |

**Fix**: always write the request body to a **temporary file** and use `--data-binary @<file>` (the file is written as UTF-8);
do **not** use `-d '<json>'`. Even if the body is ASCII-only today, always go through a file -- the day the caller adds Chinese, you will not step on it again.

## Recommended transport layer shape (can be copied directly)

```js
// Use curl as the transport layer, rationale and key points:
//  1 DNS poisoning / proxy: curl reads the system proxy, Node fetch does not
//  2 CF challenge: Node TLS fingerprint is blocked, curl passes
//  3 Chinese body: arguments passing through the command line are mangled by GBK ⇒ write body to a temp file + --data-binary @file
//  4 windowsHide: true -- see the "incidental trap" below
const args = [
  '-s', '--compressed', '-m', String(sec), '-A', UA,
  '-X', method, '-w', '\n__HTTP__%{http_code}',
];
if (proxy) args.push('--proxy', proxy);
args.push('--data-binary', '@' + tmpFile);   // ← body MUST go through a file
args.push(url);
execFile('curl', args, { windowsHide: true, maxBuffer: 32 * 1024 * 1024 }, cb);
```

**Incidental trap**: on Windows, `execFile` / `spawn` default to **`windowsHide: false`** (note that `exec` defaults to true),
and this host's default terminal is Windows Terminal ⇒ **every curl call pops up a terminal window and steals the foreground**.
Under high-frequency polling it looks like "windows popping up and closing nonstop". Adding `windowsHide: true` fixes it at the root, with no functional impact.

## Pitfall log

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| All Node requests `fetch failed` | undici does not read proxy env vars | `NODE_USE_ENV_PROXY=1` | 20 min |
| Still 403 after configuring the proxy | undici TLS fingerprint blocked by CF | Switched to curl | 25 min |
| POST with Chinese reports illegal parameter, POST with Korean succeeds | Command-line arguments mangled through GBK break UTF-8 | body via temp file + `--data-binary @file` | 40 min |
| Terminal windows popping up wildly during high-frequency requests | `execFile` defaults to `windowsHide:false` | Added `windowsHide:true` | 15 min |

## Reusable patterns

**"Try two different clients once each at the same moment" is the fastest way to split layers**:
`curl` succeeds while Node fails ⇒ the problem is the **client stack** (proxy / TLS fingerprint), not the network or the target;
both fail ⇒ only then is it a network / target problem. Do not suspect DNS first.

**"The error text changes with the language of the data" is a strong signal of an encoding problem**:
ASCII succeeds / Chinese fails / Korean "unexpectedly" succeeds -- this combination is essentially diagnostic of **code-page conversion corrupting UTF-8**.

## Suggestions for this package

- `bootstrap` and the docs SHOULD add one **general tip**: in the "Windows + mainland China + overseas API" scenario,
  default the transport layer to curl, and set `windowsHide` explicitly.
- If package examples use Node fetch against overseas endpoints, the docs should state both restrictions: `NODE_USE_ENV_PROXY` and the CF fingerprint.

## Evolution actions

- [x] Added a pitfalls entry
- [ ] Updated the routing matrix
- [ ] Updated tool-index
- [ ] Updated bootstrap-manifest
- [ ] Updated sub-skill docs

## Environment information

- OS: Windows 10.0.22631
- Tool versions: Node v26.7.0 / curl (system build) / PowerShell 5.1
- Target platform/version: overseas API (HTTPS, behind CDN/WAF)

---

<!-- [evolution stats] New patterns this time: 3 (proxy / fingerprint / encoding) | Toolchain issues fixed this time: 3 -->
