# Modern web lab friction → skill hardening

> Date: 2026-07-18  
> Scenario: legitimate public lab range (PortSwigger-style scanner-eval / OWASP Juice Shop demo)  
> Redaction: no real business domain exploitation details

## Conclusion (for the next agent)

**Not getting through ≠ the package is invalid.** Must deliver: surface map, sink list, gate reason, Evidence(observed|validated).  
Failures must be written into the timeline and fed back into the playbook.

## Pitfalls

| Pitfall | Symptom | Fix/discipline |
|----|------|-----------|
| case-init authorization polluted | after `-AuthGranted` the status becomes a strange string | Only allow pending/granted/denied/unknown; use `PSBoundParameters` to judge AuthStatus |
| lab_only not ready | with network=lab_only, ready_for_act is false | lab_only + granted + assets → ready |
| Windows curl `[]` | `bad range in position` | **MUST** use `curl.exe --globoff` |
| append-evidence special characters | errors when RawExcerpt contains quotes/XML | block indentation + strip control characters |
| public demo 503 | Juice Shop Heroku is down | switch to local Docker or another legitimate lab; do not keep hammering it |
| DOM XSS false positive | reported validated just because an innerHTML sink exists | a 200 non-numeric body is required to exploit; otherwise observed |
| agent-browser ref stale | click fails | re-snapshot after the page changes |

## Reusable patterns

1. Surface → Sink → Chain (see `pentest-tools/references/client-side-lab-playbook.md`)  
2. Inventory-style `innerHTML = fetchBody`: prove the sink first, then look for a 200 non-numeric response  
3. Static rg sink + agent-browser eval as dual evidence  

## Toolchain

- case-init / case-guard / append-evidence / smoke  
- agent-browser (CDP)  
- curl --globoff  

## Environment

- Windows + PowerShell 5.1  
- The Docker Desktop daemon may not be ready  