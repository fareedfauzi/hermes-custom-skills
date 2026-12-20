# Penetration/Attack Chain Lifecycle Checklist

> Cross-referenced against community pentest skill packs (e.g. the six phases of Orizon claude-code-pentest) and integrated with this pack's `attack-chain` + `ops`.  
> Inspired by: public Claude pentest lifecycle skills (retrieved 2026-07); **commands and authorization are governed by this pack's scope**.  
> Date: 2026-07-17

## Before Use

- [ ] `case-init` completed, `auth.status=granted`
- [ ] `network_profile` ≠ misusing unrestricted against production
- [ ] `lead` has assigned specialist_roles (`ops/role-map.md`)

## Phase Gates

| Phase | Role | Skill in this pack | Completion criteria |
|------|------|------------|----------|
| 0 Scope | lead | ops/scope-contract | ready_for_act |
| 1 Recon | cie | pentest-tools | assets list + timeline |
| 2 Enum/Vuln | cpe | pentest-tools / api-security | candidate F-* drafts |
| 3 Validate | cpe | pentest-tools | E-* + validated Finding |
| 4 Post-ex (if authorized) | cpe/lead | second half of attack-chain | does not exceed out_of_scope |
| 5 RE assistance | cre | ida/apk/js/… | only when client/binary is needed |
| 6 Report | doc | docs-generator | Evidence→Finding→Path |
| 7 Journal | lead | field-journal | redacted |

## Differences from "fully automated takeover given one domain" style skills (highlights)

| Common in external automation packs | reverse-skill |
|------------------|---------------|
| Scans a domain aggressively by default | MUST scope the asset list |
| Writes reports on weak evidence | enforces the E/F/P chain |
| Single session, no roles | role-map handoff |
| No tool index | tool-index + bootstrap |

## At least one timeline entry per phase

See `ops/timeline-workitem.md` for the format.
