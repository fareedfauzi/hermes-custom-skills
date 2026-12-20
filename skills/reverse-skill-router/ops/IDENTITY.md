# reverse-skill Identity Manifesto (relative to Z3r0)

> This document fixes **who we are**. We absorb Z3r0's evidence/scope/role-division/timeline ideas, but we **do not** become a Z3r0 platform.

## What we are

| Dimension | reverse-skill |
|------|----------------|
| Form | **Skill routing package** — methodology + tool bootstrap for any AI client (Claude/Cursor/Codex…) |
| Entry point | `RULES.md` → `MASTER-ROUTING` / `master-route.ps1` → sub-skill |
| Tool ground truth | `tool-index.md` + `bootstrap-manifest.json` (local paths, no guessing) |
| Evolution | `field-journal/` redacted experience write-back |
| Deliverables | Markdown reports + `work/<case>/` local case working directory (gitignored) |
| Deployment | `git clone` and go; no mandatory PG/UI/Docker pool |

## What we are not

| Z3r0 has | reverse-skill **deliberately does not build** |
|---------|---------------------------|
| React operations console | ❌ |
| FastAPI control plane + WebSocket sessions | ❌ |
| PostgreSQL evidence store | ❌ |
| LightRAG service | ❌ |
| Docker host pool / noVNC control proxy | ❌ (MAY **document** an optional sandbox profile) |
| Multi-agent process runtime | ❌ (only **role→skill mapping + handoff protocol**) |

## What we learn from Z3r0 (scaled-down implementation)

| Idea | reverse-skill form |
|------|-------------------|
| Authorization and project boundaries | `ops/scope-contract.md` → per-case `scope.md` |
| Evidence→Finding→Path | `ops/evidence-finding-path.md` + report templates |
| Expert role division | `ops/role-map.md` (Lead/cie/cpe/cre…→ skill) |
| Replayability | `work/<case>/timeline.md` append-only writes |
| WorkItem/coverage | `workitems.md` + coverage checkboxes |
| Complete sandbox tooling | `ops/sandbox-profile.md` vs bootstrap-manifest |
| Egress control | `network_profile` field (offline/lab/authorized) |

## Distinguishing features (must be preserved)

1. **Three-axis routing + PRIMARY fast path** (target type / intent / toolchain)  
2. **bootstrap installs tools on demand**, across Windows/Kali/Linux/macOS  
3. **MCP friendly** (IDA/Burp/jshook/anything-analyzer)  
4. **field-journal redacted evolution**  
5. **Obedience Engineering**: ACTION REQUIRED / Completion Self-Check / no fake stops  

## Healthy relationship with Z3r0

```text
Z3r0 = red-team operating system / team collaboration platform
reverse-skill = the agent's security operations router + manual

Optional future: mount this package's skill content into Z3r0 sandbox-local skills
Currently: works fully with a zero-dependency install of Z3r0
```

## Relationship with the "800+ community micro-skills"

- **Do not** submodule a giant skill library (poisoning surface and maintenance cost; see `skill-supply-chain.md`)  
- **Do** maintain `references/community-security-skills.md` as an index and set of borrowing rules  
- **Do** use `domain-coverage-map.md` to prove: deep skills + routing > a pile of fragmented skills  
- External skill installation: AST10 thinking + trust only curated sources (e.g. Trail of Bits curated)  
