# SBOM + SCA Methodology

## SBOM Standard Comparison

| Standard | Format | Ecosystem | Recommended scenario |
|------|------|------|---------|
| SPDX | JSON/YAML/tag-value | Linux Foundation, Yocto | License compliance first |
| CycloneDX | JSON/XML | OWASP, Kubernetes | Security analysis first |
| SWID | XML | ISO standard | Enterprise asset management |

## SBOM Generation Toolchain

```bash
# cdxgen: generate a CycloneDX SBOM from source
cdxgen -o bom.json -t cyclonedx

# Syft: generate from a container/filesystem
syft nginx:latest -o spdx-json > sbom.spdx.json

# SBOM-Tool: Microsoft toolchain
sbom-tool generate -b ./build -bc ./src -pn MyApp -pv 1.0
```

## SCA Tool Comparison

| Tool | Free | Speed | Database | Reachability |
|------|:--:|------|--------|:--:|
| OSV-Scanner | ✅ | very fast | OSV.dev | ❌ |
| Trivy | ✅ | fast | multiple sources | ❌ |
| Dependency-Track | ✅ | medium | NVD+OSV+GitHub | ❌ (needs plugin) |
| Snyk | ❌ | medium | proprietary | ✅ |
| CodeQL | ✅ | slow | code level | ✅ |

## Vulnerability Prioritization Strategy

```
CVSS ≥ 9.0 + public PoC + reachable → P0 fix immediately
CVSS ≥ 7.0 + PoC + reachable → P1 fix this week
CVSS ≥ 7.0 + no PoC or unreachable → P2 fix next iteration
everything else → follow the normal process
```

## Manual Verification in Three Steps

```bash
# 1. Confirm the version (do not blindly trust SBOM fields)
# inside the container: dpkg -l | grep <package>
# Node: cat node_modules/<pkg>/package.json | jq .version
# Python: pip show <package>

# 2. Confirm the vulnerability
# search CVE: https://osv.dev / https://nvd.nist.gov
# check the affected version range
# find the GitHub Advisory / oss-security mailing list

# 3. Verify the impact
# search for a public PoC: GitHub/Exploit-DB
# analyze exploitation conditions: authentication needed / local access / specific configuration
# verify in an isolated environment: docker run --rm -it vulnerable-image bash
```

## Continuous Monitoring

```yaml
# daily SBOM refresh + scan
schedule:
  - cron: "0 6 * * *"  # 6 a.m. every day
    steps:
      - cdxgen -o bom.json
      - osv-scanner scan --sbom bom.json
      - trivy fs --exit-code 1 --severity CRITICAL .
```

Source: OWASP CycloneDX, SPDX, Google OSV, CISA SBOM Guidance
