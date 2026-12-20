"""Phase 3C multi-source on-demand knowledge adapter.

Sources: MITRE ATT&CK STIX, Malpedia, LOLBAS, GTFOBins, LOLDrivers, HijackLibs,
SigmaHQ, YARA rules, Elastic Detection Rules, Splunk Security Content.
Large machine-readable feeds are fetched under a bounded larger response budget
(<=12MB) and filtered before observations are returned; no local mirrors.
"""
from __future__ import annotations

import json
import re
from urllib.parse import quote

from ..extraction import extract_document
from ..schemas import make_error, normalize_entity
from .base import AdapterError, ProviderAdapter

# Full ATT&CK STIX JSON is >12MB (uncompressed) and was not integrated as a bulk feed.
# On-demand lookup uses the small official ATT&CK pages by ATT&CK ID.
ATTACK_SITE = "https://attack.mitre.org"
REPOS = {
    "sigmahq": {"repo": "SigmaHQ/sigma", "branch": "master", "exts": (".yml", ".yaml"), "prefixes": ("rules/", "rules-emerging-threats/", "rules-threat-hunting/"), "max_bytes": 3_000_000},
    "yara_rules": {"repo": "Yara-Rules/rules", "branch": "master", "exts": (".yar", ".yara"), "prefixes": ("",), "max_bytes": 1_500_000},
    "elastic_detection_rules": {"repo": "elastic/detection-rules", "branch": "main", "exts": (".toml", ".yml", ".yaml"), "prefixes": ("rules/",), "max_bytes": 2_500_000},
    "splunk_security_content": {"repo": "splunk/security_content", "branch": "develop", "exts": (".yml", ".yaml"), "prefixes": ("detections/",), "max_bytes": 2_500_000},
}
SOURCE_ALIASES = {
    "attack": "mitre_attack", "mitre": "mitre_attack", "mitre_attack": "mitre_attack", "att&ck": "mitre_attack",
    "malpedia": "malpedia", "lolbas": "lolbas", "gtfobins": "gtfobins", "loldrivers": "loldrivers",
    "hijacklibs": "hijacklibs", "sigma": "sigmahq", "sigmahq": "sigmahq", "yara": "yara_rules",
    "yara_rules": "yara_rules", "elastic": "elastic_detection_rules",
    "elastic_detection_rules": "elastic_detection_rules", "splunk": "splunk_security_content",
    "splunk_security_content": "splunk_security_content",
}


def _pseudo(kind: str, value: str) -> dict:
    val = str(value).strip()
    return {"schema_version": "hermes-ti/1.0", "type": kind, "value": val[:500], "canonical": val[:500],
            "valid": bool(val), "reason": "" if val else "empty"}


def _raw_url(repo: str, branch: str, path: str) -> str:
    return f"https://raw.githubusercontent.com/{repo}/{branch}/" + quote(path.lstrip("/"), safe="/._-+")


def _infer_source(text: str) -> str:
    low = str(text or "").lower()
    for name in ("sigma", "yara", "elastic", "splunk", "lolbas", "gtfobins", "loldrivers", "hijacklibs", "malpedia"):
        if name in low:
            return {"sigma": "sigmahq", "yara": "yara_rules", "elastic": "elastic_detection_rules",
                    "splunk": "splunk_security_content"}.get(name, name)
    if re.search(r"\b(?:T\d{4}|TA\d{4})\b", str(text or "")):
        return "mitre_attack"
    return "mitre_attack"


class KnowledgeAdapter(ProviderAdapter):
    """On-demand multi-source knowledge/hunting lookup (no local mirrors)."""
    min_interval = 0.5
    max_bytes = 12_000_000
    SOURCES = {"mitre_attack", "malpedia", "lolbas", "gtfobins", "loldrivers", "hijacklibs",
               "sigmahq", "yara_rules", "elastic_detection_rules", "splunk_security_content"}
    OPERATIONS = {
        "lookup": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                   "priority": 10,
                   "capabilities": ["knowledge_lookup", "attack_knowledge", "malpedia_intel", "detection_rule_intel",
                                    "lolbin_intel", "knowledge_sources", "detection_engineering",
                                    "research_archive", "threat_actor_intel", "malware_research"],
                   "description": "Lookup/filter on-demand knowledge source (MITRE ATT&CK, Malpedia, LOLBAS, GTFOBins, LOLDrivers, HijackLibs, SigmaHQ, YARA, Elastic, Splunk)"},
    }

    def _source(self, opts: dict, query: str) -> str:
        src = opts.get("source") or opts.get("knowledge_source")
        if not src:
            src = _infer_source(query)
        src = str(src).strip().lower()
        src = SOURCE_ALIASES.get(src, src)
        if src not in self.SOURCES:
            raise AdapterError(f"knowledge: unknown source '{src}' (choose from {', '.join(sorted(self.SOURCES))})")
        return src

    def _query(self, entity, opts) -> str:
        q = opts.get("query") or opts.get("q") or opts.get("id") or opts.get("family") or opts.get("name")
        if not q and isinstance(entity, dict) and entity.get("type") != "query":
            q = entity.get("canonical")
        return str(q or "").strip()

    def build_request(self, operation, entity=None, options=None):
        if operation != "lookup":
            raise AdapterError(f"knowledge: unknown operation {operation}")
        opts = dict(options or {})
        query = self._query(entity, opts)
        src = self._source(opts, query)
        if not query and not opts.get("path"):
            raise AdapterError("knowledge: query/id required")
        q = self.make_provider_query(operation, entity, opts)
        q["options"]["source"] = src
        q["options"]["query"] = query
        headers = {"Accept": "application/json, text/plain;q=0.9, */*;q=0.5"}
        max_bytes = None
        timeout = 45
        if src == "mitre_attack":
            qid = query.strip().upper()
            m = re.match(r"^(T\d{4})(?:\.(\d{3}))?$", qid)
            if m:
                url = f"{ATTACK_SITE}/techniques/{m.group(1)}" + (f"/{m.group(2)}" if m.group(2) else "") + "/"
            elif re.match(r"^TA\d{4}$", qid):
                url = f"{ATTACK_SITE}/tactics/{qid}/"
            elif re.match(r"^G\d{4}$", qid):
                url = f"{ATTACK_SITE}/groups/{qid}/"
            elif re.match(r"^S\d{4}$", qid):
                url = f"{ATTACK_SITE}/software/{qid}/"
            elif re.match(r"^C\d{4}$", qid):
                url = f"{ATTACK_SITE}/campaigns/{qid}/"
            elif re.match(r"^DS\d{4}$", qid):
                url = f"{ATTACK_SITE}/datasources/{qid}/"
            else:
                raise AdapterError("knowledge: mitre_attack requires an ATT&CK ID (T1059, T1059.001, TA0001, G0007, S0002, C..., DS...); "
                                   "full STIX feed is >12MB and not fetched")
            headers["Accept"] = "text/html, application/xhtml+xml;q=0.9"
        elif src == "malpedia":
            if re.match(r"^[a-z0-9_]+\.[a-z0-9_]+$", query):
                url = "https://malpedia.caad.fkie.fraunhofer.de/api/get/family/" + quote(query)
            else:
                url = "https://malpedia.caad.fkie.fraunhofer.de/api/list/families"
            max_bytes = 2_500_000
        elif src == "lolbas":
            url = "https://lolbas-project.github.io/api/lolbas.json"
            max_bytes = 1_000_000
        elif src == "hijacklibs":
            url = "https://hijacklibs.net/api/hijacklibs.json"
            max_bytes = 1_000_000
        elif src == "loldrivers":
            # JSON API is 36MB; use the official compact CSV (~1.06MB).
            url = "https://raw.githubusercontent.com/magicsword-io/LOLDrivers/main/loldrivers.io/content/api/drivers.csv"
            headers["Accept"] = "text/csv"
            max_bytes = 1_500_000
        elif src == "gtfobins":
            if re.match(r"^[A-Za-z0-9._+-]{1,80}$", query) and not opts.get("tree"):
                url = _raw_url("GTFOBins/GTFOBins.github.io", "master", "_gtfobins/" + query)
            else:
                url = "https://api.github.com/repos/GTFOBins/GTFOBins.github.io/git/trees/master?recursive=1"
                headers["Accept"] = "application/vnd.github+json"
            max_bytes = 1_500_000
        elif src in REPOS:
            meta = REPOS[src]
            path = str(opts.get("path") or "").strip().strip("/")
            if path:
                if not re.match(r"^[A-Za-z0-9_./+\-]+$", path) or ".." in path:
                    raise AdapterError("knowledge: invalid repository path")
                url = _raw_url(meta["repo"], meta["branch"], path)
            else:
                url = f"https://api.github.com/repos/{meta['repo']}/git/trees/{meta['branch']}?recursive=1"
                headers["Accept"] = "application/vnd.github+json"
            max_bytes = meta["max_bytes"]
            if opts.get("path"):
                timeout = 45
        else:
            raise AdapterError(f"knowledge: unsupported source {src}")
        return self._request_kwargs("GET", url, q, headers=headers, max_bytes=max_bytes, timeout=timeout)

    def next_page(self, result_json, query, result=None):
        return None

    def _match_text(self, hay: str, query: str) -> bool:
        if not query:
            return True
        q = query.strip().lower()
        if not q:
            return True
        if q in hay.lower():
            return True
        terms = [t for t in re.split(r"[\s,]+", q) if len(t) >= 2]
        if not terms:
            return False
        return all(t in hay.lower() for t in terms)

    def _tree_lookup(self, result, query, q, src, meta):
        opts = q.get("options") or {}
        qt = str(opts.get("query") or "").strip().lower()
        entries = result.json_data.get("tree") if isinstance(result.json_data, dict) else []
        rows = []
        repo_meta = REPOS[src]
        prefixes = repo_meta["prefixes"]
        exts = repo_meta["exts"]
        for item in entries or []:
            if not isinstance(item, dict) or item.get("type") != "blob":
                continue
            path = str(item.get("path") or "")
            if not path.lower().endswith(exts):
                continue
            if prefixes and not any(path.startswith(p) if p else True for p in prefixes):
                continue
            # Exclude tests/fixtures for rule repositories
            lowp = path.lower()
            if "/tests/" in lowp or "/test/" in lowp or lowp.startswith("tests/") or "deprecated" in lowp:
                continue
            if not self._match_text(path, qt):
                continue
            rows.append({"name": path.rsplit("/", 1)[-1], "path": path, "size": item.get("size"),
                         "sha": item.get("sha"), "raw_url": _raw_url(repo_meta["repo"], repo_meta["branch"], path),
                         "source": src})
        return rows, len(rows)

    def _match_objects(self, result, query, q, src, meta):
        obs = []
        qopts = q.get("options") or {}
        qt = str(qopts.get("query") or "").strip()
        try:
            limit = int(qopts.get("limit") or 10)
        except (TypeError, ValueError):
            limit = 10
        limit = max(1, min(limit, 30))
        if src == "mitre_attack":
            data = result.json_data
            objects = data.get("objects") if isinstance(data, dict) else []
            matched = []
            for obj in objects or []:
                if not isinstance(obj, dict):
                    continue
                otype = obj.get("type")
                if otype not in ("attack-pattern", "intrusion-set", "malware", "tool", "campaign", "tactic", "course-of-action",
                                 "x-mitre-tactic", "x-mitre-data-source", "x-mitre-analytic"):
                    continue
                ext_ids = []
                for ref in obj.get("external_references") or []:
                    if isinstance(ref, dict) and ref.get("external_id"):
                        ext_ids.append(str(ref["external_id"]))
                hay = " ".join([str(obj.get("name") or ""), str(obj.get("description") or ""),
                                " ".join(ext_ids), " ".join(obj.get("aliases") or [])])
                if not self._match_text(hay, qt):
                    continue
                matched.append((obj, ext_ids))
                if len(matched) >= limit:
                    break
            for obj, ext_ids in matched:
                stix_id = str(obj.get("id") or "")
                title = str(obj.get("name") or (ext_ids[0] if ext_ids else stix_id))
                kill = [k.get("phase_name") for k in (obj.get("kill_chain_phases") or []) if isinstance(k, dict) and k.get("phase_name")]
                value = {"stix_id": stix_id, "type": obj.get("type"), "external_ids": ext_ids[:6],
                         "name": title[:400], "description": str(obj.get("description") or "")[:1600],
                         "aliases": (obj.get("aliases") or [])[:20],
                         "tactics": kill[:10] or (obj.get("x_mitre_shortname") and [obj.get("x_mitre_shortname")]) or [],
                         "platforms": (obj.get("x_mitre_platforms") or [])[:15],
                         "created": obj.get("created"), "modified": obj.get("modified"),
                         "classification": "mitre_attack_knowledge", "source": "MITRE ATT&CK",
                         "deprecated": obj.get("x_mitre_deprecated", False), "untrusted_content": False}
                ent = _pseudo("attack_object", ext_ids[0] if ext_ids else stix_id)
                obs.append(self._obs(result, q, ent, "knowledge_object", value,
                                     observation_type="knowledge_lookup", verdict="mitre_attack_stix",
                                     confidence="high", first_seen=obj.get("created"), last_seen=obj.get("modified"),
                                     provider_fields={"source_kind": "knowledge", "source": "mitre_attack",
                                                      "stix_id": stix_id, "external_ids": ext_ids[:6]}))
            meta.update({"source": src, "total_objects": len(objects or []), "matched": len(matched)})
            return obs
        if src == "malpedia":
            data = result.json_data
            if isinstance(data, dict):
                fam = str(qopts.get("query") or "")
                value = {"family": fam, "common_name": data.get("common_name"), "alt_names": (data.get("alt_names") or [])[:15],
                         "description": str(data.get("description") or "")[:1500], "uuid": data.get("uuid"),
                         "updated": data.get("updated"), "attribution": (data.get("attribution") or [])[:10],
                         "sources": (data.get("sources") or [])[:10], "urls": (data.get("urls") or [])[:10],
                         "classification": "malware_family_profile", "source": "Malpedia",
                         "untrusted_content": True}
                obs.append(self._obs(result, q, _pseudo("malware_family", fam), "malpedia_family", value,
                                     observation_type="knowledge_lookup", verdict="malpedia_family",
                                     confidence="medium", first_seen=data.get("updated"), last_seen=data.get("updated"),
                                     provider_fields={"source_kind": "knowledge", "source": "malpedia"}))
                return obs
            if isinstance(data, list):
                names = [str(x) for x in data if isinstance(x, str)]
                matches = [n for n in names if self._match_text(n, qt)][:limit]
                for n in matches:
                    obs.append(self._obs(result, q, _pseudo("malware_family", n), "malpedia_family_name",
                                         {"family": n, "classification": "malware_family_catalog", "source": "Malpedia"},
                                         observation_type="knowledge_lookup", verdict="malpedia_family_name",
                                         confidence="medium",
                                         provider_fields={"source_kind": "knowledge", "source": "malpedia"}))
                meta.update({"source": src, "total_families": len(names), "matched": len([n for n in names if self._match_text(n, qt)])})
                return obs
        if isinstance(result.json_data, list):
            rows = [x for x in result.json_data if isinstance(x, dict)]
            source_label = src
            if src == "lolbas":
                for r in rows:
                    hay = " ".join(str(r.get(k) or "") for k in ("Name", "Description", "Author", "Category", "Commands"))
                    if not self._match_text(hay, qt):
                        continue
                    name = str(r.get("Name") or "").strip()
                    if not name:
                        continue
                    value = {"name": name, "description": str(r.get("Description") or "")[:600],
                             "author": r.get("Author"), "created": r.get("Created"),
                             "category": r.get("Category"), "gid": r.get("GID"), "uuid": r.get("UUID"),
                             "os": r.get("OS"), "commands": (r.get("Commands") or [])[:12],
                             "detections": (r.get("Detections") or [])[:8],
                             "resources": (r.get("Resources") or [])[:8],
                             "url": f"https://lolbas-project.github.io/lolbas/Binaries/{name}/",
                             "classification": "lolbin_profile", "source": "LOLBAS", "untrusted_content": True}
                    obs.append(self._obs(result, q, _pseudo("lolbin", name), "lolbin", value,
                                         observation_type="knowledge_lookup", verdict="lolbas_entry",
                                         confidence="medium", provider_fields={"source_kind": "knowledge", "source": "lolbas"}))
                    if len(obs) >= limit:
                        break
                meta.update({"source": src, "total_entries": len(rows), "matched": len(obs)})
                return obs
            if src == "hijacklibs":
                for r in rows:
                    hay = " ".join(str(r.get(k) or "") for k in ("Name", "Vendor", "CVE", "ExpectedLocation", "Description", "Author", "Category"))
                    if not self._match_text(hay, qt):
                        continue
                    name = str(r.get("Name") or "").strip()
                    if not name:
                        continue
                    value = {"name": name, "vendor": r.get("Vendor"), "cve": r.get("CVE"),
                             "expected_location": r.get("ExpectedLocation"), "description": str(r.get("Description") or "")[:600],
                             "author": r.get("Author"), "created": r.get("Created"), "updated": r.get("Updated"),
                             "category": r.get("Category"), "os": r.get("OS"),
                             "url": f"https://hijacklibs.net/entries/{name}",
                             "classification": "dll_hijack_profile", "source": "HijackLibs", "untrusted_content": True}
                    obs.append(self._obs(result, q, _pseudo("hijacklib", name), "hijacklib", value,
                                         observation_type="knowledge_lookup", verdict="hijacklibs_entry",
                                         confidence="medium", provider_fields={"source_kind": "knowledge", "source": "hijacklibs"}))
                    if len(obs) >= limit:
                        break
                meta.update({"source": src, "total_entries": len(rows), "matched": len(obs)})
                return obs
            if src == "loldrivers":
                for r in rows:
                    filenames = r.get("Filenames") if isinstance(r.get("Filenames"), list) else []
                    tags = r.get("Tags") if isinstance(r.get("Tags"), list) else []
                    files = r.get("Files") if isinstance(r.get("Files"), list) else []
                    hashes = []
                    for f in files[:10]:
                        if isinstance(f, dict):
                            for k in ("Md5", "Sha1", "Sha256", "MD5", "SHA1", "SHA256"):
                                if f.get(k):
                                    hashes.append(str(f[k]))
                    hay = " ".join([str(r.get("Product") or ""), str(r.get("Description") or ""),
                                    " ".join(str(x) for x in filenames), " ".join(str(x) for x in tags),
                                    " ".join(hashes), str(r.get("Category") or "")])
                    if not self._match_text(hay, qt):
                        continue
                    name = str(r.get("Id") or (filenames[0] if filenames else ""))
                    value = {"id": r.get("Id"), "verified": r.get("Verified"), "product": r.get("Product"),
                             "description": str(r.get("Description") or "")[:700], "category": r.get("Category"),
                             "filenames": filenames[:15], "tags": tags[:12], "hashes": hashes[:20],
                             "known_vulnerable_signing_certificates": (r.get("KnownVulnerableSamples") or [])[:5] if isinstance(r.get("KnownVulnerableSamples"), list) else None,
                             "classification": "vulnerable_driver_profile", "source": "LOLDrivers", "untrusted_content": True}
                    obs.append(self._obs(result, q, _pseudo("driver", name), "loldriver", value,
                                         observation_type="knowledge_lookup", verdict="loldrivers_entry",
                                         confidence="medium", provider_fields={"source_kind": "knowledge", "source": "loldrivers"}))
                    if len(obs) >= limit:
                        break
                meta.update({"source": src, "total_entries": len(rows), "matched": len(obs)})
                return obs
        return obs

    def _parse_attack_page(self, result, q, qt):
        import html as _html
        text = result.text or ""
        title_m = re.search(r'<h1[^>]*>(.*?)</h1>', text, re.S | re.I)
        title = re.sub(r"<[^>]+>", " ", title_m.group(1)) if title_m else ""
        title = re.sub(r"\s+", " ", _html.unescape(title)).strip()
        if not title:
            tm = re.search(r"<title>(.*?)</title>", text, re.S | re.I)
            title = re.sub(r"\s+", " ", _html.unescape(tm.group(1))).strip() if tm else qt
        desc_m = re.search(r'<div[^>]+class="[^"]*description[^"]*"[^>]*>(.*?)</div>', text, re.S | re.I)
        if not desc_m:
            desc_m = re.search(r'<meta[^>]+name="description"[^>]+content="([^"]+)"', text, re.I)
        desc = re.sub(r"<[^>]+>", " ", _html.unescape(desc_m.group(1))) if desc_m else ""
        desc = re.sub(r"\s+", " ", desc).strip()[:2000]
        tactics = sorted(set(re.findall(r"/tactics/(TA\d{4})/", text)))
        platforms = []
        pm = re.search(r"Platforms:\s*(.*?)</", text, re.S | re.I)
        if pm:
            platforms = [re.sub(r"<[^>]+>", "", x).strip() for x in re.split(r",|\s{2,}", pm.group(1)) if re.sub(r"<[^>]+>", "", x).strip()][:10]
        value = {"external_id": qt.upper(), "name": title[:400], "description": desc,
                 "tactics": tactics[:10], "platforms": platforms,
                 "url": result.url, "page_excerpt": re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", _html.unescape(text)))[:3000],
                 "classification": "mitre_attack_knowledge", "source": "MITRE ATT&CK", "untrusted_content": False}
        ent = _pseudo("attack_object", qt.upper())
        obs = [self._obs(result, q, ent, "knowledge_object", value,
                         observation_type="knowledge_lookup", verdict="mitre_attack_site",
                         confidence="high", provider_fields={"source_kind": "knowledge", "source": "mitre_attack",
                                                              "external_id": qt.upper(), "url": result.url})]
        return obs

    def _parse_loldrivers_csv(self, result, q, qt):
        import csv as _csv
        import io as _io
        reader = _csv.DictReader(_io.StringIO(result.text or ""))
        rows = list(reader)
        obs = []
        try:
            limit = int((q.get("options") or {}).get("limit") or 15)
        except (TypeError, ValueError):
            limit = 15
        limit = max(1, min(limit, 50))
        for r in rows:
            hay = " ".join(str(v or "") for v in r.values())
            if not self._match_text(hay, qt):
                continue
            ident = str(r.get("Id") or "").strip()
            name = str(r.get("Description") or r.get("Driver Description") or ident)[:300]
            value = {
                "id": ident, "description": str(r.get("Description") or "")[:600],
                "driver_description": str(r.get("Driver Description") or "")[:900],
                "category": r.get("Category"), "privileges": r.get("Privileges"),
                "mitre_id": r.get("MitreID"), "author": r.get("Author"), "created": r.get("Created"),
                "operating_system": r.get("OperatingSystem"), "resources": (r.get("Resources") or "")[:400],
                "commands": str(r.get("Command") or "")[:600],
                "hashes": {k: r.get(k) for k in ("KnownVulnerableSamples_MD5", "KnownVulnerableSamples_SHA1",
                                                 "KnownVulnerableSamples_SHA256") if r.get(k)},
                "url": f"https://www.loldrivers.io/drivers/{ident}/",
                "classification": "vulnerable_driver_profile", "source": "LOLDrivers", "untrusted_content": True,
            }
            obs.append(self._obs(result, q, _pseudo("driver", ident or name), "loldriver", value,
                                 observation_type="knowledge_lookup", verdict="loldrivers_csv_entry",
                                 confidence="medium", first_seen=r.get("Created"),
                                 provider_fields={"source_kind": "knowledge", "source": "loldrivers"}))
            if len(obs) >= limit:
                break
        return obs, len(rows)

    def _parse_raw_rule(self, result, q, src, qt):
        """Parse a fetched raw rule/binary markdown file."""
        meta = q.get("options") or {}
        url = result.url
        path = str(meta.get("path") or "")
        text = result.text or ""
        obs = []
        if src == "gtfobins":
            name = path.rsplit("/", 1)[-1] if path else str(meta.get("query") or "")
            sections = {}
            body = text
            lines_txt = text.splitlines()
            if lines_txt and lines_txt[0].strip() == "---":
                end_idx = next((i for i in range(1, len(lines_txt)) if lines_txt[i].strip() == "---"), None)
                fm_body = "\n".join(lines_txt[1:end_idx]) if end_idx else text
                if end_idx:
                    body = "\n".join(lines_txt[end_idx + 1:])
                else:
                    body = ""
                try:
                    import yaml
                    parsed_fm = yaml.safe_load(fm_body)
                    if isinstance(parsed_fm, dict):
                        if parsed_fm.get("comment"):
                            sections["comment"] = str(parsed_fm["comment"])[:800]
                        funcs = parsed_fm.get("functions")
                        if isinstance(funcs, dict):
                            for fname, entries in list(funcs.items())[:20]:
                                try:
                                    sections[str(fname)] = yaml.safe_dump(entries, default_flow_style=False)[:1200]
                                except Exception:
                                    sections[str(fname)] = str(entries)[:1200]
                except Exception:
                    pass
            cur = "description"
            buf = []
            for line in body.splitlines():
                if line.strip().startswith("##"):
                    if buf:
                        sections[cur] = "\n".join(buf).strip()[:1500]
                    cur = line.strip().lstrip("#").strip().lower()
                    buf = []
                else:
                    buf.append(line)
            if buf:
                sections.setdefault(cur, "\n".join(buf).strip()[:1500])
            functions = [k for k in sections.keys() if k not in ("description", "comment")]
            value = {"name": name, "functions": functions[:20], "sections": sections,
                     "url": f"https://gtfobins.github.io/gtfobins/{name}/", "raw_url": url,
                     "classification": "gtfobins_entry", "source": "GTFOBins", "untrusted_content": True}
            obs.append(self._obs(result, q, _pseudo("gtfobin", name), "gtfobin", value,
                                 observation_type="knowledge_lookup", verdict="gtfobins_entry", confidence="medium",
                                 provider_fields={"source_kind": "knowledge", "source": "gtfobins"}))
            return obs
        # YAML/TOML/rule text parsing (bounded; tolerate formats)
        title = None
        rule_id = None
        desc = None
        tags = []
        try:
            import yaml  # PyYAML already available in the environment
            parsed = yaml.safe_load(text[:500_000])
            if isinstance(parsed, dict):
                title = parsed.get("title") or parsed.get("name")
                rule_id = parsed.get("id") or parsed.get("rule_id") or parsed.get("name")
                desc = parsed.get("description")
                tags = parsed.get("tags") if isinstance(parsed.get("tags"), list) else []
        except Exception:
            pass
        if not title:
            m = re.search(r"(?im)^\s*(?:title|name)\s*[:=]\s*[\"']?([^\n\"']{2,200})", text)
            title = m.group(1).strip() if m else (path.rsplit("/", 1)[-1] if path else str(meta.get("query") or src))
        if not rule_id:
            m = re.search(r"(?im)^\s*(?:id|rule_id)\s*[:=]\s*[\"']?([A-Za-z0-9_.-]{1,100})", text)
            rule_id = m.group(1) if m else (path or title)
        if not desc:
            m = re.search(r"(?im)^\s*description\s*[:=]\s*[\"']?([^\n\"']{2,600})", text)
            desc = m.group(1).strip() if m else ""
        rule_names = re.findall(r"(?m)^\s*(?:rule|title)\s+[\"']?([A-Za-z0-9_. -]{2,100})", text) if not title else []
        value = {"title": str(title)[:300], "id": str(rule_id)[:160], "description": str(desc or "")[:800],
                 "tags": tags[:20], "format": "toml" if path.endswith(".toml") else "yaml/rule",
                 "raw_url": url, "path": path, "content_excerpt": text[:1200],
                 "classification": "detection_rule", "source": src, "untrusted_content": True}
        if rule_names:
            value["rule_names"] = rule_names[:20]
        ent = _pseudo("detection_rule", str(rule_id or path or title))
        obs.append(self._obs(result, q, ent, "detection_rule", value,
                             observation_type="knowledge_lookup", verdict="detection_rule_file",
                             confidence="medium", provider_fields={"source_kind": "knowledge", "source": src,
                                                                  "path": path}))
        return obs

    def parse_response(self, result, query):
        if not result.ok:
            return self._error_result(result, query)
        opts = query.get("options") or {}
        src = opts.get("source") or "mitre_attack"
        qt = str(opts.get("query") or "")
        meta = self._meta(result, query, source=src, query_text=qt, bytes_read=result.bytes_read)
        if result.truncated:
            return self._error_result(result, query)
        try:
            if result.json_data is None and result.text:
                stripped = (result.text or "").lstrip()
                if stripped.startswith("{") or stripped.startswith("["):
                    try:
                        result.json_data = json.loads(result.text)
                    except Exception:
                        pass
            if src == "mitre_attack" and isinstance(result.json_data, dict) and "objects" in result.json_data:
                pass
            elif src == "mitre_attack":
                obs = self._parse_attack_page(result, query, qt)
                meta["returned"] = len(obs)
                return self._make_result(query, observations=obs, status="ok", provider_meta=meta)
            if src == "loldrivers" and result.text and not str(result.text).lstrip().startswith(("{", "[")):
                obs, total = self._parse_loldrivers_csv(result, query, qt)
                meta.update({"source": src, "total_entries": total, "matched": total, "returned": len(obs)})
                return self._make_result(query, observations=obs, status="ok", provider_meta=meta)
            if src in ("sigmahq", "yara_rules", "elastic_detection_rules", "splunk_security_content"):
                if isinstance(result.json_data, dict) and isinstance(result.json_data.get("tree"), list):
                    rows, matched = self._tree_lookup(result, query, query, src, meta)
                    obs = []
                    for row in rows[:25]:
                        ent = _pseudo("detection_rule", row["path"])
                        value = {**row, "classification": "rule_repository_file", "untrusted_content": True}
                        obs.append(self._obs(result, query, ent, "rule_file", value,
                                             observation_type="knowledge_lookup", verdict="rule_repository_tree",
                                             confidence="medium",
                                             provider_fields={"source_kind": "knowledge", "source": src}))
                        if len(obs) >= 25:
                            break
                    meta.update({"matched": matched, "returned": len(obs),
                                 "note": "repository tree metadata; provide options.path to fetch a specific rule file"})
                    return self._make_result(query, observations=obs, status="ok", provider_meta=meta)
                obs = self._parse_raw_rule(result, query, src, qt)
                meta["returned"] = len(obs)
                return self._make_result(query, observations=obs, status="ok", provider_meta=meta)
            if src == "gtfobins":
                if isinstance(result.json_data, dict) and isinstance(result.json_data.get("tree"), list):
                    obs = []
                    # direct tree filter for gtfobins
                    entries = result.json_data.get("tree") or []
                    for item in entries:
                        if not isinstance(item, dict) or item.get("type") != "blob":
                            continue
                        p = str(item.get("path") or "")
                        if not p.startswith("_gtfobins/"):
                            continue
                        name = p.split("/", 1)[1]
                        if "/" in name or not self._match_text(name, qt):
                            continue
                        ent = _pseudo("gtfobin", name)
                        obs.append(self._obs(result, query, ent, "gtfobin",
                                             {"name": name, "path": p,
                                              "raw_url": _raw_url("GTFOBins/GTFOBins.github.io", "master", p),
                                              "url": f"https://gtfobins.github.io/gtfobins/{name}/",
                                              "classification": "gtfobins_entry", "source": "GTFOBins"},
                                             observation_type="knowledge_lookup", verdict="gtfobins_tree",
                                             confidence="medium",
                                             provider_fields={"source_kind": "knowledge", "source": "gtfobins"}))
                        if len(obs) >= 25:
                            break
                    meta["returned"] = len(obs)
                    return self._make_result(query, observations=obs, status="ok", provider_meta=meta)
                obs = self._parse_raw_rule(result, query, "gtfobins", qt)
                meta["returned"] = len(obs)
                return self._make_result(query, observations=obs, status="ok", provider_meta=meta)
            obs = self._match_objects(result, query, query, src, meta)
            meta["returned"] = len(obs)
            status = "ok"
            if len(obs) >= 100:
                obs = obs[:100]
                meta["output_capped"] = True
                status = "partial"
            return self._make_result(query, observations=obs, status=status, provider_meta=meta)
        except AdapterError:
            raise
        except Exception as exc:
            err = make_error(self.provider_id, "parse_error", self.redactor.truncate_error(f"{type(exc).__name__}: {exc}"),
                             retryable=False, status_code=result.status, query_id=query.get("query_id"),
                             details={"source": src})
            return self._make_result(query, status="error", provider_meta=meta, error=err)
