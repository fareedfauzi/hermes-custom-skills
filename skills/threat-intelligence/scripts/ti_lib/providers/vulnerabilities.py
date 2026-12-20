"""Phase 3B vulnerability / supply-chain / phishing public source adapters.

All operations are passive read-only public lookups. No vulnerability scanning,
exploitation, package installation, submission or write operations are performed.
"""
from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

from ..schemas import normalize_entity
from .base import AdapterError, ProviderAdapter


def _clip(value, limit=800):
    if not isinstance(value, str):
        return value
    return value[:limit]


def _pseudo(kind: str, value: str) -> dict:
    val = str(value).strip()
    return {"schema_version": "hermes-ti/1.0", "type": kind, "value": val, "canonical": val,
            "valid": bool(val), "reason": "" if val else "empty"}


def _iso_date(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


def _parse_dt(value):
    if not value:
        return None
    try:
        s = str(value).replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _temporal_to_range(temporal: dict | None, end_key="end"):
    if not isinstance(temporal, dict):
        return None, None
    if temporal.get("start") or temporal.get("end"):
        return temporal.get("start"), temporal.get("end")
    days = temporal.get("days")
    year = temporal.get("year")
    now = datetime.now(timezone.utc)
    if days:
        try:
            return (now - timedelta(days=int(days))).strftime("%Y-%m-%d"), now.strftime("%Y-%m-%d")
        except Exception:
            return None, None
    if year:
        try:
            y = int(year)
            return f"{y}-01-01", f"{y}-12-31"
        except Exception:
            return None, None
    return None, None


class BoundedAdapter(ProviderAdapter):
    max_observations = 300

    def _finish(self, query, observations, meta, *, cap=None, status="ok", error=None):
        cap = cap or self.max_observations
        obs = [o for o in observations if o]
        extra = {}
        if len(obs) > cap:
            obs = obs[:cap]
            extra = {"output_capped": True, "output_cap": cap}
            if status == "ok":
                status = "partial"
        meta = dict(meta or {})
        meta.update(extra)
        return self._make_result(query, observations=obs, status=status, provider_meta=meta, error=error)


# ---------------------------------------------------------------------------
# CISA KEV
# ---------------------------------------------------------------------------
class CisaKevAdapter(BoundedAdapter):
    """CISA Known Exploited Vulnerabilities catalog (CSV feed; read-only)."""
    max_observations = 400
    min_interval = 0.2
    OPERATIONS = {
        "catalog": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                    "query_types": ["cve"], "priority": 10,
                    "capabilities": ["vulnerability_intel", "exploit_intel", "vendor_advisory_intel"],
                    "description": "CISA KEV catalog; filter by CVE, vendor, product, keyword, ransomware use, dateAdded"},
    }

    def build_request(self, operation, entity=None, options=None):
        if operation != "catalog":
            raise AdapterError(f"cisa_kev: unknown operation {operation}")
        opts = dict(options or {})
        if entity and entity.get("type") == "cve":
            opts.setdefault("cve", entity.get("canonical"))
        elif entity and entity.get("valid") and entity.get("type") != "query":
            opts.setdefault("keyword", entity.get("canonical"))
        q = self.make_provider_query(operation, entity, opts)
        q["_effective"] = opts
        return self._request_kwargs("GET", self._url("/sites/default/files/csv/known_exploited_vulnerabilities.csv"),
                                    q, headers={"Accept": "text/csv"}, timeout=45)

    def parse_response(self, result, query):
        if not result.ok or result.truncated:
            return self._error_result(result, query) if not result.ok else self._error_result(result, query)
        opts = query.get("_effective") or query.get("options") or {}
        text = result.text or ""
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
        meta = self._meta(result, query, catalog_rows=len(rows))
        cve_f = str(opts.get("cve") or "").strip().upper()
        vendor_f = str(opts.get("vendor") or "").strip().lower()
        product_f = str(opts.get("product") or "").strip().lower()
        kw_f = str(opts.get("keyword") or opts.get("query") or opts.get("q") or "").strip().lower()
        rw_f = opts.get("ransomware")
        if isinstance(rw_f, str):
            rw_f = rw_f.lower() in ("1", "true", "yes", "known")
        start = str(opts.get("date_added_start") or "").strip()
        end = str(opts.get("date_added_end") or "").strip()
        if not start and not end:
            start, end = _temporal_to_range(opts.get("constraints", {}).get("temporal") if isinstance(opts.get("constraints"), dict) else None)
        try:
            limit = int(opts.get("limit") or self.max_observations)
        except (TypeError, ValueError):
            limit = self.max_observations
        limit = max(1, min(limit, 2000))
        matched = 0
        obs = []
        for row in rows:
            cve = (row.get("cveID") or "").strip()
            vendor = (row.get("vendorProject") or "").strip()
            product = (row.get("product") or "").strip()
            if cve_f and cve.upper() != cve_f:
                continue
            if vendor_f and vendor_f not in vendor.lower():
                continue
            if product_f and product_f not in product.lower():
                continue
            if rw_f is not None:
                is_rw = str(row.get("knownRansomwareCampaignUse") or "").strip().lower() in ("known", "true", "yes")
                if is_rw != bool(rw_f):
                    continue
            if start and str(row.get("dateAdded") or "") < start:
                continue
            if end and str(row.get("dateAdded") or "") > end:
                continue
            hay = " ".join([cve, vendor, product, row.get("vulnerabilityName") or "", row.get("shortDescription") or ""]).lower()
            if kw_f and kw_f not in hay:
                continue
            matched += 1
            if len(obs) >= limit:
                continue
            value = {
                "cveID": cve, "vendorProject": vendor, "product": product,
                "vulnerabilityName": _clip(row.get("vulnerabilityName"), 300),
                "dateAdded": row.get("dateAdded"), "dueDate": row.get("dueDate"),
                "knownRansomwareCampaignUse": row.get("knownRansomwareCampaignUse"),
                "shortDescription": _clip(row.get("shortDescription"), 900),
                "requiredAction": _clip(row.get("requiredAction"), 500),
                "notes": _clip(row.get("notes"), 500),
                "cwes": row.get("cwes"),
                "classification": "confirmed_exploitation",
                "source": "CISA KEV",
            }
            obs.append(self._obs(result, query, _pseudo("cve", cve), "known_exploited_vulnerability", value,
                                 observation_type="confirmed_exploitation", verdict="known_exploited_in_wild",
                                 confidence="high", first_seen=row.get("dateAdded"), last_seen=row.get("dateAdded"),
                                 provider_fields={"source": "CISA KEV", "catalog": "known_exploited_vulnerabilities",
                                                  "knownRansomwareCampaignUse": row.get("knownRansomwareCampaignUse")}))
        meta.update({"provider_total": len(rows), "matched_count": matched, "returned": len(obs),
                     "filters": {k: v for k, v in opts.items() if k in ("cve", "vendor", "product", "ransomware",
                                                                          "keyword", "query", "date_added_start", "date_added_end")}})
        return self._finish(query, obs, meta, cap=limit)


# ---------------------------------------------------------------------------
# NVD
# ---------------------------------------------------------------------------
class NvdAdapter(BoundedAdapter):
    """NIST NVD CVE API 2.0 (keyless; optional NVD_API_KEY for higher rate limits)."""
    min_interval = 6.1  # keyless NVD guidance: 5 requests / 30s
    max_observations = 200
    OPERATIONS = {
        "cve_lookup": {"method": "GET", "entity_types": ["cve"], "query": True, "auto": True,
                       "priority": 10, "capabilities": ["vulnerability_intel", "exploit_intel", "vendor_advisory_intel"],
                       "description": "Lookup one CVE by identifier"},
        "cve_search": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                       "priority": 20, "capabilities": ["vulnerability_intel", "exploit_intel", "vendor_advisory_intel",
                                                        "cloud_security_intel", "identity_security_intel", "ics_ot_intel",
                                                        "mobile_security_intel"],
                       "description": "Search CVEs with keyword/severity/CWE/date filters and pagination"},
    }

    def build_request(self, operation, entity=None, options=None):
        opts = dict(options or {})
        if entity and entity.get("type") == "cve":
            opts.setdefault("cveId", entity.get("canonical"))
        q = self.make_provider_query(operation, entity, opts)
        params = {}
        if operation == "cve_lookup":
            cve = opts.get("cveId") or opts.get("cve") or opts.get("query")
            if not cve or not re.match(r"^CVE-\d{4}-\d{4,}$", str(cve), re.I):
                raise AdapterError("nvd: cve_lookup requires CVE-YYYY-NNNN")
            params["cveId"] = str(cve).upper()
        elif operation == "cve_search":
            if opts.get("cveId"):
                params["cveId"] = str(opts["cveId"]).upper()
            for src, dst in (("keyword", "keywordSearch"), ("keywordSearch", "keywordSearch"),
                             ("severity", "cvssV3Severity"), ("cvssV3Severity", "cvssV3Severity"),
                             ("cweId", "cweId"), ("cpeName", "cpeName"), ("virtualMatchString", "virtualMatchString")):
                if opts.get(src) not in (None, ""):
                    params[dst] = opts[src]
            qt = opts.get("query") or opts.get("q")
            if qt and "keywordSearch" not in params:
                params["keywordSearch"] = str(qt)
            for k in ("pubStartDate", "pubEndDate", "lastModStartDate", "lastModEndDate", "sourceIdentifier",
                      "vulnStatus", "hasKev", "hasCertAlerts", "hasCertNotes", "hasOval", "isVulnerable",
                      "noRejected"):
                if opts.get(k) not in (None, ""):
                    params[k] = opts[k]
            constraints = opts.get("constraints") if isinstance(opts.get("constraints"), dict) else {}
            start, end = _temporal_to_range(constraints.get("temporal"))
            if (start or end) and "pubStartDate" not in params and "lastModStartDate" not in params:
                try:
                    sd = _parse_dt(start or "1999-01-01")
                    ed = _parse_dt(end + "T23:59:59.999" if end and len(str(end)) == 10 else (end or datetime.now(timezone.utc)))
                    if sd:
                        params["pubStartDate"] = _iso_date(sd) + "Z"
                    if ed:
                        params["pubEndDate"] = _iso_date(ed) + "Z"
                except Exception:
                    pass
            try:
                rpp = int(opts.get("resultsPerPage") or opts.get("limit") or 50)
            except (TypeError, ValueError):
                rpp = 50
            params["resultsPerPage"] = max(1, min(rpp, 2000))
            params["startIndex"] = max(0, int(opts.get("startIndex") or opts.get("offset") or 0))
            if not any(k in params for k in ("cveId", "keywordSearch", "cvssV3Severity", "cweId", "cpeName",
                                             "pubStartDate", "lastModStartDate", "virtualMatchString")):
                # Unfiltered full-feed query can be very large; still permitted but explicit.
                params["resultsPerPage"] = min(params["resultsPerPage"], 100)
        else:
            raise AdapterError(f"nvd: unknown operation {operation}")
        nvd_key = self.env.get("NVD_API_KEY")
        headers = {"apiKey": nvd_key} if nvd_key else None
        return self._request_kwargs("GET", self._url("/rest/json/cves/2.0"), q, params=params,
                                    headers=headers, timeout=45)

    def next_page(self, result_json, query, result=None):
        if not isinstance(result_json, dict):
            return None
        try:
            total = int(result_json.get("totalResults") or 0)
            start = int(result_json.get("startIndex") or 0)
            per = int(result_json.get("resultsPerPage") or 0)
        except (TypeError, ValueError):
            return None
        if per and start + per < total:
            return {"startIndex": start + per}
        return None

    def parse_response(self, result, query):
        if not result.ok or result.json_data is None:
            return self._error_result(result, query)
        data = result.json_data if isinstance(result.json_data, dict) else {}
        rows = data.get("vulnerabilities") if isinstance(data.get("vulnerabilities"), list) else []
        obs = []
        for item in rows:
            cve = item.get("cve") if isinstance(item, dict) else None
            if not isinstance(cve, dict):
                continue
            cid = str(cve.get("id") or "").upper()
            desc = ""
            for d in cve.get("descriptions") or []:
                if isinstance(d, dict) and str(d.get("lang", "")).lower().startswith("en"):
                    desc = _clip(d.get("value"), 1600)
                    break
            metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
            scores = []
            for mtype in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                for m in metrics.get(mtype) or []:
                    if isinstance(m, dict):
                        cd = m.get("cvssData") or {}
                        scores.append({"source": m.get("source"), "type": m.get("type"), "version": cd.get("version"),
                                       "baseScore": cd.get("baseScore"), "baseSeverity": cd.get("baseSeverity"),
                                       "vectorString": cd.get("vectorString")})
            weaknesses = []
            for w in cve.get("weaknesses") or []:
                if isinstance(w, dict):
                    for d in w.get("description") or []:
                        if isinstance(d, dict) and d.get("value"):
                            weaknesses.append(d["value"])
            refs = []
            for r in cve.get("references") or []:
                if isinstance(r, dict) and r.get("url"):
                    refs.append({"url": _clip(r.get("url"), 350), "source": r.get("source"),
                                 "tags": (r.get("tags") or [])[:8]})
            value = {"id": cid, "sourceIdentifier": cve.get("sourceIdentifier"), "published": cve.get("published"),
                     "lastModified": cve.get("lastModified"), "vulnStatus": cve.get("vulnStatus"),
                     "description": desc, "cvss": scores[:8], "cwes": sorted(set(weaknesses))[:15],
                     "references": refs[:10], "classification": "authoritative_vulnerability_advisory",
                     "source": "NVD"}
            obs.append(self._obs(result, query, _pseudo("cve", cid), "vulnerability", value,
                                 observation_type="vulnerability_advisory", verdict="nvd_record", confidence="high",
                                 first_seen=cve.get("published"), last_seen=cve.get("lastModified"),
                                 provider_fields={"source": "NVD", "vulnStatus": cve.get("vulnStatus")}))
        meta = self._meta(result, query, total_results=data.get("totalResults"), results_per_page=data.get("resultsPerPage"),
                          start_index=data.get("startIndex"), provider_timestamp=data.get("timestamp"))
        return self._finish(query, obs, meta)


# ---------------------------------------------------------------------------
# OSV / OpenSSF malicious packages
# ---------------------------------------------------------------------------
class OsvBaseAdapter(BoundedAdapter):
    """Shared OSV API query/parsing (used by OSV and OpenSSF Malicious Packages)."""
    min_interval = 0.2
    base_path = "/v1"

    def _build_query(self, operation, entity, options):
        opts = dict(options or {})
        q = self.make_provider_query(operation, entity, opts)
        if operation == "query_package":
            package = opts.get("package") or opts.get("name")
            ecosystem = opts.get("ecosystem")
            version = opts.get("version")
            if isinstance(package, str) and "/" in package and not ecosystem:
                # e.g. "npm:lodash" or "npm/lodash"
                parts = re.split(r"[:/]", package, 1)
                ecosystem, package = parts[0], parts[1]
            if not package and isinstance(opts.get("query"), str) and "/" in opts["query"]:
                parts = re.split(r"[:/]", opts["query"], 1)
                ecosystem, package = parts[0], parts[1]
            if not ecosystem or not package:
                raise AdapterError(f"{self.provider_id}: query_package requires ecosystem and package")
            body = {"package": {"name": str(package), "ecosystem": str(ecosystem)}}
            if version:
                body["version"] = str(version)
            elif opts.get("commit"):
                body["commit"] = str(opts["commit"])
            else:
                raise AdapterError(f"{self.provider_id}: query_package requires version or commit")
            return self._request_kwargs("POST", self._url(self.base_path + "/query"), q, json_body=body)
        if operation == "query_batch":
            pkgs = opts.get("packages")
            if not isinstance(pkgs, list) or not pkgs:
                raise AdapterError(f"{self.provider_id}: query_batch requires packages[]")
            queries = []
            for p in pkgs[:100]:
                if not isinstance(p, dict):
                    continue
                if p.get("package") and p.get("ecosystem"):
                    entry = {"package": {"name": p["package"], "ecosystem": p["ecosystem"]}}
                elif p.get("name") and p.get("ecosystem"):
                    entry = {"package": {"name": p["name"], "ecosystem": p["ecosystem"]}}
                else:
                    continue
                if p.get("version"):
                    entry["version"] = p["version"]
                elif p.get("commit"):
                    entry["commit"] = p["commit"]
                else:
                    continue
                queries.append(entry)
            if not queries:
                raise AdapterError(f"{self.provider_id}: query_batch has no valid package queries")
            return self._request_kwargs("POST", self._url(self.base_path + "/querybatch"), q, json_body={"queries": queries})
        if operation == "vuln_lookup":
            vid = opts.get("id") or opts.get("vuln_id") or (entity.get("canonical") if isinstance(entity, dict) else None) or opts.get("query")
            if not isinstance(vid, str) or not re.match(r"^[A-Za-z0-9][A-Za-z0-9._\-]{2,80}$", vid.strip()):
                raise AdapterError(f"{self.provider_id}: vuln_lookup requires OSV/GHSA/MAL/CVE identifier")
            return self._request_kwargs("GET", self._url(self.base_path + "/vulns/" + vid.strip()), q)
        raise AdapterError(f"{self.provider_id}: unknown operation {operation}")

    def _parse_vuln(self, result, query, v, *, require_mal=False):
        if not isinstance(v, dict):
            return None
        vid = str(v.get("id") or "").strip()
        if not vid:
            return None
        is_mal = vid.upper().startswith("MAL-") or "malicious" in str(v.get("summary", "")).lower()
        if require_mal and not is_mal:
            return None
        affected = []
        for a in v.get("affected") or []:
            if not isinstance(a, dict):
                continue
            pkg = a.get("package") or {}
            affected.append({"ecosystem": pkg.get("ecosystem"), "name": pkg.get("name"),
                             "ranges": (a.get("ranges") or [])[:6], "versions": (a.get("versions") or [])[:30]})
        value = {"id": vid, "aliases": (v.get("aliases") or [])[:20], "summary": _clip(v.get("summary"), 400),
                 "details": _clip(v.get("details"), 1600), "published": v.get("published"),
                 "modified": v.get("modified"), "withdrawn": v.get("withdrawn"),
                 "severity": v.get("severity"), "database_specific": v.get("database_specific"),
                 "affected": affected[:25], "references": (v.get("references") or [])[:15],
                 "classification": "malicious_package_advisory" if is_mal else "vulnerability_advisory",
                 "source": self.provider_id.upper()}
        return self._obs(result, query, _pseudo("vulnerability", vid), "vulnerability",
                         value, observation_type="malicious_package_advisory" if is_mal else "vulnerability_advisory",
                         verdict="malicious_package" if is_mal else "osv_advisory",
                         confidence="high", first_seen=v.get("published"), last_seen=v.get("modified"),
                         provider_fields={"source": self.provider_id, "ecosystem": [x["ecosystem"] for x in affected[:5]],
                                          "malicious": is_mal})

    def parse_response(self, result, query):
        if not result.ok or result.json_data is None:
            return self._error_result(result, query)
        op = self._operation(query)
        require_mal = bool(getattr(self, "REQUIRE_MAL", False))
        obs = []
        meta = self._meta(result, query)
        if op in ("query_package", "vuln_lookup"):
            vulns = result.json_data.get("vulns") if isinstance(result.json_data, dict) and "vulns" in result.json_data else [result.json_data]
            vulns = vulns or []
            for v in vulns:
                o = self._parse_vuln(result, query, v, require_mal=require_mal)
                if o:
                    obs.append(o)
            meta["provider_count"] = len(vulns)
            if require_mal:
                meta["malicious_matches"] = len(obs)
                if not obs:
                    meta["no_malicious_matches"] = True
        elif op == "query_batch":
            results = result.json_data.get("results") if isinstance(result.json_data, dict) else []
            for entry in results or []:
                if not isinstance(entry, dict):
                    continue
                for v in entry.get("vulns") or []:
                    o = self._parse_vuln(result, query, v, require_mal=require_mal)
                    if o:
                        obs.append(o)
            meta["batch_results"] = len(results or [])
        else:
            raise AdapterError(f"{self.provider_id}: unhandled operation {op}")
        return self._finish(query, obs, meta)


class OsvAdapter(OsvBaseAdapter):
    """OSV.dev open source vulnerability database adapter."""
    OPERATIONS = {
        "query_package": {"method": "POST", "entity_types": [], "query": True, "auto": True, "default_query": True,
                          "priority": 10, "capabilities": ["vulnerability_intel", "supply_chain_intel",
                                                            "malicious_package_intel", "repository_search"],
                          "description": "Query vulnerabilities/malicious packages for package+ecosystem+version"},
        "query_batch": {"method": "POST", "entity_types": [], "query": True, "auto": False,
                        "priority": 20, "capabilities": ["vulnerability_intel", "supply_chain_intel", "malicious_package_intel"],
                        "description": "Batch OSV package queries (up to 100)"},
        "vuln_lookup": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                        "priority": 30, "capabilities": ["vulnerability_intel", "supply_chain_intel", "malicious_package_intel"],
                        "description": "Fetch OSV/GHSA/MAL/CVE advisory by identifier"},
    }
    REQUIRE_MAL = False

    def build_request(self, operation, entity=None, options=None):
        return self._build_query(operation, entity, options)


class OpenssfMaliciousAdapter(OsvBaseAdapter):
    """OpenSSF Malicious Packages feed (queried via OSV MAL- advisories)."""
    REQUIRE_MAL = True
    OPERATIONS = {
        "query_package": {"method": "POST", "entity_types": [], "query": True, "auto": True, "default_query": True,
                          "priority": 10, "capabilities": ["malicious_package_intel", "supply_chain_intel",
                                                            "vulnerability_intel"],
                          "description": "Check package+ecosystem+version against OpenSSF MAL advisories via OSV"},
        "query_batch": {"method": "POST", "entity_types": [], "query": True, "auto": False,
                        "priority": 20, "capabilities": ["malicious_package_intel", "supply_chain_intel"],
                        "description": "Batch malicious-package queries (up to 100)"},
        "vuln_lookup": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                        "priority": 30, "capabilities": ["malicious_package_intel", "supply_chain_intel"],
                        "description": "Fetch a MAL- advisory by ID"},
    }

    def build_request(self, operation, entity=None, options=None):
        return self._build_query(operation, entity, options)


# ---------------------------------------------------------------------------
# GitHub Security Advisories
# ---------------------------------------------------------------------------
class GhsaAdapter(BoundedAdapter):
    """GitHub Security Advisories public REST API (keyless; no invalid token used)."""
    min_interval = 1.0
    OPERATIONS = {
        "list_advisories": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                            "query_types": ["cve"], "priority": 10,
                            "capabilities": ["vulnerability_intel", "supply_chain_intel", "malicious_package_intel",
                                             "repository_search"],
                            "description": "List/filter GitHub security advisories (ecosystem, severity, CVE, dates)"},
        "advisory_detail": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                            "priority": 20, "capabilities": ["vulnerability_intel", "supply_chain_intel",
                                                             "malicious_package_intel"],
                            "description": "Fetch one GHSA advisory by GHSA id"},
    }

    def build_request(self, operation, entity=None, options=None):
        opts = dict(options or {})
        if entity and entity.get("type") == "cve":
            opts.setdefault("cve_id", entity.get("canonical"))
        q = self.make_provider_query(operation, entity, opts)
        params = {}
        if operation == "advisory_detail":
            gid = opts.get("ghsa_id") or opts.get("id") or opts.get("query")
            if not isinstance(gid, str) or not re.match(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$", gid.strip(), re.I):
                raise AdapterError("ghsa: advisory_detail requires GHSA-xxxx-xxxx-xxxx")
            return self._request_kwargs("GET", self._url("/advisories/" + gid.strip()), q,
                                        headers={"Accept": "application/vnd.github+json"})
        if operation != "list_advisories":
            raise AdapterError(f"ghsa: unknown operation {operation}")
        if opts.get("cve_id") or opts.get("cve"):
            params["cve_id"] = str(opts.get("cve_id") or opts.get("cve")).upper()
        for k in ("affect", "ecosystem", "severity", "cwes", "is_withdrawn", "published", "updated",
                  "before", "after", "direction", "sort", "type", "cve_id"):
            if opts.get(k) not in (None, ""):
                params[k] = opts[k]
        keywords = opts.get("keywords") or opts.get("query") or opts.get("q")
        if keywords and not params.get("cve_id"):
            params["affect"] = str(keywords)
        constraints = opts.get("constraints") if isinstance(opts.get("constraints"), dict) else {}
        start, end = _temporal_to_range(constraints.get("temporal"))
        if start:
            params.setdefault("published", ">=" + str(start))
        if end and "published" not in params:
            params.setdefault("published", "<=" + str(end))
        try:
            per = int(opts.get("per_page") or opts.get("limit") or 30)
        except (TypeError, ValueError):
            per = 30
        params["per_page"] = max(1, min(per, 100))
        if opts.get("page"):
            params["page"] = max(1, int(opts["page"]))
        elif params.get("after"):
            pass
        return self._request_kwargs("GET", self._url("/advisories"), q, params=params,
                                    headers={"Accept": "application/vnd.github+json"})

    def next_page(self, result_json, query, result=None):
        if result is None:
            return None
        link = ""
        for k, v in (result.headers or {}).items():
            if k.lower() == "link":
                link = v
                break
        if not link:
            return None
        m = re.search(r'<([^>]+)>;\s*rel="next"', link)
        if not m:
            return None
        try:
            qs = parse_qs(urlsplit(m.group(1)).query)
            if qs.get("page"):
                return {"page": int(qs["page"][0])}
            if qs.get("after"):
                return {"after": qs["after"][0]}
        except Exception:
            return None
        return None

    def parse_response(self, result, query):
        if not result.ok or result.json_data is None:
            return self._error_result(result, query)
        obs = []
        rows = result.json_data if isinstance(result.json_data, list) else [result.json_data]
        for item in rows:
            if not isinstance(item, dict):
                continue
            gid = str(item.get("ghsa_id") or "").strip()
            cve = str(item.get("cve_id") or "").strip()
            if not gid and not cve:
                continue
            vulns = []
            for v in item.get("vulnerabilities") or []:
                if isinstance(v, dict):
                    pkg = v.get("package") or {}
                    vulns.append({"ecosystem": pkg.get("ecosystem"), "name": pkg.get("name"),
                                  "vulnerable_range": v.get("vulnerable_version_range"),
                                  "patched_versions": v.get("patched_versions"),
                                  "vulnerable_functions": (v.get("vulnerable_functions") or [])[:10]})
            value = {"ghsa_id": gid, "cve_id": cve, "summary": _clip(item.get("summary"), 500),
                     "description": _clip(item.get("description"), 1600), "severity": item.get("severity"),
                     "type": item.get("type"), "html_url": item.get("html_url"),
                     "published_at": item.get("published_at"), "updated_at": item.get("updated_at"),
                     "withdrawn_at": item.get("withdrawn_at"), "vulnerabilities": vulns[:25],
                     "references": (item.get("references") or [])[:15], "cwes": (item.get("cwes") or [])[:10],
                     "cvss": item.get("cvss"), "cvss_severities": item.get("cvss_severities"),
                     "classification": "vulnerability_advisory", "source": "GHSA"}
            ent = normalize_entity(cve) if cve and normalize_entity(cve).get("valid") else _pseudo("advisory", gid)
            obs.append(self._obs(result, query, ent, "security_advisory", value,
                                 observation_type="vulnerability_advisory", verdict="github_advisory",
                                 confidence="high", first_seen=item.get("published_at"),
                                 last_seen=item.get("updated_at"),
                                 provider_fields={"source": "GHSA", "ghsa_id": gid,
                                                  "ecosystems": sorted({v["ecosystem"] for v in vulns if v.get("ecosystem")})}))
        meta = self._meta(result, query)
        return self._finish(query, obs, meta)


# ---------------------------------------------------------------------------
# Microsoft MSRC vendor advisories
# ---------------------------------------------------------------------------
class MsrcAdapter(BoundedAdapter):
    """Microsoft Security Response Center CVRF API (public vendor advisories)."""
    OPERATIONS = {
        "updates": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                    "priority": 10, "capabilities": ["vulnerability_intel", "vendor_advisory_intel", "exploit_intel",
                                                     "cloud_security_intel", "identity_security_intel",
                                                     "mobile_security_intel", "ics_ot_intel"],
                    "description": "List MSRC security update advisories with keyword/severity/date filters"},
        "cvrf_detail": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                        "priority": 20, "capabilities": ["vulnerability_intel", "vendor_advisory_intel", "exploit_intel"],
                        "description": "Fetch one MSRC CVRF advisory document by alias"},
    }

    def build_request(self, operation, entity=None, options=None):
        opts = dict(options or {})
        q = self.make_provider_query(operation, entity, opts)
        if operation == "updates":
            return self._request_kwargs("GET", self._url("/cvrf/v3.0/updates"), q,
                                        headers={"Accept": "application/json"}, timeout=45)
        if operation == "cvrf_detail":
            alias = opts.get("alias") or opts.get("id") or opts.get("query") or (entity.get("canonical") if isinstance(entity, dict) else None)
            if not isinstance(alias, str) or not re.match(r"^[A-Za-z0-9][A-Za-z0-9._\-]{1,40}$", alias.strip()):
                raise AdapterError("msrc: cvrf_detail requires advisory alias (e.g. 2026-Dec)")
            return self._request_kwargs("GET", self._url("/cvrf/v3.0/cvrf/" + alias.strip()), q,
                                        headers={"Accept": "application/json"}, timeout=60)
        raise AdapterError(f"msrc: unknown operation {operation}")

    def parse_response(self, result, query):
        if not result.ok or result.json_data is None:
            return self._error_result(result, query)
        op = self._operation(query)
        opts = query.get("options") or {}
        obs = []
        if op == "updates":
            rows = result.json_data.get("value") if isinstance(result.json_data, dict) else []
            kw = str(opts.get("keyword") or opts.get("query") or opts.get("q") or "").strip().lower()
            sev = str(opts.get("severity") or "").strip().lower()
            alias = str(opts.get("alias") or opts.get("id") or "").strip().lower()
            year = str(opts.get("year") or "").strip()
            constraints = opts.get("constraints") if isinstance(opts.get("constraints"), dict) else {}
            start, end = _temporal_to_range(constraints.get("temporal"))
            for item in rows or []:
                if not isinstance(item, dict):
                    continue
                title = str(item.get("DocumentTitle") or "")
                if kw and kw not in (title + " " + str(item.get("Alias") or "")).lower():
                    continue
                if sev and str(item.get("Severity") or "").lower() != sev:
                    continue
                if alias and str(item.get("Alias") or "").lower() != alias:
                    continue
                rel = str(item.get("InitialReleaseDate") or "")[:10]
                if year and not rel.startswith(year):
                    continue
                if start and rel < start:
                    continue
                if end and rel > end:
                    continue
                value = {"ID": item.get("ID"), "Alias": item.get("Alias"), "DocumentTitle": _clip(title, 400),
                         "Severity": item.get("Severity"), "InitialReleaseDate": item.get("InitialReleaseDate"),
                         "CurrentReleaseDate": item.get("CurrentReleaseDate"), "CvrfUrl": item.get("CvrfUrl"),
                         "classification": "authoritative_vendor_advisory", "source": "MSRC"}
                obs.append(self._obs(result, query, _pseudo("advisory", str(item.get("Alias") or item.get("ID"))),
                                     "vendor_security_update", value, observation_type="vendor_advisory",
                                     verdict="microsoft_advisory", confidence="high",
                                     first_seen=item.get("InitialReleaseDate"), last_seen=item.get("CurrentReleaseDate"),
                                     provider_fields={"source": "MSRC", "alias": item.get("Alias")}))
            meta = self._meta(result, query, provider_count=len(rows or []))
            return self._finish(query, obs, meta)
        if op == "cvrf_detail":
            root = result.json_data if isinstance(result.json_data, dict) else {}
            doc = root.get("Document") if isinstance(root.get("Document"), dict) else {}
            doc_id = doc.get("DocumentID") or root.get("DocumentID") or (opts.get("alias") or opts.get("query"))
            title = doc.get("Title") or root.get("DocumentTitle")
            vulns = root.get("Vulnerability") if isinstance(root.get("Vulnerability"), list) else []
            for v in vulns:
                if not isinstance(v, dict):
                    continue
                cve = v.get("CVE") or v.get("CVEID")
                vid = v.get("ID") or v.get("VulnerabilityID") or cve
                if not cve:
                    for c in v.get("CVE") if isinstance(v.get("CVE"), list) else []:
                        cve = c
                        break
                if isinstance(cve, dict):
                    cve = cve.get("ID")
                notes = []
                for n in v.get("Notes") or []:
                    if isinstance(n, dict):
                        notes.append({"title": n.get("Title"), "type": n.get("Type"),
                                      "value": _clip(n.get("Value"), 800)})
                value = {"id": str(vid), "cve": cve, "title": _clip(v.get("Title"), 500),
                         "notes": notes[:8], "threats": (v.get("Threats") or [])[:8],
                         "cvssScoreSets": (v.get("CVSSScoreSets") or [])[:6],
                         "product_status": (v.get("ProductStatuses") or [])[:10],
                         "classification": "authoritative_vendor_advisory", "source": "MSRC",
                         "document": _clip(str(doc_id), 120), "document_title": _clip(title, 400)}
                ent = normalize_entity(str(cve)) if cve and normalize_entity(str(cve)).get("valid") else _pseudo("advisory", str(vid))
                obs.append(self._obs(result, query, ent, "vendor_vulnerability", value,
                                     observation_type="vendor_advisory", verdict="microsoft_cvrf",
                                     confidence="high", provider_fields={"source": "MSRC",
                                                                          "document_id": doc_id}))
            meta = self._meta(result, query, vulnerability_count=len(vulns))
            return self._finish(query, obs, meta)
        raise AdapterError(f"msrc: unhandled operation {op}")


# ---------------------------------------------------------------------------
# OpenPhish / PhishTank phishing feeds
# ---------------------------------------------------------------------------
class OpenPhishAdapter(BoundedAdapter):
    """OpenPhish public phishing URL feed (passive, keyless)."""
    max_observations = 400
    min_interval = 0.5
    OPERATIONS = {
        "feed": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                 "priority": 10, "capabilities": ["phishing_url_lookup", "financial_crime_intel", "credential_exposure_intel"],
                 "description": "Current public phishing URL feed (bounded lines)"},
    }

    def build_request(self, operation, entity=None, options=None):
        if operation != "feed":
            raise AdapterError(f"openphish: unknown operation {operation}")
        q = self.make_provider_query(operation, entity, dict(options or {}))
        return self._request_kwargs("GET", self._url("/feed.txt"), q, timeout=30)

    def parse_response(self, result, query):
        if not result.ok or result.truncated:
            return self._error_result(result, query)
        lines = [ln.strip() for ln in (result.text or "").splitlines() if ln.strip() and not ln.startswith("#")]
        obs = []
        for url in lines[: self.max_observations + 50]:
            ent = normalize_entity(url)
            if not ent.get("valid") or ent.get("type") != "url":
                continue
            value = {"url": url, "classification": "phishing_feed", "source": "OpenPhish"}
            obs.append(self._obs(result, query, ent, "phishing_url", value,
                                 observation_type="phishing_indicator", verdict="listed_by_openphish",
                                 confidence="medium", provider_fields={"source": "OpenPhish", "feed": "public"}))
        meta = self._meta(result, query, feed_lines=len(lines), provider_total=len(lines))
        return self._finish(query, obs, meta)


class PhishTankAdapter(BoundedAdapter):
    """PhishTank public feed adapter (live feed rate-limited in validation; CSV fixture validated)."""
    max_observations = 400
    min_interval = 2.0
    OPERATIONS = {
        "feed": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                 "priority": 10, "capabilities": ["phishing_url_lookup", "financial_crime_intel",
                                                   "credential_exposure_intel"],
                 "description": "PhishTank online-valid phishing feed (optional PHISHTANK_API_KEY)"},
    }

    def build_request(self, operation, entity=None, options=None):
        if operation != "feed":
            raise AdapterError(f"phishtank: unknown operation {operation}")
        opts = dict(options or {})
        q = self.make_provider_query(operation, entity, opts)
        params = {}
        key = self.env.get("PHISHTANK_API_KEY")
        if key:
            params["app_key"] = key
        return self._request_kwargs("GET", self._url("/data/online-valid.csv"), q, params=params or None, timeout=45)

    def parse_response(self, result, query):
        if not result.ok or result.truncated:
            return self._error_result(result, query)
        reader = csv.DictReader(io.StringIO(result.text or ""))
        obs = []
        total = 0
        for row in reader:
            total += 1
            if len(obs) >= self.max_observations + 50:
                continue
            url = (row.get("url") or "").strip()
            ent = normalize_entity(url)
            if not ent.get("valid") or ent.get("type") != "url":
                continue
            value = {"url": url, "phish_id": row.get("phish_id"), "submission_time": row.get("submission_time"),
                     "verification_time": row.get("verification_time"), "verified": row.get("verified"),
                     "online": row.get("online"), "target": _clip(row.get("target"), 200),
                     "classification": "phishing_feed", "source": "PhishTank"}
            obs.append(self._obs(result, query, ent, "phishing_url", value,
                                 observation_type="phishing_indicator", verdict="listed_by_phishtank",
                                 confidence="medium", first_seen=row.get("submission_time"),
                                 last_seen=row.get("verification_time"),
                                 provider_fields={"source": "PhishTank", "phish_id": row.get("phish_id"),
                                                  "verified": row.get("verified")}))
        meta = self._meta(result, query, provider_total=total)
        return self._finish(query, obs, meta)
