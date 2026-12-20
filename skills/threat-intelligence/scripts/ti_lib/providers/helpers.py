"""Phase 3A keyless public helper adapters: RDAP, WHOIS (RDAP-backed), DNS, CertSpotter, crt.sh, CVE Services, FIRST EPSS."""
from __future__ import annotations

import ipaddress
import json
from urllib.parse import quote

from .base import AdapterError, ProviderAdapter
from ..schemas import normalize_entity


def _rdap_emit(adapter, result, query, ent, data, prefix="rdap"):
    obs, rels = [], []
    if not isinstance(data, dict):
        return obs, rels
    for k in ("handle", "name", "type", "ldhName", "status", "remarks", "notices", "links"):
        if k in data and data[k] is not None:
            v = data[k]
            if isinstance(v, list) and len(json.dumps(v, default=str)) > 5000:
                v = v[:10]
            obs.append(adapter._obs(result, query, ent, f"{prefix}_{k}", v,
                                    provider_fields={"rdap_field": k}))
    for ev in (data.get("events") or [])[:20]:
        if isinstance(ev, dict):
            obs.append(adapter._obs(result, query, ent, f"{prefix}_event",
                                    {"action": ev.get("eventAction"), "date": ev.get("eventDate")},
                                    provider_fields={"rdap_event": ev}))
    for ns in (data.get("nameservers") or [])[:50]:
        if isinstance(ns, dict) and ns.get("ldhName"):
            ne = normalize_entity(str(ns["ldhName"]))
            if ne["valid"] and ent and ent.get("valid"):
                r = adapter._rel(result, query, ent, "uses_nameserver", ne, provider_fields={"source": prefix})
                if r:
                    rels.append(r)
            obs.append(adapter._obs(result, query, ent, f"{prefix}_nameserver", ns.get("ldhName"),
                                    provider_fields={"rdap_nameserver": {k: ns.get(k) for k in ("ldhName", "handle", "status") if k in ns}}))
    for entity in (data.get("entities") or [])[:30]:
        if isinstance(entity, dict):
            obs.append(adapter._obs(result, query, ent, f"{prefix}_entity",
                                    {"handle": entity.get("handle"), "roles": entity.get("roles")},
                                    provider_fields={"vcard": entity.get("vcardArray"),
                                                     "publicIds": entity.get("publicIds"),
                                                     "remarks": entity.get("remarks")}))
    return obs, rels


class RDAPAdapter(ProviderAdapter):
    OPERATIONS = {
        "ip_lookup": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                      "capabilities": ["whois_domain", "infrastructure_search", "geography_intel"],
                      "auto": True, "priority": 10, "description": "RDAP IP registration lookup (ARIN)"},
        "domain_lookup": {"entity_types": ["domain"], "method": "GET",
                          "capabilities": ["whois_domain", "infrastructure_search"],
                          "auto": True, "priority": 10, "description": "RDAP domain lookup"},
        "asn_lookup": {"entity_types": ["asn"], "method": "GET",
                       "capabilities": ["whois_domain", "infrastructure_search", "geography_intel"],
                       "auto": True, "priority": 10, "description": "RDAP ASN/autnum lookup (ARIN)"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if not entity or not entity.get("valid"):
            raise AdapterError(f"rdap: {operation} requires entity")
        if operation == "ip_lookup":
            url = f"https://rdap.arin.net/registry/ip/{quote(entity['canonical'], safe='')}"
        elif operation == "domain_lookup":
            url = f"https://rdap.org/domain/{quote(entity['canonical'], safe='')}"
        elif operation == "asn_lookup":
            num = str(entity["canonical"]).upper().replace("AS", "")
            url = f"https://rdap.arin.net/registry/autnum/{quote(num, safe='')}"
        else:
            raise AdapterError(f"rdap: unsupported operation {operation}")
        return self._request_kwargs("GET", url, query, headers={"Accept": "application/rdap+json, application/json"})

    def parse_response(self, result, query):
        if result.status == 404:
            return self._make_result(query, provider_meta=self._meta(result, query, not_found=True))
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        obs, rels = _rdap_emit(self, result, query, query.get("indicator"), payload, prefix="rdap")
        return self._make_result(query, observations=obs[:200], relationships=rels[:100],
                                 provider_meta=self._meta(result, query))


class WhoisAdapter(ProviderAdapter):
    """WHOIS helper via RDAP HTTP lookup (structured, keyless)."""

    OPERATIONS = {
        "domain": {"entity_types": ["domain"], "method": "GET",
                   "capabilities": ["whois_domain", "infrastructure_search"], "auto": True, "priority": 20,
                   "description": "WHOIS via RDAP domain lookup"},
        "ip": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
               "capabilities": ["whois_domain", "infrastructure_search", "geography_intel"], "auto": True, "priority": 20,
               "description": "WHOIS via RDAP IP lookup"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if not entity or not entity.get("valid"):
            raise AdapterError(f"whois: {operation} requires entity")
        if operation == "domain":
            url = f"https://rdap.org/domain/{quote(entity['canonical'], safe='')}"
        elif operation == "ip":
            url = f"https://rdap.org/ip/{quote(entity['canonical'], safe='')}"
        else:
            raise AdapterError(f"whois: unsupported operation {operation}")
        return self._request_kwargs("GET", url, query, headers={"Accept": "application/rdap+json, application/json"})

    def parse_response(self, result, query):
        if result.status == 404:
            return self._make_result(query, provider_meta=self._meta(result, query, not_found=True))
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        obs, rels = _rdap_emit(self, result, query, query.get("indicator"), payload, prefix="whois")
        return self._make_result(query, observations=obs[:200], relationships=rels[:100],
                                 provider_meta=self._meta(result, query))


class DNSAdapter(ProviderAdapter):
    OPERATIONS = {
        "resolve": {"entity_types": ["domain"], "method": "GET",
                    "capabilities": ["dns_resolution", "passive_dns", "infrastructure_search"],
                    "auto": True, "priority": 10, "description": "DNS resolution via Google DoH"},
        "reverse": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                    "capabilities": ["dns_resolution", "passive_dns"], "auto": True, "priority": 20,
                    "description": "Reverse DNS PTR via Google DoH"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation == "resolve":
            if not entity or entity.get("type") != "domain":
                raise AdapterError("dns: resolve requires domain")
            rtype = str(options.get("type") or "A").upper()
            return self._request_kwargs("GET", "https://dns.google/resolve", query,
                                        params={"name": entity["canonical"], "type": rtype})
        if operation == "reverse":
            if not entity or entity.get("type") not in ("ipv4", "ipv6"):
                raise AdapterError("dns: reverse requires IP")
            ip = ipaddress.ip_address(entity["canonical"])
            rev = ip.reverse_pointer
            return self._request_kwargs("GET", "https://dns.google/resolve", query, params={"name": rev, "type": "PTR"})
        raise AdapterError(f"dns: unsupported operation {operation}")

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        ent = query.get("indicator")
        obs, rels = [], []
        if isinstance(payload, dict):
            for k in ("Status", "TC", "RD", "RA", "AD", "CD", "Question"):
                if k in payload:
                    obs.append(self._obs(result, query, ent, f"dns_{k}", payload[k], provider_fields={"dns_field": k}))
            for ans in (payload.get("Answer") or [])[:100]:
                if not isinstance(ans, dict):
                    continue
                name = ans.get("name")
                data = ans.get("data")
                typ = ans.get("type")
                se = normalize_entity(str(name))
                de = normalize_entity(str(data))
                if typ == "PTR" and ent and ent.get("valid"):
                    r = self._rel(result, query, ent, "ptr_to", normalize_entity(str(data).rstrip(".")),
                                  provider_fields={"ttl": ans.get("TTL"), "type": typ})
                    if r:
                        rels.append(r)
                elif se["valid"] and de["valid"]:
                    rel = "resolves_to" if de["type"] in ("ipv4", "ipv6") else "aliases_to"
                    r = self._rel(result, query, se, rel, de, provider_fields={"ttl": ans.get("TTL"), "type": typ})
                    if r:
                        rels.append(r)
                obs.append(self._obs(result, query, ent, f"dns_answer_{str(typ).lower()}",
                                     {"name": name, "data": data, "ttl": ans.get("TTL")},
                                     provider_fields={"dns_answer": ans}))
            auth = payload.get("Authority") or []
            if auth:
                obs.append(self._obs(result, query, ent, "dns_authority", auth[:50], provider_fields={"dns_field": "Authority"}))
        return self._make_result(query, observations=obs[:200], relationships=rels[:150],
                                 provider_meta=self._meta(result, query))


class CertSpotterAdapter(ProviderAdapter):
    OPERATIONS = {
        "issuances": {"entity_types": ["domain"], "method": "GET",
                      "capabilities": ["certificate_search", "infrastructure_search"],
                      "auto": True, "priority": 10, "description": "CertSpotter certificate issuances"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation != "issuances":
            raise AdapterError(f"certspotter: unsupported operation {operation}")
        if not entity or entity.get("type") != "domain":
            raise AdapterError("certspotter: issuances requires domain")
        params = {"domain": entity["canonical"], "include_subdomains": str(options.get("include_subdomains", True)).lower(),
                  "expand": "dns_names"}
        if options.get("after"):
            params["after"] = options["after"]
        return self._request_kwargs("GET", "https://api.certspotter.com/v1/issuances", query, params=params)

    def next_page(self, result_json, query, result=None):
        if isinstance(result_json, list) and result_json:
            after = result_json[-1].get("id") if isinstance(result_json[-1], dict) else None
            if after and (query.get("options") or {}).get("after") != after:
                return {"after": after}
        return None

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        items = payload if isinstance(payload, list) else (payload.get("issuances") if isinstance(payload, dict) else [])
        ent = query.get("indicator")
        obs, rels = [], []
        for item in (items or [])[:200]:
            if not isinstance(item, dict):
                continue
            for k in ("id", "tbs_sha256", "cert_sha256", "dns_names", "not_before", "not_after", "ca", "revoked"):
                if k in item and item[k] is not None:
                    obs.append(self._obs(result, query, ent, f"certspotter_{k}", item[k],
                                         provider_fields={"certspotter_field": k}))
            names = item.get("dns_names") or []
            for n in names[:50]:
                ne = normalize_entity(str(n))
                if ne["valid"] and ent and ent.get("valid") and ne["canonical"] != ent.get("canonical"):
                    rel = "has_subdomain" if ne["canonical"].endswith("." + str(ent.get("canonical"))) else "certificate_name"
                    r = self._rel(result, query, ent, rel, ne,
                                  provider_fields={"cert_sha256": item.get("cert_sha256"), "not_before": item.get("not_before"),
                                                   "not_after": item.get("not_after"), "ca": item.get("ca")})
                    if r:
                        rels.append(r)
        return self._make_result(query, observations=obs[:250], relationships=rels[:150],
                                 provider_meta=self._meta(result, query, item_count=len(items or [])))


class CrtShAdapter(ProviderAdapter):
    OPERATIONS = {
        "search": {"entity_types": ["domain"], "query": True, "method": "GET",
                   "capabilities": ["certificate_search", "infrastructure_search"],
                   "auto": True, "priority": 15, "description": "crt.sh certificate transparency search"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation != "search":
            raise AdapterError(f"crt_sh: unsupported operation {operation}")
        q = options.get("query") or options.get("q") or (entity.get("canonical") if entity else None)
        if not q:
            raise AdapterError("crt_sh: search requires domain/query")
        params = {"q": q, "output": "json"}
        if options.get("exclude"):
            params["exclude"] = options["exclude"]
        if options.get("deduplicate"):
            params["deduplicate"] = options["deduplicate"]
        return self._request_kwargs("GET", "https://crt.sh/", query, params=params, timeout=options.get("timeout") or 45)

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        items = payload if isinstance(payload, list) else []
        ent = query.get("indicator")
        obs, rels = [], []
        for item in items[:150]:
            if not isinstance(item, dict):
                continue
            for k in ("id", "issuer_name", "common_name", "name_value", "entry_timestamp", "not_before",
                      "not_after", "serial_number", "result_count"):
                if k in item and item[k] is not None:
                    obs.append(self._obs(result, query, ent, f"crtsh_{k}", item[k],
                                         provider_fields={"crtsh_field": k}))
            names = str(item.get("name_value") or "").splitlines()
            for n in names[:30]:
                ne = normalize_entity(n.strip())
                if ne["valid"] and ent and ent.get("valid") and ne["canonical"] != ent.get("canonical"):
                    r = self._rel(result, query, ent, "has_subdomain" if ne["canonical"].endswith("." + str(ent.get("canonical"))) else "certificate_name", ne,
                                  provider_fields={"serial_number": item.get("serial_number"),
                                                   "not_before": item.get("not_before"), "not_after": item.get("not_after"),
                                                   "issuer_name": item.get("issuer_name")})
                    if r:
                        rels.append(r)
        return self._make_result(query, observations=obs[:250], relationships=rels[:150],
                                 provider_meta=self._meta(result, query, item_count=len(items)))


class CveServicesAdapter(ProviderAdapter):
    OPERATIONS = {
        "cve_lookup": {"entity_types": ["cve"], "query": True, "method": "GET",
                       "capabilities": ["vulnerability_intel", "exploit_intel", "threat_news"],
                       "auto": True, "priority": 10, "description": "CVE Services CVE record lookup"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation != "cve_lookup":
            raise AdapterError(f"cve_services: unsupported operation {operation}")
        cid = options.get("cve") or options.get("query") or (entity.get("canonical") if entity else None)
        if not cid:
            raise AdapterError("cve_services: cve_lookup requires CVE id")
        return self._request_kwargs("GET", f"https://cveawg.mitre.org/api/cve/{quote(str(cid).upper(), safe='')}", query)

    def parse_response(self, result, query):
        if result.status == 404:
            return self._make_result(query, provider_meta=self._meta(result, query, not_found=True))
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        ent = query.get("indicator")
        obs = []
        if isinstance(payload, dict):
            meta = payload.get("cveMetadata") if isinstance(payload.get("cveMetadata"), dict) else {}
            for k in ("cveId", "state", "assignerOrgId", "datePublished", "dateUpdated", "dateReserved", "requesterUserId"):
                if k in meta:
                    obs.append(self._obs(result, query, ent, f"cve_{k}", meta[k], provider_fields={"cveMetadata_field": k}))
            containers = payload.get("containers") if isinstance(payload.get("containers"), dict) else {}
            cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}
            for k in ("title", "descriptions", "affected", "problemTypes", "metrics", "references", "credits",
                      "solutions", "workarounds", "timeline", "providerMetadata"):
                if k in cna and cna[k] is not None:
                    v = cna[k]
                    if isinstance(v, (dict, list)) and len(json.dumps(v, default=str)) > 8000:
                        v = {"count": len(v)} if isinstance(v, list) else {"fields": list(v.keys())[:30]}
                    obs.append(self._obs(result, query, ent, f"cve_{k}", v, provider_fields={"cna_field": k}))
            for adp in (containers.get("adp") or [])[:10]:
                if isinstance(adp, dict):
                    obs.append(self._obs(result, query, ent, "cve_adp", {"title": adp.get("title"),
                                                                         "providerMetadata": adp.get("providerMetadata")},
                                         provider_fields={"adp_keys": list(adp.keys())[:25]}))
        return self._make_result(query, observations=obs[:200],
                                 provider_meta=self._meta(result, query))


class FirstEpssAdapter(ProviderAdapter):
    OPERATIONS = {
        "epss": {"entity_types": ["cve"], "query": True, "method": "GET",
                 "capabilities": ["vulnerability_intel", "exploit_intel"],
                 "auto": True, "priority": 15, "description": "FIRST EPSS score lookup"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation != "epss":
            raise AdapterError(f"first_epss: unsupported operation {operation}")
        cve = options.get("cve") or options.get("query") or (entity.get("canonical") if entity else None)
        if not cve:
            raise AdapterError("first_epss: requires CVE id")
        return self._request_kwargs("GET", "https://api.first.org/data/v1/epss", query,
                                    params={"cve": str(cve).upper()})

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        ent = query.get("indicator")
        obs = []
        rows = payload.get("data") if isinstance(payload, dict) else []
        for row in (rows or [])[:50]:
            if not isinstance(row, dict):
                continue
            e = normalize_entity(str(row.get("cve") or ""))
            if not e["valid"]:
                e = ent
            for k in ("epss", "percentile", "date", "cve"):
                if k in row:
                    obs.append(self._obs(result, query, e, f"epss_{k}", row[k], provider_fields={"epss_field": k}))
        if isinstance(payload, dict) and "status" in payload:
            obs.append(self._obs(result, query, ent, "epss_status", payload.get("status"), provider_fields={"total": payload.get("total")}))
        return self._make_result(query, observations=obs[:100],
                                 provider_meta=self._meta(result, query))
