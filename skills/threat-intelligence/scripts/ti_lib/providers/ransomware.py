"""Phase 3B ransomware-focused adapters: Ransomware.live Pro and RansomLook.

Both adapters share victim/group/leak-site normalization. Acquisition is
passive and read-only: leak-site URLs and negotiation/ransom-note content are
never fetched; only provider metadata is parsed. Victim/group listings are
classified as criminal claims, not confirmed incidents.
"""
from __future__ import annotations

import re

from ..schemas import make_relationship
from .base import AdapterError, ProviderAdapter

GROUP_RE = re.compile(r"^[A-Za-z0-9.][A-Za-z0-9_.\- ]{0,80}$")


def _pseudo_entity(kind: str, value: str) -> dict:
    val = str(value).strip()
    return {"schema_version": "hermes-ti/1.0", "type": kind, "value": val, "canonical": val,
            "valid": bool(val), "reason": "" if val else "empty"}


def _clip(value, limit: int = 500):
    if not isinstance(value, str):
        return value
    return value[:limit]


class RansomwareAdapterBase(ProviderAdapter):
    max_observations = 300

    def _pseudo(self, kind: str, value: str) -> dict:
        return _pseudo_entity(kind, value)

    def _bounded(self, observations: list, result: dict, query: dict, relationships: list | None = None) -> dict:
        extra = {}
        obs = list(observations)
        rels = [r for r in (relationships or []) if r]
        if len(obs) > self.max_observations:
            obs = obs[: self.max_observations]
            extra["output_capped"] = True
            extra["output_cap"] = self.max_observations
            status = "partial"
            for item in obs:
                if isinstance(item, dict):
                    item.setdefault("provider_fields", {})["output_capped"] = True
        else:
            status = "ok"
        return self._make_result(query, observations=obs, relationships=rels, status=status,
                                 provider_meta=result.get("provider_meta", {}) | extra)

    @staticmethod
    def _ts(value):
        return value if isinstance(value, str) and value else None

    def _victim_obs(self, result, query, item: dict, *, source: str):
        victim = str(item.get("victim") or item.get("post_title") or item.get("title") or "").strip()
        group = str(item.get("group") or item.get("group_name") or "").strip()
        if not victim and not group:
            return None
        discovered = self._ts(item.get("discovered"))
        attackdate = self._ts(item.get("attackdate") or item.get("attacked") or item.get("published"))
        website = item.get("website") or item.get("domain")
        value = {
            "victim": _clip(victim, 200), "group": _clip(group, 80), "country": item.get("country"),
            "sector": item.get("activity") or item.get("sector"), "website": _clip(website, 200),
            "discovered": discovered, "attackdate": attackdate,
            "permalink": _clip(item.get("permalink"), 300),
            "post_url": _clip(item.get("post_url"), 300),
            "press_present": bool(item.get("press")), "screenshot_present": bool(item.get("screenshot")),
            # Only presence metadata is retained; raw infostealer/credential data is never stored.
            "infostealer_present": bool(item.get("infostealer")),
            "ransom_demand_present": bool(item.get("ransom")),
            "data_size_present": bool(item.get("data_size")),
            "classification": "criminal_claim", "source": source,
        }
        pfields = {"source": source, "classification": "criminal_claim",
                   "provider_record_id": _clip(item.get("id"), 200), "group": value["group"],
                   "permalink": value["permalink"], "post_url": value["post_url"],
                   "description_present": bool(item.get("description"))}
        return self._obs(result, query, self._pseudo("ransomware_victim", victim or group),
                         "ransomware_victim_claim", value, observation_type="criminal_claim",
                         verdict="unverified_victim_claim", confidence="low",
                         first_seen=discovered or attackdate, last_seen=discovered or attackdate,
                         provider_fields=pfields)

    def _victim_rel(self, result, query, item: dict, *, source: str):
        group = str(item.get("group") or item.get("group_name") or "").strip()
        victim = str(item.get("victim") or item.get("post_title") or item.get("title") or "").strip()
        if not group or not victim:
            return None
        ts = self._ts(item.get("discovered") or item.get("attackdate") or item.get("published"))
        return make_relationship(self._pseudo("ransomware_group", group), "claims_victim",
                                 self._pseudo("ransomware_victim", victim), provider=self.provider_id,
                                 query_id=query.get("query_id"), confidence="low",
                                 retrieved_at=ts or None, evidence_refs=[self._evidence(result, query)],
                                 provider_fields={"classification": "criminal_claim", "source": source})

    def _group_obs(self, result, query, name: str, data: dict, *, source: str, observation_type: str = "group_profile"):
        if not name:
            return None
        tools = data.get("tools") if isinstance(data.get("tools"), dict) else {}
        value = {
            "group": _clip(name, 80), "altname": _clip(data.get("altname"), 80),
            "victims": data.get("victims"), "firstseen": self._ts(data.get("firstseen") or data.get("added_date")),
            "lastseen": self._ts(data.get("lastseen")), "markets": data.get("markets"),
            "locations_count": len(data.get("locations") or []) if isinstance(data.get("locations"), list) else None,
            "ttps_count": len(data.get("ttps") or []) if isinstance(data.get("ttps"), list) else None,
            "vulnerabilities": (data.get("vulnerabilities") or [])[:30] if isinstance(data.get("vulnerabilities"), list) else None,
            "tools_groups": sorted(tools.keys())[:30] if tools else None,
            "has_negotiations": data.get("has_negotiations"),
            "negotiation_count": data.get("negotiation_count"),
            "has_ransomnote": data.get("has_ransomnote"),
            "ransomnotes_count": data.get("ransomnotes_count"),
            "url": _clip(data.get("url"), 300), "classification": "criminal_group_profile", "source": source,
        }
        pfields = {"source": source, "classification": "criminal_group_profile",
                   "description_present": bool(data.get("description")),
                   "description": _clip(data.get("description"), 600)}
        return self._obs(result, query, self._pseudo("ransomware_group", name), "ransomware_group",
                         value, observation_type=observation_type, verdict=None, confidence="medium",
                         first_seen=self._ts(data.get("firstseen") or data.get("added_date")),
                         last_seen=self._ts(data.get("lastseen")),
                         provider_fields=pfields)

    def _location_obs(self, result, query, group: str, loc: dict, *, source: str):
        if not isinstance(loc, dict):
            return None
        fqdn = str(loc.get("fqdn") or loc.get("slug") or "").strip()
        if not fqdn:
            return None
        value = {"group": _clip(group, 80), "fqdn": _clip(fqdn, 255), "title": _clip(loc.get("title"), 200),
                 "type": loc.get("type") or loc.get("version"), "available": loc.get("available"),
                 "seized": loc.get("seized"), "captcha": loc.get("captcha"),
                 "chat": loc.get("chat"), "fs": loc.get("fs"), "lastscrape": loc.get("lastscrape"),
                 "classification": "exposed_infrastructure", "source": source}
        return self._obs(result, query, self._pseudo("ransomware_group", group or fqdn),
                         "leak_site_location", value, observation_type="exposed_infrastructure",
                         verdict="criminal_leak_site_metadata", confidence="medium",
                         last_seen=self._ts(loc.get("updated") or loc.get("lastscrape")),
                         provider_fields={"source": source, "classification": "exposed_infrastructure",
                                          "note": "metadata only; leak-site URL not fetched"})


class RansomwareLiveAdapter(RansomwareAdapterBase):
    """Ransomware.live Pro read-only adapter (metadata-focused; no leak-site fetches)."""

    min_interval = 0.2
    OPERATIONS = {
        "stats": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                  "priority": 10, "capabilities": ["ransomware_tracking", "sector_intel", "geography_intel"],
                  "description": "Global ransomware tracking statistics"},
        "groups": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                   "priority": 20, "capabilities": ["ransomware_tracking", "threat_actor_intel"],
                   "description": "Tracked ransomware groups and victim counts"},
        "group_detail": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                         "priority": 25, "capabilities": ["ransomware_tracking", "threat_actor_intel", "campaign_research"],
                         "description": "Group profile: TTPs, tools, vulnerabilities, leak-site locations"},
        "victims_recent": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                           "priority": 30, "capabilities": ["ransomware_victim_search", "geography_intel", "sector_intel"],
                           "description": "100 most recent victim claims with infostealer/press presence metadata"},
        "victims_search": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                           "priority": 35, "capabilities": ["ransomware_victim_search", "geography_intel", "sector_intel"],
                           "description": "Search victim claims by keyword/group/sector/country"},
        "victims_filter": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                           "priority": 40, "capabilities": ["ransomware_victim_search", "sector_intel", "geography_intel"],
                           "description": "Filter victims by group/sector/country/year+month"},
        "victim_detail": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                          "priority": 45, "capabilities": ["ransomware_victim_search"],
                          "description": "Single victim claim metadata by base64 id"},
        "iocs_groups": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                        "priority": 50, "capabilities": ["ransomware_tracking", "detection_engineering"],
                        "description": "Groups with IOC counts/types (optional type filter)"},
        "iocs_group": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                       "priority": 55, "capabilities": ["ransomware_tracking", "detection_engineering"],
                       "description": "IOC values for one ransomware group"},
        "negotiations_groups": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                                "priority": 60, "capabilities": ["ransomware_tracking", "campaign_research"],
                                "description": "Groups with leaked negotiation metadata (counts only)"},
        "negotiations_group": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                               "priority": 65, "capabilities": ["ransomware_tracking"],
                               "description": "Negotiation chat list metadata for a group (no message bodies)"},
        "ransomnotes_groups": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                               "priority": 70, "capabilities": ["ransomware_tracking"],
                               "description": "Groups with ransom-note metadata (counts only)"},
        "ransomnotes_group": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                              "priority": 75, "capabilities": ["ransomware_tracking"],
                              "description": "Ransom-note filenames metadata for a group (no note bodies)"},
        "yara_groups": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                        "priority": 80, "capabilities": ["ransomware_tracking", "detection_engineering"],
                        "description": "Groups with YARA rule metadata (counts only)"},
        "yara_group": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                       "priority": 85, "capabilities": ["ransomware_tracking", "detection_engineering"],
                       "description": "YARA rule names metadata for a group (no rule body fetch)"},
        "press_recent": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                         "priority": 90, "capabilities": ["threat_news", "ransomware_tracking", "geography_intel"],
                         "description": "Recent cyberattack press entries (optional country)"},
        "sectors": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                    "priority": 95, "capabilities": ["sector_intel"],
                    "description": "Victim sector taxonomy with counts"},
    }

    def _group_arg(self, options: dict, key: str = "group") -> str:
        val = options.get(key) or options.get("query") or options.get("q")
        if isinstance(val, str):
            val = val.strip().lstrip("@")
        if not val:
            val = options.get("name")
        if not isinstance(val, str) or not GROUP_RE.match(val):
            raise AdapterError("ransomware_live: group/name argument required")
        return val

    def build_request(self, operation, entity=None, options=None):
        opts = dict(options or {})
        q = self.make_provider_query(operation, entity, opts)
        path = {
            "stats": "/stats", "groups": "/groups", "victims_recent": "/victims/recent",
            "victims_search": "/victims/search", "victims_filter": "/victims/",
            "iocs_groups": "/iocs", "negotiations_groups": "/negotiations",
            "ransomnotes_groups": "/ransomnotes", "yara_groups": "/yara",
            "press_recent": "/press/recent", "sectors": "/listsectors",
        }.get(operation)
        params = {}
        if operation == "group_detail":
            path = "/groups/" + self._group_arg(opts)
        elif operation == "victim_detail":
            vid = opts.get("id") or opts.get("victim_id") or opts.get("query")
            if not isinstance(vid, str) or not vid.strip():
                raise AdapterError("ransomware_live: victim_id required")
            path = "/victim/" + vid.strip()
        elif operation == "iocs_group":
            path = "/iocs/" + self._group_arg(opts)
        elif operation == "negotiations_group":
            path = "/negotiations/" + self._group_arg(opts)
        elif operation == "ransomnotes_group":
            path = "/ransomnotes/" + self._group_arg(opts)
        elif operation == "yara_group":
            path = "/yara/" + self._group_arg(opts)
        elif operation == "victims_search":
            qtext = opts.get("query") or opts.get("q")
            if isinstance(qtext, str) and qtext.strip():
                params["q"] = qtext.strip()
            for k in ("group", "sector", "country"):
                if opts.get(k):
                    params[k] = str(opts[k])
            if opts.get("order") in ("discovered", "attacked"):
                params["order"] = opts["order"]
            if not params:
                params["q"] = str(opts.get("query") or opts.get("q") or "").strip()
                if not params["q"]:
                    raise AdapterError("ransomware_live: victims_search requires q/group/sector/country")
        elif operation == "victims_filter":
            for k in ("group", "sector", "country", "year", "month"):
                if opts.get(k):
                    params[k] = str(opts[k])
            if opts.get("date") in ("discovered", "attacked"):
                params["date"] = opts["date"]
            if not params:
                raise AdapterError("ransomware_live: victims_filter requires at least one filter")
        elif operation == "victims_recent":
            if opts.get("order") in ("discovered", "attacked"):
                params["order"] = opts["order"]
        elif operation == "iocs_groups":
            if opts.get("type"):
                params["type"] = str(opts["type"])
        elif operation == "press_recent":
            if opts.get("country"):
                params["country"] = str(opts["country"])
        elif operation == "stats":
            params = None
        elif operation == "sectors":
            params = None
        if path is None:
            raise AdapterError(f"ransomware_live: unknown operation {operation}")
        return self._request_kwargs("GET", self._url(path), q, params=params or None)

    def parse_response(self, result, query):
        if not result.ok or result.json_data is None:
            return self._error_result(result, query)
        data = result.json_data
        op = self._operation(query)
        opts = query.get("options") or {}
        obs = []
        rels = []
        meta = self._meta(result, query)
        rows = []
        if op == "groups":
            rows = data.get("groups") if isinstance(data, dict) else data
            if isinstance(rows, list):
                for g in rows:
                    if isinstance(g, dict):
                        name = g.get("group") or g.get("name")
                        obs.append(self._group_obs(result, query, name, g, source="ransomware.live"))
                meta["provider_count"] = data.get("count") if isinstance(data, dict) else len(rows)
        elif op == "group_detail":
            if isinstance(data, dict):
                name = data.get("group") or self._group_arg(opts)
                o = self._group_obs(result, query, name, data, source="ransomware.live")
                obs.append(o)
                for loc in data.get("locations") or []:
                    obs.append(self._location_obs(result, query, name or "", loc, source="ransomware.live"))
        elif op in ("victims_recent", "victims_search", "victims_filter"):
            rows = data.get("victims") if isinstance(data, dict) else data
            for item in rows or []:
                if isinstance(item, dict):
                    obs.append(self._victim_obs(result, query, item, source="ransomware.live"))
                    rels.append(self._victim_rel(result, query, item, source="ransomware.live"))
            meta["provider_count"] = data.get("count") if isinstance(data, dict) else len(rows or [])
            meta["order"] = data.get("order") if isinstance(data, dict) else None
        elif op == "victim_detail":
            victim = data.get("victim") if isinstance(data, dict) else None
            if isinstance(victim, dict):
                obs.append(self._victim_obs(result, query, victim, source="ransomware.live"))
                rels.append(self._victim_rel(result, query, victim, source="ransomware.live"))
        elif op == "iocs_groups":
            rows = data.get("groups") if isinstance(data, dict) else data
            for g in rows or []:
                if isinstance(g, dict):
                    name = str(g.get("group") or "").strip()
                    if not name:
                        continue
                    obs.append(self._obs(result, query, self._pseudo("ransomware_group", name),
                                         "ioc_type_counts",
                                         {"group": name, "ioc_types": g.get("ioc_types") or {},
                                          "classification": "criminal_group_profile", "source": "ransomware.live"},
                                         observation_type="group_profile", confidence="medium",
                                         provider_fields={"source": "ransomware.live", "ioc_types": g.get("ioc_types") or {}}))
            meta["provider_count"] = data.get("count") if isinstance(data, dict) else len(rows or [])
        elif op == "iocs_group":
            group = self._group_arg(opts)
            if isinstance(data, dict):
                iocs = data.get("iocs") if isinstance(data.get("iocs"), (dict, list)) else data
            else:
                iocs = data
            if isinstance(iocs, dict):
                for itype, vals in iocs.items():
                    if not isinstance(vals, list):
                        continue
                    for v in vals[:200]:
                        obs.append(self._obs(result, query, self._pseudo("ransomware_group", group),
                                             "ransomware_ioc", {"group": group, "type": itype, "indicator": _clip(v, 300),
                                                                "classification": "criminal_group_profile",
                                                                "source": "ransomware.live"},
                                             observation_type="exposed_infrastructure", confidence="medium",
                                             provider_fields={"source": "ransomware.live", "ioc_type": itype}))
            elif isinstance(iocs, list):
                for item in iocs[:300]:
                    if isinstance(item, dict):
                        obs.append(self._obs(result, query, self._pseudo("ransomware_group", group),
                                             "ransomware_ioc", {"group": group, "ioc": item,
                                                                "classification": "criminal_group_profile",
                                                                "source": "ransomware.live"},
                                             observation_type="exposed_infrastructure", confidence="medium",
                                             provider_fields={"source": "ransomware.live"}))
        elif op == "negotiations_groups":
            rows = data.get("groups") if isinstance(data, dict) else data
            for g in rows or []:
                if isinstance(g, dict):
                    name = str(g.get("group") or "").strip()
                    obs.append(self._obs(result, query, self._pseudo("ransomware_group", name),
                                         "negotiation_metadata",
                                         {"group": name, "chats": g.get("chats") or g.get("count"),
                                          "classification": "criminal_claim", "source": "ransomware.live"},
                                         observation_type="criminal_claim", confidence="medium",
                                         provider_fields={"source": "ransomware.live", "content_retrieved": False}))
            meta["provider_count"] = data.get("count") if isinstance(data, dict) else len(rows or [])
        elif op == "negotiations_group":
            group = self._group_arg(opts)
            rows = data if isinstance(data, list) else (data.get("chats") or data.get("negotiations") or [] if isinstance(data, dict) else [])
            for c in rows or []:
                if isinstance(c, dict):
                    obs.append(self._obs(result, query, self._pseudo("ransomware_group", group),
                                         "negotiation_chat_metadata",
                                         {"group": group, "chat_id": _clip(c.get("chat_id") or c.get("id"), 100),
                                          "date": c.get("date") or c.get("created"), "message_count": c.get("messages") or c.get("count"),
                                          "classification": "criminal_claim", "source": "ransomware.live",
                                          "content_retrieved": False},
                                         observation_type="criminal_claim", confidence="medium",
                                         first_seen=self._ts(c.get("date") or c.get("created")),
                                         provider_fields={"source": "ransomware.live", "content_retrieved": False}))
        elif op in ("ransomnotes_groups", "yara_groups"):
            rows = data.get("groups") if isinstance(data, dict) else data
            attr = "ransomnote_metadata" if op == "ransomnotes_groups" else "yara_rule_metadata"
            count_key = "ransomnotes_count" if op == "ransomnotes_groups" else "yara_count"
            for g in rows or []:
                if isinstance(g, dict):
                    name = str(g.get("group") or "").strip()
                    obs.append(self._obs(result, query, self._pseudo("ransomware_group", name), attr,
                                         {"group": name, "count": g.get(count_key) or g.get("count"),
                                          "classification": "criminal_group_profile", "source": "ransomware.live"},
                                         observation_type="group_profile", confidence="medium",
                                         provider_fields={"source": "ransomware.live"}))
            meta["provider_count"] = data.get("count") if isinstance(data, dict) else len(rows or [])
        elif op == "ransomnotes_group":
            group = self._group_arg(opts)
            rows = data if isinstance(data, list) else (data.get("ransomnotes") or data.get("notes") or [] if isinstance(data, dict) else [])
            for n in rows or []:
                if isinstance(n, str):
                    obs.append(self._obs(result, query, self._pseudo("ransomware_group", group),
                                         "ransomnote_file_metadata", {"group": group, "name": _clip(n, 200),
                                                                      "content_retrieved": False,
                                                                      "classification": "criminal_group_profile"},
                                         observation_type="group_profile", confidence="medium",
                                         provider_fields={"source": "ransomware.live", "content_retrieved": False}))
                elif isinstance(n, dict):
                    obs.append(self._obs(result, query, self._pseudo("ransomware_group", group),
                                         "ransomnote_file_metadata",
                                         {"group": group, "name": _clip(n.get("name") or n.get("filename"), 200),
                                          "content_retrieved": False, "classification": "criminal_group_profile"},
                                         observation_type="group_profile", confidence="medium",
                                         provider_fields={"source": "ransomware.live", "content_retrieved": False}))
        elif op == "yara_group":
            group = self._group_arg(opts)
            rows = data if isinstance(data, list) else (data.get("yara") or data.get("rules") or [] if isinstance(data, dict) else [])
            for r in rows or []:
                if isinstance(r, str):
                    obs.append(self._obs(result, query, self._pseudo("ransomware_group", group),
                                         "yara_rule_name", {"group": group, "name": _clip(r, 200),
                                                            "classification": "criminal_group_profile"},
                                         observation_type="group_profile", confidence="medium",
                                         provider_fields={"source": "ransomware.live", "body_retrieved": False}))
                elif isinstance(r, dict):
                    obs.append(self._obs(result, query, self._pseudo("ransomware_group", group),
                                         "yara_rule_name",
                                         {"group": group, "name": _clip(r.get("name") or r.get("rule"), 200),
                                          "description": _clip(r.get("description"), 300),
                                          "classification": "criminal_group_profile"},
                                         observation_type="group_profile", confidence="medium",
                                         provider_fields={"source": "ransomware.live", "body_retrieved": False}))
        elif op == "press_recent":
            rows = data.get("results") if isinstance(data, dict) else data
            for item in rows or []:
                if not isinstance(item, dict):
                    continue
                victim = str(item.get("victim") or "").strip()
                if not victim:
                    continue
                value = {"victim": _clip(victim, 200), "domain": _clip(item.get("domain"), 200),
                         "country": item.get("country"), "date": item.get("date"),
                         "title": _clip(item.get("title"), 300), "summary": _clip(item.get("summary"), 800),
                         "classification": "unverified_reporting", "source": "ransomware.live press"}
                obs.append(self._obs(result, query, self._pseudo("ransomware_victim", victim),
                                     "ransomware_press_report", value,
                                     observation_type="unverified_reporting", verdict="reported_by_press",
                                     confidence="low", first_seen=self._ts(item.get("date")),
                                     last_seen=self._ts(item.get("date")),
                                     provider_fields={"source": "ransomware.live", "classification": "unverified_reporting"}))
            meta["provider_count"] = data.get("count") if isinstance(data, dict) else len(rows or [])
        elif op == "sectors":
            rows = data.get("sectors") if isinstance(data, dict) else data
            for item in rows or []:
                if isinstance(item, dict):
                    name = str(item.get("sector") or "").strip()
                    if name:
                        obs.append(self._obs(result, query, self._pseudo("sector", name), "victim_sector_stat",
                                             {"sector": name, "count": item.get("count"),
                                              "classification": "provider_aggregate", "source": "ransomware.live"},
                                             observation_type="enrichment", confidence="medium",
                                             provider_fields={"source": "ransomware.live"}))
        elif op == "stats":
            stats = data.get("stats") if isinstance(data, dict) and isinstance(data.get("stats"), dict) else data
            if isinstance(stats, dict):
                obs.append(self._obs(result, query, self._pseudo("query", "ransomware_live_stats"),
                                     "ransomware_stats", dict(stats),
                                     observation_type="enrichment", confidence="medium",
                                     provider_fields={"source": "ransomware.live", "last_update": data.get("last_update")}))
            meta["last_update"] = data.get("last_update") if isinstance(data, dict) else None
        else:
            raise AdapterError(f"ransomware_live: unhandled operation {op}")
        meta["provider_total"] = meta.get("provider_count")
        out = self._bounded(obs, {"provider_meta": meta}, query, rels)
        return out


class RansomLookAdapter(RansomwareAdapterBase):
    """RansomLook public read-only adapter (shared ransomware components)."""

    min_interval = 0.5
    OPERATIONS = {
        "posts": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                  "priority": 10, "capabilities": ["ransomware_victim_search", "ransomware_tracking"],
                  "description": "Recent ransomware leak-site posts (days window, max 90)"},
        "groups": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                   "priority": 20, "capabilities": ["ransomware_tracking", "threat_actor_intel"],
                   "description": "Ransomware group name catalogue"},
        "group_detail": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                         "priority": 25, "capabilities": ["ransomware_tracking", "threat_actor_intel", "campaign_research"],
                         "description": "Group profile/locations metadata"},
        "actors": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                   "priority": 40, "capabilities": ["threat_actor_intel", "ransomware_tracking"],
                   "description": "Tracked ransomware actors and aliases"},
        "crypto": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                   "priority": 50, "capabilities": ["ransomware_tracking"],
                   "description": "Ransomware-related cryptocurrency/group names"},
        "notes": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                  "priority": 60, "capabilities": ["ransomware_tracking"],
                  "description": "Ransomware note group catalogue metadata"},
        "stats": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                  "priority": 70, "capabilities": ["ransomware_tracking", "sector_intel", "geography_intel"],
                  "description": "RansomLook aggregate statistics"},
    }

    def _group_arg(self, options: dict) -> str:
        val = options.get("group") or options.get("name") or options.get("query") or options.get("q")
        if isinstance(val, str):
            val = val.strip().lstrip("@")
        if not isinstance(val, str) or not GROUP_RE.match(val):
            raise AdapterError("ransomlook: group name required")
        return val

    def build_request(self, operation, entity=None, options=None):
        opts = dict(options or {})
        q = self.make_provider_query(operation, entity, opts)
        params = None
        if operation == "posts":
            days = opts.get("days")
            if days is None:
                constraints = opts.get("constraints") or {}
                t = constraints.get("temporal") if isinstance(constraints, dict) else None
                if isinstance(t, dict):
                    if t.get("days"):
                        days = t["days"]
                    elif t.get("start"):
                        try:
                            from datetime import datetime, timezone
                            dt = datetime.fromisoformat(str(t["start"]).replace("Z", "+00:00"))
                            days = max(1, int((datetime.now(timezone.utc) - dt).total_seconds() // 86400) + 1)
                        except Exception:
                            days = None
            try:
                days = int(days or 7)
            except (TypeError, ValueError):
                days = 7
            days = max(1, min(days, 90))
            params = {"days": days}
        elif operation == "group_detail":
            path = "/group/" + self._group_arg(opts)
            return self._request_kwargs("GET", self._url(path), q, params=None)
        elif operation in ("groups", "actors", "crypto", "notes", "stats"):
            path = {"groups": "/groups", "actors": "/actors", "crypto": "/crypto", "notes": "/notes", "stats": "/stats"}[operation]
            return self._request_kwargs("GET", self._url(path), q, params=None)
        else:
            raise AdapterError(f"ransomlook: unknown operation {operation}")
        return self._request_kwargs("GET", self._url("/posts"), q, params=params)

    def parse_response(self, result, query):
        if not result.ok or result.json_data is None:
            return self._error_result(result, query)
        data = result.json_data
        op = self._operation(query)
        opts = query.get("options") or {}
        obs = []
        rels = []
        meta = self._meta(result, query, provider_total=None)
        if op == "posts":
            rows = data.get("posts") if isinstance(data, dict) else data
            for item in rows or []:
                if isinstance(item, dict):
                    record = {
                        "victim": item.get("post_title") or item.get("title"),
                        "group": item.get("group_name") or item.get("group"),
                        "discovered": item.get("discovered") or item.get("date"),
                        "post_url": item.get("url") or item.get("link"),
                    }
                    o = self._victim_obs(result, query, record, source="ransomlook")
                    obs.append(o)
                    rels.append(self._victim_rel(result, query, record, source="ransomlook"))
            meta["provider_count"] = len(rows or [])
            meta["window_days"] = (opts.get("days") or 7)
        elif op == "groups":
            names = data if isinstance(data, list) else (data.get("groups") if isinstance(data, dict) else [])
            for name in names or []:
                if isinstance(name, str) and name.strip():
                    obs.append(self._obs(result, query, self._pseudo("ransomware_group", name.strip()),
                                         "ransomware_group_name",
                                         {"group": name.strip(), "classification": "criminal_group_profile",
                                          "source": "ransomlook"},
                                         observation_type="group_profile", confidence="medium",
                                         provider_fields={"source": "ransomlook"}))
                elif isinstance(name, dict) and (name.get("name") or name.get("group")):
                    gname = str(name.get("name") or name.get("group")).strip()
                    obs.append(self._group_obs(result, query, gname, name, source="ransomlook"))
            meta["provider_count"] = len(names or [])
        elif op == "group_detail":
            name = self._group_arg(opts)
            profs = data if isinstance(data, list) else [data]
            for prof in profs or []:
                if not isinstance(prof, dict):
                    continue
                o = self._group_obs(result, query, name, prof, source="ransomlook")
                obs.append(o)
                for loc in prof.get("locations") or []:
                    obs.append(self._location_obs(result, query, name, loc, source="ransomlook"))
                for key in ("telegram", "matrix", "jabber", "mail", "tox", "session", "other"):
                    val = prof.get(key)
                    if val:
                        obs.append(self._obs(result, query, self._pseudo("ransomware_group", name),
                                             "group_contact_channel",
                                             {"group": name, "channel": key, "present": True,
                                              "classification": "criminal_group_profile",
                                              "value": _clip(str(val), 200) if key in ("telegram", "matrix") else None},
                                             observation_type="group_profile", confidence="medium",
                                             provider_fields={"source": "ransomlook", "contact_pii_minimized": True}))
            meta["provider_count"] = len(profs or [])
        elif op in ("actors", "crypto", "notes"):
            rows = data if isinstance(data, list) else (data.get(op) if isinstance(data, dict) else [])
            attr = {"actors": "ransomware_actor_alias", "crypto": "ransomware_crypto_name",
                    "notes": "ransomware_note_group"}[op]
            for item in rows or []:
                if isinstance(item, str):
                    name, aliases = item, []
                elif isinstance(item, dict):
                    name = item.get("name") or item.get("group")
                    aliases = item.get("aliases") or []
                else:
                    continue
                name = str(name or "").strip()
                if not name:
                    continue
                obs.append(self._obs(result, query, self._pseudo("ransomware_group", name), attr,
                                     {"name": name, "aliases": aliases[:20],
                                      "has_wanted": item.get("has_wanted") if isinstance(item, dict) else None,
                                      "classification": "criminal_group_profile", "source": "ransomlook"},
                                     observation_type="group_profile", confidence="medium",
                                     provider_fields={"source": "ransomlook"}))
            meta["provider_count"] = len(rows or [])
        elif op == "stats":
            if isinstance(data, dict):
                obs.append(self._obs(result, query, self._pseudo("query", "ransomlook_stats"),
                                     "ransomware_stats", dict(data),
                                     observation_type="enrichment", confidence="medium",
                                     provider_fields={"source": "ransomlook"}))
        else:
            raise AdapterError(f"ransomlook: unhandled operation {op}")
        return self._bounded(obs, {"provider_meta": meta}, query, rels)
