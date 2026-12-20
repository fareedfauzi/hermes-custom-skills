"""Phase 3B specialized sources: Offensive AI Intel, public Telegram, authorized Discord."""
from __future__ import annotations

import html
import json
import re
from urllib.parse import quote

from ..schemas import make_error, make_relationship, normalize_entity
from .base import AdapterError, ProviderAdapter
from .content import feed_observations


def _clip(value, limit=800):
    if not isinstance(value, str):
        return value
    return value[:limit]


def _pseudo(kind: str, value: str) -> dict:
    val = str(value).strip()
    return {"schema_version": "hermes-ti/1.0", "type": kind, "value": val, "canonical": val,
            "valid": bool(val), "reason": "" if val else "empty"}


def _strip_html(text: str) -> str:
    text = re.sub(r"(?is)<br\s*/?>", "\n", str(text or ""))
    text = re.sub(r"(?is)<[^>]+>", " ", text)
    text = html.unescape(text)
    return re.sub(r"[ \t\r\f\v]+", " ", text).strip()


class OffensiveAiIntelAdapter(ProviderAdapter):
    """Offensive AI Threat Intelligence dashboard (optional external public source)."""
    min_interval = 1.0
    max_observations = 300
    BASE = "https://fareedfauzi.github.io/offensive-ai-intel/"
    EVIDENCE_TYPES = {
        "observed": ("reported_incident", "medium"),
        "reported": ("unverified_reporting", "low"),
        "research": ("security_research", "medium"),
        "poc": ("proof_of_concept", "medium"),
        "unverified": ("unverified_reporting", "low"),
    }
    URLS = {
        "overview": "https://fareedfauzi.github.io/offensive-ai-intel/",
        "articles_rss": "https://fareedfauzi.github.io/offensive-ai-intel/articles/rss.xml",
        "knowledge_rss": "https://fareedfauzi.github.io/offensive-ai-intel/knowledge-base/rss.xml",
        "ioc_feed": "https://fareedfauzi.github.io/offensive-ai-intel/downloads/iocs.json",
        "infrastructure_summary": "https://fareedfauzi.github.io/offensive-ai-intel/downloads/infrastructure-summary.json",
    }
    OPERATIONS = {
        "articles_rss": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                         "priority": 5,
                         "capabilities": ["offensive_ai_intel", "cti_article_intel", "rss_feed_intel", "cti_report_matching",
                                          "emerging_threat_intel", "threat_actor_intel", "campaign_research",
                                          "geography_intel", "sector_intel", "threat_news", "research_archive",
                                          "hacktivism_intel"],
                         "description": "Preferred machine-readable Offensive AI articles RSS feed (filtered/extracted)"},
        "knowledge_rss": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": False,
                          "priority": 6,
                          "capabilities": ["offensive_ai_intel", "cti_article_intel", "rss_feed_intel", "cti_report_matching",
                                           "emerging_threat_intel", "research_archive", "threat_news"],
                          "description": "Machine-readable Offensive AI knowledge-base RSS feed"},
        "ioc_feed": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                     "priority": 7,
                     "capabilities": ["offensive_ai_intel", "ioc_feed_intel", "cti_report_matching", "cti_article_intel",
                                      "emerging_threat_intel", "threat_actor_intel", "campaign_research"],
                     "description": "Machine-readable Offensive AI IOC JSON feed (filter type/actor/campaign/tool/keyword/date)"},
        "infrastructure_summary": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                                   "default_query": False, "priority": 8,
                                   "capabilities": ["offensive_ai_intel", "infrastructure_search", "attack_surface"],
                                   "description": "Machine-readable Offensive AI exposed-infrastructure summary JSON"},
        "overview": {"method": "GET", "entity_types": [], "query": True, "auto": False, "default_query": False,
                     "priority": 10,
                     "capabilities": ["offensive_ai_intel", "emerging_threat_intel", "threat_actor_intel",
                                      "campaign_research", "geography_intel", "sector_intel", "threat_news",
                                      "research_archive", "hacktivism_intel"],
                     "description": "Legacy dashboard-embedded incident rows; prefer machine-readable articles_rss/ioc_feed/KB RSS"},
    }

    def build_request(self, operation, entity=None, options=None):
        if operation not in self.URLS:
            raise AdapterError(f"offensive_ai_intel: unknown operation {operation}")
        opts = dict(options or {})
        if entity and entity.get("type") != "query" and not opts.get("query"):
            opts["query"] = entity.get("canonical")
        q = self.make_provider_query(operation, entity, opts)
        url = self.URLS[operation]
        accept = ("application/rss+xml, application/xml, text/xml;q=0.9" if operation.endswith("_rss")
                  else "application/json")
        return self._request_kwargs("GET", url, q, headers={"Accept": accept}, timeout=45)

    def _ioc_feed_parse(self, result, query):
        data = result.json_data
        if not isinstance(data, list):
            err = make_error(self.provider_id, "parse_error", "Offensive AI IOC feed is not a JSON list",
                             retryable=False, status_code=result.status, query_id=query.get("query_id"))
            return self._make_result(query, status="error", provider_meta=self._meta(result, query), error=err)
        opts = query.get("options") or {}
        constraints = opts.get("constraints") if isinstance(opts.get("constraints"), dict) else {}
        qtext = str(opts.get("query") or opts.get("q") or "").strip().lower()
        type_f = str(opts.get("type") or "").strip().lower()
        actor_f = str(opts.get("actor") or "").strip().lower()
        campaign_f = str(opts.get("campaign") or "").strip().lower()
        tool_f = str(opts.get("tool") or "").strip().lower()
        start = opts.get("start") or opts.get("since")
        end = opts.get("end") or opts.get("until")
        t = constraints.get("temporal") if isinstance(constraints, dict) else None
        if isinstance(t, dict):
            start = start or t.get("start")
            end = end or t.get("end")
            if not start and t.get("days"):
                try:
                    from datetime import datetime, timedelta, timezone
                    start = (datetime.now(timezone.utc) - timedelta(days=int(t["days"]))).strftime("%Y-%m-%d")
                except Exception:
                    pass
        start = str(start)[:10] if start else None
        end = str(end)[:10] if end else None
        try:
            limit = int(opts.get("limit") or 200)
        except (TypeError, ValueError):
            limit = 200
        limit = max(1, min(limit, self.max_observations))
        obs, rels = [], []
        matched = 0
        for row in data:
            if not isinstance(row, dict):
                continue
            if type_f and str(row.get("type") or "").lower() != type_f:
                continue
            if actor_f and actor_f not in str(row.get("actor") or "").lower():
                continue
            if campaign_f and campaign_f not in str(row.get("campaign") or "").lower():
                continue
            if tool_f and tool_f not in str(row.get("tool") or "").lower():
                continue
            d = str(row.get("date_added") or row.get("first_seen") or "")
            if start and d and d < start:
                continue
            if end and d and d > end:
                continue
            hay = " ".join(str(row.get(k) or "") for k in ("indicator", "type", "campaign", "actor", "tool", "article",
                                                            "reference", "notes")).lower()
            if qtext and qtext not in hay:
                continue
            matched += 1
            if len(obs) >= limit:
                continue
            ind = str(row.get("indicator") or "").strip()
            if not ind:
                continue
            ent = normalize_entity(ind)
            if not ent.get("valid"):
                from ..extraction import refang
                ent = normalize_entity(refang(ind))
            if not ent.get("valid"):
                ent = {"schema_version": "hermes-ti/1.0", "type": str(row.get("type") or "ioc"),
                       "value": ind, "canonical": ind, "valid": True, "reason": ""}
            value = {"indicator": ind, "normalized": ent.get("canonical"), "type": row.get("type"),
                     "campaign": row.get("campaign"), "actor": row.get("actor"), "tool": row.get("tool"),
                     "article": row.get("article"), "supporting_articles": (row.get("supporting_articles") or [])[:10],
                     "network": row.get("network"), "first_seen": row.get("first_seen"),
                     "date_added": row.get("date_added"), "reference": row.get("reference"),
                     "notes": _clip(row.get("notes"), 500),
                     "classification": "offensive_ai_ioc_feed", "source_kind": "offensive_ai_intel",
                     "untrusted_content": True}
            obs.append(self._obs(result, query, ent, "offensive_ai_ioc", value,
                                 observation_type="ioc_feed_indicator", verdict="offensive_ai_machine_feed",
                                 confidence="medium", first_seen=row.get("first_seen") or row.get("date_added"),
                                 last_seen=row.get("date_added"),
                                 provider_fields={"source_kind": "offensive_ai_intel", "feed": "downloads/iocs.json",
                                                  "reference": row.get("reference"), "article": row.get("article"),
                                                  "untrusted_content": True}))
            if row.get("article") or row.get("reference"):
                aid = str(row.get("article") or row.get("reference"))
                art_ent = {"schema_version": "hermes-ti/1.0", "type": "article", "value": aid[:400],
                           "canonical": aid[:400], "valid": True, "reason": ""}
                rels.append(make_relationship(art_ent, "mentions", ent, provider=self.provider_id,
                                              query_id=query.get("query_id"), confidence="medium",
                                              evidence_refs=[self._evidence(result, query)],
                                              provider_fields={"source_kind": "offensive_ai_intel",
                                                               "reference": row.get("reference")}))
        meta = self._meta(result, query, feed="downloads/iocs.json", total_iocs=len(data),
                          matched=matched, returned=len(obs),
                          filters={"type": type_f, "actor": actor_f, "campaign": campaign_f, "tool": tool_f,
                                   "query": qtext, "start": start, "end": end},
                          machine_readable_preferred=True)
        status = "ok"
        if matched > len(obs):
            meta["output_capped"] = True
            status = "partial"
        return self._make_result(query, observations=obs, relationships=rels[:400], status=status, provider_meta=meta)

    def _infra_summary_parse(self, result, query):
        data = result.json_data if isinstance(result.json_data, dict) else {}
        opts = query.get("options") or {}
        src_f = str(opts.get("source") or "").strip().lower()
        obs = []
        for src in (data.get("sources") or [])[:50]:
            if not isinstance(src, dict):
                continue
            if src_f and str(src.get("id") or "").lower() != src_f and src_f not in str(src.get("name") or "").lower():
                continue
            sid = str(src.get("id") or src.get("name") or "source")
            value = {"source_id": sid, "name": src.get("name"), "url": src.get("url"),
                     "summary": {k: v for k, v in list(src.items())[:25] if k not in ("id", "name", "url")},
                     "notice": _clip(data.get("notice"), 600),
                     "classification": "exposed_infrastructure_summary",
                     "source_kind": "offensive_ai_intel", "untrusted_content": True}
            obs.append(self._obs(result, query, _pseudo("source", "oai_infra_" + sid), "offensive_ai_infrastructure_summary",
                                 value, observation_type="exposed_infrastructure", verdict="exposed_offensive_ai_software",
                                 confidence="medium", provider_fields={"source_kind": "offensive_ai_intel",
                                                                      "feed": "infrastructure-summary.json"}))
        meta = self._meta(result, query, feed="infrastructure-summary.json", version=data.get("version"),
                          total_sources=len(data.get("sources") or []), returned=len(obs),
                          machine_readable_preferred=True)
        return self._make_result(query, observations=obs[:100], status="ok", provider_meta=meta)

    @staticmethod
    def _embedded_payload(result) -> dict | None:
        text = result.text or ""
        scripts = re.findall(r'<script[^>]*type=["\']application/json["\'][^>]*>(.*?)</script>', text, re.S | re.I)
        for s in scripts:
            try:
                obj = json.loads(s)
            except Exception:
                continue
            if isinstance(obj, dict) and isinstance(obj.get("rows"), list):
                return obj
        return None

    def next_page(self, result_json, query, result=None):
        return None

    def parse_response(self, result, query):
        if not result.ok:
            return self._error_result(result, query)
        if result.truncated:
            return self._error_result(result, query)
        op = self._operation(query)
        if op in ("articles_rss", "knowledge_rss"):
            return feed_observations(self, result, query, source_kind="offensive_ai_intel_rss",
                                     default_classification="reported_activity", max_items=60, max_total_obs=300,
                                     extract=True)
        if op == "ioc_feed":
            return self._ioc_feed_parse(result, query)
        if op == "infrastructure_summary":
            return self._infra_summary_parse(result, query)
        payload = self._embedded_payload(result)
        opts = query.get("options") or {}
        meta = self._meta(result, query)
        if not isinstance(payload, dict):
            err = make_error(self.provider_id, "parse_error", "embedded offensive-AI dataset not found in page",
                             retryable=False, status_code=result.status, query_id=query.get("query_id"))
            return self._make_result(query, status="error", provider_meta=meta, error=err)
        rows = payload.get("rows") or []
        countries = payload.get("countryNames") or {}
        code_by_name = {str(v).lower(): k for k, v in countries.items() if isinstance(v, str)}
        categories = payload.get("categories") or {}
        evidence_labels = payload.get("evidence") or {}
        constraints = opts.get("constraints") if isinstance(opts.get("constraints"), dict) else {}
        # Filters from options and planner constraints
        country_f = opts.get("country") or opts.get("countries")
        if not country_f and constraints.get("geography"):
            geo = constraints["geography"]
            codes = []
            for g in (geo if isinstance(geo, list) else [geo]):
                gs = str(g).strip()
                if len(gs) == 2 and gs.upper() in countries:
                    codes.append(gs.upper())
                elif gs.lower() in code_by_name:
                    codes.append(code_by_name[gs.lower()])
            country_f = codes
        if isinstance(country_f, str):
            country_f = [country_f]
        country_f = {str(c).upper() for c in (country_f or []) if c}
        sector_f = opts.get("sector") or opts.get("sectors")
        if not sector_f and constraints.get("sector"):
            sector_f = constraints["sector"]
        if isinstance(sector_f, str):
            sector_f = [sector_f]
        sector_f = [str(s).strip().lower() for s in (sector_f or []) if s]
        category_f = opts.get("category")
        evidence_f = opts.get("evidence")
        actor_f = opts.get("actor")
        tool_f = opts.get("tool")
        year_f = str(opts.get("year") or "").strip() or None
        month_f = str(opts.get("month") or "").strip() or None
        start = opts.get("start") or opts.get("date_start")
        end = opts.get("end") or opts.get("date_end")
        temporal = constraints.get("temporal") if isinstance(constraints, dict) else None
        if isinstance(temporal, dict):
            if temporal.get("year") and not year_f:
                year_f = str(temporal["year"])
            if temporal.get("month") and not month_f:
                month_f = str(temporal["month"])
            if temporal.get("start") and not start:
                start = str(temporal["start"])[:10]
            if temporal.get("end") and not end:
                end = str(temporal["end"])[:10]
            if temporal.get("days") and not start and not year_f:
                try:
                    from datetime import datetime, timedelta, timezone
                    start = (datetime.now(timezone.utc) - timedelta(days=int(temporal["days"]))).strftime("%Y-%m-%d")
                except Exception:
                    pass
        kw = str(opts.get("query") or opts.get("q") or opts.get("keyword") or "").strip().lower()
        try:
            limit = int(opts.get("limit") or self.max_observations)
        except (TypeError, ValueError):
            limit = self.max_observations
        limit = max(1, min(limit, self.max_observations))
        obs = []
        matched = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            if country_f and not (set(x.upper() for x in (row.get("country") or [])) & country_f):
                continue
            if sector_f:
                combined = " ".join([str(x) for x in (row.get("sector") or []) + (row.get("industry") or [])]).lower()
                if not any(sf in combined for sf in sector_f):
                    continue
            if category_f and str(row.get("category") or "").lower() != str(category_f).lower():
                continue
            if evidence_f and str(row.get("evidence") or "").lower() != str(evidence_f).lower():
                continue
            if actor_f and not any(str(actor_f).lower() in str(a).lower() for a in (row.get("actor") or [])):
                continue
            if tool_f and not any(str(tool_f).lower() in str(t).lower() for t in (row.get("tool") or [])):
                continue
            if year_f and str(row.get("year") or "") != year_f:
                continue
            if month_f and not str(row.get("month") or "").lower().startswith(month_f.lower()):
                continue
            d = str(row.get("date") or "")
            if start and d < str(start)[:10]:
                continue
            if end and d > str(end)[:10]:
                continue
            if kw:
                hay = " ".join(str(x) for k in ("actor", "tool", "country", "sector", "industry", "category", "evidence")
                               for x in (row.get(k) if isinstance(row.get(k), list) else [row.get(k)])).lower()
                if kw not in hay:
                    continue
            matched += 1
            if len(obs) >= limit:
                continue
            ev = str(row.get("evidence") or "unverified").lower()
            otype, conf = self.EVIDENCE_TYPES.get(ev, ("unverified_reporting", "low"))
            value = {
                "date": row.get("date"), "year": row.get("year"), "month": row.get("month"),
                "category": row.get("category"), "category_label": categories.get(row.get("category")),
                "evidence": ev, "evidence_label": evidence_labels.get(ev), "country": row.get("country"),
                "sector": row.get("sector"), "industry": row.get("industry"), "actor": row.get("actor"),
                "tool": row.get("tool"), "classification": otype,
                "source": "Offensive AI Threat Intelligence (fareedfauzi.github.io)",
            }
            obs.append(self._obs(result, query, _pseudo("offensive_ai_event", d + ":" + "+".join(row.get("actor") or [])[:80]),
                                 "offensive_ai_activity", value, observation_type=otype,
                                 verdict="offensive_ai_" + ev, confidence=conf,
                                 first_seen=row.get("date"), last_seen=row.get("date"),
                                 provider_fields={"source": "offensive_ai_intel",
                                                  "evidence_label": evidence_labels.get(ev),
                                                  "category_label": categories.get(row.get("category")),
                                                  "optional_external_source": True}))
        if len(obs) > limit:
            obs = obs[:limit]
        meta.update({"total_rows": len(rows), "matched_count": matched, "returned": len(obs),
                     "dataset_date_range": [rows[0].get("date") if rows else None, rows[-1].get("date") if rows else None],
                     "categories": categories, "evidence": evidence_labels,
                     "filters": {"country": sorted(country_f), "sector": sector_f, "year": year_f, "month": month_f,
                                 "category": category_f, "evidence": evidence_f, "keyword": kw,
                                 "start": start, "end": end},
                     "optional_external_source": True})
        status = "ok"
        if matched > len(obs):
            meta["output_capped"] = True
            meta["output_cap"] = limit
            status = "partial"
        return self._make_result(query, observations=obs, status=status, provider_meta=meta)


class TelegramPublicAdapter(ProviderAdapter):
    """Public Telegram channel web preview (`t.me/s/<channel>`) read-only adapter."""
    min_interval = 1.0
    CHANNEL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,63}$")
    OPERATIONS = {
        "channel_preview": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                            "priority": 10,
                            "capabilities": ["social_osint", "threat_news", "emerging_threat_intel",
                                             "initial_access_broker_intel", "hacktivism_intel", "financial_crime_intel"],
                            "description": "Public Telegram channel preview messages (metadata/text; no login/private access)"},
    }

    def _channel(self, entity, opts) -> str:
        ch = opts.get("channel")
        if not ch and isinstance(entity, dict):
            if entity.get("type") in ("channel", "telegram_channel"):
                ch = entity.get("value") or entity.get("canonical")
            elif entity.get("valid") and entity.get("type") not in ("query",):
                ch = entity.get("canonical")
        if not ch:
            ch = opts.get("query") or opts.get("q")
        if isinstance(ch, str):
            ch = ch.strip().lstrip("@").strip("/")
            if ch.startswith("t.me/"):
                ch = ch.split("t.me/", 1)[1].split("/", 1)[0]
        if not isinstance(ch, str) or not self.CHANNEL_RE.match(ch):
            raise AdapterError("telegram_public: public channel handle required (e.g. CyberSecurityUpdates)")
        allow = [x.strip().lstrip("@") for x in (self.env.get("HERMES_TI_TELEGRAM_CHANNELS") or "").split(",") if x.strip()]
        if allow and ch not in allow and ch.lower() not in [a.lower() for a in allow]:
            raise AdapterError("telegram_public: channel not in HERMES_TI_TELEGRAM_CHANNELS allowlist")
        return ch

    def build_request(self, operation, entity=None, options=None):
        if operation != "channel_preview":
            raise AdapterError(f"telegram_public: unknown operation {operation}")
        opts = dict(options or {})
        ch = self._channel(entity, opts)
        q = self.make_provider_query(operation, entity, opts)
        q["options"]["channel"] = ch
        url = self._url("/" + quote(ch))
        return self._request_kwargs("GET", url, q, timeout=30)

    def next_page(self, result_json, query, result=None):
        return None

    def parse_response(self, result, query):
        if not result.ok:
            return self._error_result(result, query)
        opts = query.get("options") or {}
        ch = opts.get("channel") or "unknown"
        text = result.text or ""
        blocks = re.split(r'(?=<div[^>]+class="[^"]*tgme_widget_message_wrap)', text)
        obs = []
        for block in blocks:
            if "tgme_widget_message_wrap" not in block:
                continue
            post_m = re.search(r'data-post="([^"]+)"', block)
            if not post_m:
                continue
            post = html.unescape(post_m.group(1))
            dt_m = re.search(r'<time[^>]+datetime="([^"]+)"', block)
            views_m = re.search(r'tgme_widget_message_views[^>]*>([^<]+)<', block)
            text_m = re.search(r'<div[^>]+class="[^"]*tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', block, re.S)
            body = _strip_html(text_m.group(1)) if text_m else ""
            mid = post.rsplit("/", 1)[-1] if "/" in post else post
            value = {"channel": ch, "message_id": mid, "url": "https://t.me/" + post,
                     "datetime": dt_m.group(1) if dt_m else None,
                     "views": views_m.group(1).strip() if views_m else None,
                     "text": _clip(body, 1200), "text_length": len(body),
                     "classification": "unverified_reporting", "source": "Telegram public preview"}
            obs.append(self._obs(result, query, _pseudo("telegram_channel", ch), "telegram_post", value,
                                 observation_type="social_osint_unverified", verdict="untrusted_public_channel_post",
                                 confidence="low", first_seen=dt_m.group(1) if dt_m else None,
                                 last_seen=dt_m.group(1) if dt_m else None,
                                 provider_fields={"source": "telegram_public_preview", "channel": ch,
                                                  "untrusted_content": True, "no_login": True}))
        title_m = re.search(r'<meta property="og:title" content="([^"]*)"', text)
        meta = self._meta(result, query, channel=ch, message_count=len(obs),
                          page_title=html.unescape(title_m.group(1)) if title_m else None)
        if not obs:
            meta["preview_unavailable_or_empty"] = True
            meta["note"] = "public preview returned no messages (private/nonexistent/restricted channel or empty feed)"
        return self._make_result(query, observations=obs, status="ok", provider_meta=meta)


class DiscordAuthorizedAdapter(ProviderAdapter):
    """Authorized Discord bot API adapter (explicitly configured, read-only; no live token configured)."""
    min_interval = 1.0
    OPERATIONS = {
        "channel_messages": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                             "priority": 10,
                             "capabilities": ["social_osint", "threat_news", "emerging_threat_intel",
                                              "initial_access_broker_intel", "hacktivism_intel"],
                             "description": "Read authorized Discord channel messages (bot token + configured channel ids)"},
        "channel_metadata": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                             "priority": 20, "capabilities": ["social_osint"],
                             "description": "Read authorized channel metadata (no member/message enumeration beyond scope)"},
    }

    def _channel_id(self, opts) -> str:
        cid = opts.get("channel_id") or opts.get("channel")
        if not cid:
            configured = [x.strip() for x in (self.env.get("DISCORD_TI_CHANNEL_IDS") or "").split(",") if x.strip()]
            cid = configured[0] if configured else None
        if not cid:
            raise AdapterError("discord_authorized: channel_id option or DISCORD_TI_CHANNEL_IDS required")
        cid = str(cid).strip()
        if not re.match(r"^\d{5,25}$", cid):
            raise AdapterError("discord_authorized: invalid numeric channel id")
        return cid

    def build_request(self, operation, entity=None, options=None):
        if operation not in ("channel_messages", "channel_metadata"):
            raise AdapterError(f"discord_authorized: unknown operation {operation}")
        opts = dict(options or {})
        cid = self._channel_id(opts)
        token = self.env.get("DISCORD_TI_BOT_TOKEN")
        if not token:
            raise AdapterError("missing credential variable: DISCORD_TI_BOT_TOKEN")
        q = self.make_provider_query(operation, entity, opts)
        q["options"]["channel_id"] = cid
        headers = {"Authorization": "Bot " + token, "Accept": "application/json"}
        if operation == "channel_metadata":
            return self._request_kwargs("GET", self._url("/channels/" + cid), q, headers=headers, timeout=30)
        params = {}
        for k in ("before", "after", "around"):
            if opts.get(k):
                params[k] = str(opts[k])
        try:
            limit = int(opts.get("limit") or 25)
        except (TypeError, ValueError):
            limit = 25
        params["limit"] = max(1, min(limit, 100))
        return self._request_kwargs("GET", self._url("/channels/" + cid + "/messages"), q, params=params,
                                    headers=headers, timeout=30)

    def next_page(self, result_json, query, result=None):
        rows = result_json if isinstance(result_json, list) else None
        if not rows:
            return None
        opts = query.get("options") or {}
        limit = int(opts.get("limit") or 25)
        if len(rows) < limit:
            return None
        last_id = rows[-1].get("id") if isinstance(rows[-1], dict) else None
        if not last_id:
            return None
        return {"before": str(last_id)}

    def parse_response(self, result, query):
        if not result.ok or result.json_data is None:
            return self._error_result(result, query)
        op = self._operation(query)
        opts = query.get("options") or {}
        cid = opts.get("channel_id") or "unknown"
        obs = []
        if op == "channel_messages":
            rows = result.json_data if isinstance(result.json_data, list) else []
            for m in rows:
                if not isinstance(m, dict):
                    continue
                mid = str(m.get("id") or "")
                if not mid:
                    continue
                author = m.get("author") if isinstance(m.get("author"), dict) else {}
                content = str(m.get("content") or "")
                value = {"channel_id": cid, "message_id": mid, "timestamp": m.get("timestamp"),
                         "edited_timestamp": m.get("edited_timestamp"), "author_id": author.get("id"),
                         "author_bot": bool(author.get("bot")), "content": _clip(content, 900),
                         "content_length": len(content), "attachment_count": len(m.get("attachments") or []),
                         "embed_count": len(m.get("embeds") or []), "classification": "authorized_social_osint",
                         "source": "Discord authorized API"}
                obs.append(self._obs(result, query, _pseudo("discord_channel", cid), "discord_message", value,
                                     observation_type="social_osint_unverified",
                                     verdict="authorized_channel_untrusted_content", confidence="low",
                                     first_seen=m.get("timestamp"), last_seen=m.get("edited_timestamp") or m.get("timestamp"),
                                     provider_fields={"source": "discord_authorized", "channel_id": cid,
                                                      "untrusted_content": True}))
            meta = self._meta(result, query, channel_id=cid, message_count=len(obs))
            return self._make_result(query, observations=obs, status="ok", provider_meta=meta)
        if op == "channel_metadata":
            d = result.json_data if isinstance(result.json_data, dict) else {}
            value = {"channel_id": d.get("id") or cid, "name": _clip(d.get("name"), 150),
                     "type": d.get("type"), "guild_id": d.get("guild_id"), "topic_present": bool(d.get("topic")),
                     "nsfw": d.get("nsfw"), "classification": "authorized_social_osint",
                     "source": "Discord authorized API"}
            obs.append(self._obs(result, query, _pseudo("discord_channel", cid), "discord_channel_metadata", value,
                                 observation_type="enrichment", confidence="medium",
                                 provider_fields={"source": "discord_authorized"}))
            meta = self._meta(result, query, channel_id=cid)
            return self._make_result(query, observations=obs, status="ok", provider_meta=meta)
        raise AdapterError(f"discord_authorized: unhandled operation {op}")
