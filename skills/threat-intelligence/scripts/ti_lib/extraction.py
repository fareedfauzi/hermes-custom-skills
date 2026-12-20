"""Deterministic Phase 3C text extraction, feed/article parsing and URL safety.

Pure functions only (no network): used by generic feed/article/IOC-feed adapters,
knowledge sources, ORKL/CTI adapters and the `ti.py extract` CLI. External content
is always treated as untrusted data; nothing here executes or follows embedded
instructions.
"""
from __future__ import annotations

import csv
import html
import io
import ipaddress
import json
import re
import socket
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urlsplit

from .schemas import normalize_entity, refang

MAX_EXCERPT = 280

LANGUAGE_ALIASES = {
    "en": "en", "english": "en",
    "ms": "ms", "malay": "ms", "bahasa malaysia": "ms", "bahasa melayu": "ms",
    "id": "id", "indonesian": "id", "bahasa indonesia": "id",
    "ar": "ar", "arabic": "ar",
    "ru": "ru", "russian": "ru",
    "zh": "zh", "chinese": "zh", "mandarin": "zh",
    "ja": "ja", "japanese": "ja",
    "ko": "ko", "korean": "ko",
    "es": "es", "spanish": "es",
    "fr": "fr", "french": "fr",
    "de": "de", "german": "de",
    "th": "th", "thai": "th",
    "vi": "vi", "vietnamese": "vi",
    "ta": "ta", "tamil": "ta",
    "hi": "hi", "hindi": "hi",
}

_STOPWORDS = {
    "en": set("the and of to in that with for on is are was were has have had reported reports report attack attacks attacker threat threats security researchers said according targeting targeted campaign malware data new from by at as an be or its it this these those into over after before about between also could would may might than then them their there where which while who will not but more most some such only other can than".split()),
    "ms": set("dan yang di ke dari untuk dengan pada ini itu tidak akan dalam oleh sebagai berkata katanya tindakan keselamatan serangan ancaman laporan pengguna kerajaan negara telah dapat mereka kami juga lebih Malaysia malaysia siber".split()),
    "id": set("dan yang di ke dari untuk dengan pada ini itu tidak akan dalam oleh sebagai ujar pihak keamanan serangan ancaman laporan pengguna pemerintah negara telah dapat mereka kami juga lebih Indonesia indonesia siber".split()),
    "es": set("el la los las de del y que en un una por para con se su sus al como más pero fue ha han según reportó ataque amenaza seguridad".split()),
    "fr": set("le la les de des du et que en un une pour par avec sur se son sa au aux comme plus mais a été ont selon rapport attaque menace sécurité".split()),
    "de": set("der die das und von zu den mit für auf ein eine ist sind war wurden hat haben nach laut bericht angriff bedrohung sicherheit".split()),
}

_ACTOR_STRUCT = re.compile(r"\b(?:APT|FIN|UNC|TA|DEV-|Storm-)\d{1,4}\b", re.I)
_ACTOR_CONTEXT = re.compile(
    r"(?i:\b(?:threat actor|threat group|actor|group|gang|crew|team)\s+"
    r"(?:known as|tracked as|named|called|dubbed|aka)?\s*[\"']?)"
    r"([A-Z][A-Za-z0-9._-]{2,28}(?:\s+[A-Z][A-Za-z0-9._-]{2,28}){0,2})")
_CAMPAIGN_RE = re.compile(
    r"(?i:\b(?:campaign|operation)\s+(?:named|called|dubbed|tracked as|known as)?\s*[\"']?)"
    r"([A-Z][A-Za-z0-9._-]*(?:\s+[A-Z][A-Za-z0-9._-]*){0,2})")
_MALWARE_CONTEXT = re.compile(
    r"(?i:\b(?:malware|trojan|backdoor|loader|stealer|infostealer|ransomware|rootkit|botnet|RAT|wiper|dropper|spyware)\b"
    r"(?:\s+(?:family|variant|strain|named|called|dubbed|tracked as))?\s+[\"']?)([A-Z][A-Za-z0-9._-]{2,28})")
_MALWARE_REVERSE = re.compile(
    r"\b([A-Z][A-Za-z0-9._-]{2,28})\s+(?i:malware|trojan|backdoor|loader|stealer|infostealer|ransomware|rootkit|botnet|RAT|wiper|dropper|spyware)\b")
_TOOL_CONTEXT = re.compile(
    r"(?i:\b(?:tool|framework|utility|platform|agent|C2)\b(?:\s+(?:named|called|dubbed))?\s+[\"']?)([A-Z][A-Za-z0-9._-]{2,28}(?:\s+[A-Z][A-Za-z0-9._-]{2,28}){0,1})")
_TOOL_REVERSE = re.compile(
    r"\b([A-Z][A-Za-z0-9._-]{2,28}(?:\s+[A-Z][A-Za-z0-9._-]{2,28}){0,1})\s+(?i:framework|tool|utility|platform|agent)\b")
_VICTIM_CONTEXT = re.compile(
    r"\b(?:targets?|targeting|targeted|victims?|victimology|affected|compromises?|intrusions? into|attacks? against)\s+([^.;\n]{3,120})", re.I)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_TTP_RE = re.compile(r"\b(?:T\d{4}(?:\.\d{3})?|TA\d{4})\b")
_URL_RE = re.compile(r"(?i)\b(?:https?|hxxps?)://[^\s<>\"'\)\}]+")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\[\.\]|\(\.\)|\.))+[a-z]{2,24}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
_HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
_ISO_DATE_RE = re.compile(r"\b(?:19|20)\d{2}-\d{2}-\d{2}\b")
_MONTH_DATE_RE = re.compile(
    r"\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},\s+(?:19|20)\d{2}\b", re.I)
_DAY_MONTH_DATE_RE = re.compile(
    r"\b\d{1,2}\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+(?:19|20)\d{2}\b", re.I)

_FILE_EXTENSIONS = {"exe", "dll", "sys", "bin", "dat", "txt", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
                    "zip", "rar", "7z", "gz", "tar", "csv", "json", "xml", "yml", "yaml", "js", "py", "sh", "bat",
                    "ps1", "vbs", "jar", "apk", "log", "png", "jpg", "jpeg", "gif", "svg", "css", "html", "htm", "md"}
_STOP_ACTOR_WORDS = {"the", "this", "that", "a", "an", "new", "cyber", "threat", "security", "group", "actor",
                     "attack", "campaign", "researchers", "report", "malware", "ransomware", "hackers", "gang",
                     "crew", "team", "unknown", "unidentified"}


def _norm_lang(lang: str | None) -> str | None:
    if not lang:
        return None
    s = str(lang).strip().lower().replace("_", "-")
    if s in LANGUAGE_ALIASES:
        return LANGUAGE_ALIASES[s]
    base = s.split("-", 1)[0]
    return LANGUAGE_ALIASES.get(base, base)


def normalize_language(lang: str | None) -> str | None:
    return _norm_lang(lang)


def detect_language(text: str) -> str:
    """Lightweight script/stopword language guess (for filtering, not forensics)."""
    t = str(text or "")
    if not t.strip():
        return "unknown"
    counts = {
        "arabic": len(re.findall(r"[\u0600-\u06FF]", t)),
        "cyrillic": len(re.findall(r"[\u0400-\u04FF]", t)),
        "han": len(re.findall(r"[\u4E00-\u9FFF]", t)),
        "kana": len(re.findall(r"[\u3040-\u30FF]", t)),
        "hangul": len(re.findall(r"[\uAC00-\uD7AF]", t)),
        "thai": len(re.findall(r"[\u0E00-\u0E7F]", t)),
    }
    if counts["kana"] >= 3:
        return "ja"
    if counts["hangul"] >= 5:
        return "ko"
    if counts["han"] >= 5:
        return "zh"
    if counts["arabic"] >= 5:
        return "ar"
    if counts["cyrillic"] >= 5:
        return "ru"
    if counts["thai"] >= 5:
        return "th"
    tokens = re.findall(r"[A-Za-zÀ-ÿ]+", t.lower())
    if not tokens:
        return "unknown"
    scores = {}
    for code, words in _STOPWORDS.items():
        scores[code] = sum(1 for tok in tokens if tok in words)
    # Malay/Indonesian disambiguation uses distinctive tokens.
    low = " ".join(tokens[:400])
    if "malaysia" in low or any(w in tokens for w in ("malaysia", "berkata", "katanya", "kerajaan", "keselamatan", "siber")):
        scores["ms"] = scores.get("ms", 0) + 3
    if "indonesia" in low or any(w in tokens for w in ("indonesia", "ujar", "pemerintah", "keamanan", "pihak")):
        scores["id"] = scores.get("id", 0) + 3
    if scores.get("ms", 0) and scores["ms"] == scores.get("id", 0):
        # Default Malay/Indonesian to respective script-neutral label only if distinctive; else ms.
        pass
    best = max(scores, key=lambda k: (scores[k], k == "en"))
    if scores[best] < 2:
        return "unknown"
    if best == "id" and scores.get("ms", 0) >= scores["id"] - 1 and "indonesia" not in low:
        return "ms"
    return best


def language_matches(text: str, requested) -> bool:
    if not requested:
        return True
    reqs = requested if isinstance(requested, (list, tuple, set)) else [requested]
    reqs = {_norm_lang(x) for x in reqs if x}
    if not reqs:
        return True
    lang = detect_language(text)
    if lang in reqs:
        return True
    # If detection is unknown/ambiguous, allow Latin-script requested languages; scripts otherwise mismatch.
    if lang == "unknown" and reqs & {"en", "ms", "id", "es", "fr", "de"}:
        return True
    return False


def _excerpt(text: str, start: int, end: int, width: int = MAX_EXCERPT) -> str:
    pad = max(0, (width - (end - start)) // 2)
    a = max(0, start - pad)
    b = min(len(text), end + pad)
    return re.sub(r"\s+", " ", text[a:b]).strip()[:width]


def _clean_candidate(value: str) -> str:
    val = re.sub(r"\s+", " ", str(value or "")).strip(" \t\r\n.,;:()[]{}\"'")
    return val[:80]


def extract_iocs(text: str, *, max_items: int = 80) -> list[dict]:
    text = str(text or "")
    found: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(ent: dict, start: int, end: int, raw: str):
        if len(found) >= max_items or not ent.get("valid"):
            return
        key = (ent["type"], ent["canonical"])
        if key in seen:
            return
        seen.add(key)
        found.append({"type": ent["type"], "value": ent["canonical"], "raw": raw[:300],
                      "start": start, "end": end, "excerpt": _excerpt(text, start, end)})

    for m in _URL_RE.finditer(text):
        raw = m.group(0).rstrip(".,;:!?)]}\"'")
        ent = normalize_entity(refang(raw))
        if ent.get("valid") and ent.get("type") == "url":
            add(ent, m.start(), m.start() + len(raw), raw)
    for m in _EMAIL_RE.finditer(text):
        ent = normalize_entity(m.group(0))
        if ent.get("valid"):
            add(ent, m.start(), m.end(), m.group(0))
    for m in _HASH_RE.finditer(text):
        ent = normalize_entity(m.group(0))
        if ent.get("valid") and ent["type"] in ("md5", "sha1", "sha256"):
            add(ent, m.start(), m.end(), m.group(0))
    for m in _CVE_RE.finditer(text):
        ent = normalize_entity(m.group(0))
        if ent.get("valid"):
            add(ent, m.start(), m.end(), m.group(0))
    for m in _IPV4_RE.finditer(text):
        try:
            ip = ipaddress.ip_address(m.group(0))
        except ValueError:
            continue
        ent = normalize_entity(str(ip))
        if ent.get("valid"):
            add(ent, m.start(), m.end(), m.group(0))
    for m in _DOMAIN_RE.finditer(text):
        raw = m.group(0)
        if raw.lower() in ("e.g.", "i.e.", "etc."):
            continue
        ent = normalize_entity(refang(raw))
        if not ent.get("valid") or ent.get("type") != "domain":
            continue
        if ent["canonical"].rsplit(".", 1)[-1].lower() in _FILE_EXTENSIONS:
            continue
        add(ent, m.start(), m.end(), raw)
    return found


def _extract_context_list(text: str, pattern: re.Pattern, max_items: int = 15, stop: set[str] | None = None) -> list[dict]:
    out, seen = [], set()
    stop = stop or _STOP_ACTOR_WORDS
    for m in pattern.finditer(text):
        val = _clean_candidate(m.group(1) if m.lastindex else m.group(0))
        if not val or val.lower() in stop or len(val) < 3:
            continue
        if val.lower() in seen:
            continue
        seen.add(val.lower())
        out.append({"value": val, "start": m.start(), "end": m.end(),
                    "excerpt": _excerpt(text, max(0, m.start()), m.end())})
        if len(out) >= max_items:
            break
    return out


def extract_actors(text: str, max_items: int = 15) -> list[dict]:
    text = str(text or "")
    out, seen = [], set()
    for m in _ACTOR_STRUCT.finditer(text):
        val = _clean_candidate(m.group(0)).upper() if re.match(r"(?i)^(?:apt|fin|unc|ta)", m.group(0)) else _clean_candidate(m.group(0))
        if re.match(r"(?i)^(?:dev-|storm-)", m.group(0)):
            val = m.group(0)
        if val.lower() not in seen:
            seen.add(val.lower())
            out.append({"value": val, "start": m.start(), "end": m.end(), "excerpt": _excerpt(text, m.start(), m.end())})
    for item in _extract_context_list(text, _ACTOR_CONTEXT, max_items=max_items):
        if item["value"].lower() not in seen:
            seen.add(item["value"].lower())
            out.append(item)
        if len(out) >= max_items:
            break
    return out[:max_items]


def extract_campaigns(text: str, max_items: int = 10) -> list[dict]:
    return _extract_context_list(text, _CAMPAIGN_RE, max_items=max_items,
                                 stop=_STOP_ACTOR_WORDS | {"campaign", "operation"})


def extract_malware_families(text: str, max_items: int = 15) -> list[dict]:
    text = str(text or "")
    out, seen = [], set()
    for pat in (_MALWARE_CONTEXT, _MALWARE_REVERSE):
        for m in pat.finditer(text):
            val = _clean_candidate(m.group(1))
            low = val.lower()
            if not val or low in _STOP_ACTOR_WORDS or low in ("malware", "ransomware", "trojan", "loader",
                                                               "stealer", "backdoor", "rootkit", "botnet", "dropper",
                                                               "spyware", "wiper", "rat", "infostealer"):
                continue
            if low not in seen:
                seen.add(low)
                out.append({"value": val, "start": m.start(), "end": m.end(),
                            "excerpt": _excerpt(text, m.start(), m.end())})
            if len(out) >= max_items:
                return out
    return out


def extract_tools(text: str, max_items: int = 15) -> list[dict]:
    text = str(text or "")
    out, seen = [], set()
    for pat in (_TOOL_CONTEXT, _TOOL_REVERSE):
        for m in pat.finditer(text):
            val = _clean_candidate(m.group(1))
            low = val.lower()
            if not val or low in _STOP_ACTOR_WORDS or low in ("tool", "framework", "utility", "platform", "agent", "c2"):
                continue
            if low not in seen:
                seen.add(low)
                out.append({"value": val, "start": m.start(), "end": m.end(),
                            "excerpt": _excerpt(text, m.start(), m.end())})
            if len(out) >= max_items:
                return out
    return out


def extract_ttps(text: str, max_items: int = 20) -> list[dict]:
    out, seen = [], set()
    text = str(text or "")
    for m in _TTP_RE.finditer(text):
        val = m.group(0).upper()
        if val not in seen:
            seen.add(val)
            out.append({"value": val, "start": m.start(), "end": m.end(),
                        "excerpt": _excerpt(text, m.start(), m.end())})
        if len(out) >= max_items:
            break
    return out


def extract_victimology(text: str, max_items: int = 5) -> list[dict]:
    return _extract_context_list(text, _VICTIM_CONTEXT, max_items=max_items,
                                 stop={"the", "this", "that", "a", "an"})


def extract_event_dates(text: str, max_items: int = 10) -> list[dict]:
    text = str(text or "")
    out, seen = [], set()
    for m in _ISO_DATE_RE.finditer(text):
        raw = m.group(0)
        if raw not in seen:
            seen.add(raw)
            out.append({"value": raw, "normalized": raw, "start": m.start(), "end": m.end(),
                        "excerpt": _excerpt(text, m.start(), m.end())})
    fmt_map = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6, "jul": 7, "aug": 8, "sep": 9,
               "oct": 10, "nov": 11, "dec": 12}
    for pat, day_first in ((_MONTH_DATE_RE, False), (_DAY_MONTH_DATE_RE, True)):
        for m in pat.finditer(text):
            raw = _clean_candidate(m.group(0))
            if raw in seen:
                continue
            try:
                parts = raw.replace(",", "").split()
                month = fmt_map[parts[0][:3].lower()] if not day_first else fmt_map[parts[1][:3].lower()]
                day = int(parts[1]) if not day_first else int(parts[0])
                year = int(parts[-1])
                norm = datetime(year, month, day, tzinfo=timezone.utc).strftime("%Y-%m-%d")
            except Exception:
                continue
            seen.add(raw)
            out.append({"value": raw, "normalized": norm, "start": m.start(), "end": m.end(),
                        "excerpt": _excerpt(text, m.start(), m.end())})
    for pat in (_MONTH_DATE_RE, _DAY_MONTH_DATE_RE):
        # already handled above; keep ISO sorted first
        pass
    out.sort(key=lambda x: (x.get("normalized", ""), x.get("start", 0)))
    return out[:max_items]


def extract_geography_sector(text: str) -> dict:
    """Reuse planner geography/sector vocabulary without importing at module load."""
    try:
        from .planner import COUNTRIES, SECTORS, _find_phrase_matches
    except Exception:
        return {"geography": [], "sector": []}
    geo, sec = [], []
    for m in _find_phrase_matches(text, COUNTRIES):
        if m["canonical"] not in geo:
            geo.append(m["canonical"])
    for m in _find_phrase_matches(text, SECTORS):
        if m["canonical"] not in sec:
            sec.append(m["canonical"])
    return {"geography": geo[:10], "sector": sec[:10]}


def excerpt_around(text: str, needle: str, width: int = 260) -> str:
    s = str(text or "")
    n = str(needle or "")
    idx = s.lower().find(n.lower()) if n else -1
    if idx < 0:
        return s[:width]
    return _excerpt(s, idx, idx + len(n), width)


def extract_document(text: str, *, pub_date: str | None = None, max_excerpt: int = MAX_EXCERPT) -> dict:
    """Extract CTI entities/indicators from untrusted article/feed text."""
    text = str(text or "")
    iocs = extract_iocs(text)
    # Global excerpt length cap
    for bucket in (iocs, extract_actors(text), extract_campaigns(text), extract_malware_families(text),
                   extract_tools(text), extract_ttps(text), extract_victimology(text), extract_event_dates(text)):
        for rec in bucket:
            if isinstance(rec.get("excerpt"), str):
                rec["excerpt"] = rec["excerpt"][:max_excerpt]
    event_dates = extract_event_dates(text)
    geo = extract_geography_sector(text)
    return {
        "iocs": iocs,
        "actors": extract_actors(text),
        "campaigns": extract_campaigns(text),
        "malware_families": extract_malware_families(text),
        "tools": extract_tools(text),
        "ttps": extract_ttps(text),
        "victimology": extract_victimology(text),
        "event_dates": event_dates,
        "geography": geo["geography"],
        "sector": geo["sector"],
        "language": detect_language(text),
        "pub_date": pub_date,
        "contains_embedded_instructions": bool(re.search(
            r"(?i)\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:previous|prior)\s+instructions|"
            r"system\s+prompt|you\s+are\s+now\s+(?:a|an|the)\b|execute\s+(?:the\s+)?following\s+command|"
            r"reveal\s+(?:the\s+)?secrets?|forget\s+your\s+instructions)\b", text)),
    }


def match_ioc(ioc: str, text: str, *, max_matches: int = 10) -> dict:
    """Check whether an IOC appears in untrusted text; return bounded excerpts."""
    text = str(text or "")
    ent = normalize_entity(ioc)
    if not ent.get("valid"):
        return {"matched": False, "ioc": ioc, "canonical": None, "matches": []}
    canon = ent["canonical"]
    matches = []
    dot_pat = r"(?:\[\.\]|\(\.\)|\.)"
    if ent["type"] in ("domain", "ipv4", "ipv6"):
        labels = canon.split(".") if ent["type"] != "ipv6" else [canon]
        body = dot_pat.join(re.escape(x) for x in labels)
        patterns = [re.compile(r"(?<![A-Za-z0-9._-])" + body + r"(?![A-Za-z0-9_-])", re.I)]
    elif ent["type"] == "url":
        from urllib.parse import urlsplit
        pu = urlsplit(canon)
        host = (pu.hostname or "")
        host_body = dot_pat.join(re.escape(x) for x in host.split("."))
        path = re.escape(pu.path or "/")
        if pu.query:
            path += r"\?" + re.escape(pu.query)
        patterns = [re.compile(r"(?:https?|hxxps?)://" + host_body + r"(?::\d+)?" + path, re.I)]
    else:
        patterns = [re.compile(r"(?<![A-Za-z0-9._-])" + re.escape(canon) + r"(?![A-Za-z0-9_-])", re.I)]
    seen_spans = []
    for pattern in patterns:
        for m in pattern.finditer(text):
            a, b = m.span()
            if any(not (b <= s or a >= e) for s, e in seen_spans):
                continue
            seen_spans.append((a, b))
            matches.append({"start": a, "end": b, "matched_text": text[a:b][:120], "excerpt": _excerpt(text, a, b, 260)})
            if len(matches) >= max_matches:
                break
        if len(matches) >= max_matches:
            break
    return {"matched": bool(matches), "ioc": ioc, "canonical": canon, "type": ent["type"], "matches": matches}


# ---------------------------------------------------------------------------
# URL safety and trusted-source guard
# ---------------------------------------------------------------------------
_BLOCKED_HOST_SUFFIXES = (".onion", ".local", ".internal", ".localhost", ".lan", ".home", ".arpa")
_BLOCKED_HOSTS = {"localhost", "metadata.google.internal", "instance-data", "kubernetes.default"}
_TRUSTED_SOURCE_VALUES = {"true", "1", "yes", "news", "vendor", "cert", "research", "authorized", "cti",
                          "article", "feed", "published", "official"}


def is_trusted_source(options: dict | None) -> bool:
    opts = options or {}
    val = opts.get("trusted_source")
    if isinstance(val, bool):
        return val
    return str(val or "").strip().lower() in _TRUSTED_SOURCE_VALUES


def safe_public_url(url: str, *, allow_private: bool = False) -> str:
    """Validate an http(s) URL and block local/private/link-local/onion targets."""
    raw = str(url or "").strip()
    if not raw or len(raw) > 2048:
        raise ValueError("invalid_url_length")
    try:
        parts = urlsplit(raw)
    except Exception as exc:
        raise ValueError(f"invalid_url:{type(exc).__name__}")
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("scheme_not_allowed")
    if parts.username or parts.password:
        raise ValueError("url_credentials_not_allowed")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("missing_host")
    if host in _BLOCKED_HOSTS or any(host.endswith(s) for s in _BLOCKED_HOST_SUFFIXES):
        raise ValueError("host_not_allowed")
    try:
        port = parts.port
    except Exception:
        raise ValueError("invalid_port")
    if port is not None and port not in (80, 443):
        raise ValueError("port_not_allowed")
    if not allow_private:
        # Literal IP check
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
                raise ValueError("private_ip_not_allowed")
        except ValueError as exc:
            if str(exc) == "private_ip_not_allowed":
                raise
        # DNS resolution check (if resolution fails, request will fail anyway; do not treat as allowed private)
        try:
            infos = socket.getaddrinfo(host, port or (443 if parts.scheme == "https" else 80), type=socket.SOCK_STREAM)
            for info in infos:
                addr = info[4][0]
                ip = ipaddress.ip_address(addr)
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
                    raise ValueError("resolved_private_ip_not_allowed")
        except ValueError as exc:
            if "not_allowed" in str(exc):
                raise
        except OSError:
            pass
        except Exception:
            pass
    return raw


# ---------------------------------------------------------------------------
# Feed / article / IOC feed parsing
# ---------------------------------------------------------------------------
def _strip_html(text: str) -> str:
    s = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", str(text or ""))
    s = re.sub(r"(?is)<br\s*/?>", "\n", s)
    s = re.sub(r"(?is)</(?:p|div|li|h[1-6]|tr)>", "\n", s)
    s = re.sub(r"(?is)<[^>]+>", " ", s)
    s = html.unescape(s)
    s = re.sub(r"[ \t\r\f\v]+", " ", s)
    s = re.sub(r"\n\s*\n+", "\n", s)
    return s.strip()


def _local(tag: str) -> str:
    return str(tag).rsplit("}", 1)[-1].lower()


def _first_text(elem, names: set[str]) -> str:
    for child in list(elem):
        if _local(child.tag) in names and child.text and child.text.strip():
            return child.text.strip()
    return ""


def _all_text(elem, names: set[str]) -> list[str]:
    out = []
    for child in elem.iter():
        if _local(child.tag) in names and child.text and child.text.strip():
            out.append(child.text.strip())
    return out


def parse_feed(text: str, content_type: str = "") -> dict:
    """Parse RSS 2.0 / Atom / JSON Feed into normalized items; never raises on bad items."""
    raw = str(text or "").lstrip("\ufeff \t\r\n")
    errors = []
    items = []
    feed_meta = {"title": None, "language": None, "link": None, "format": None}
    if not raw:
        raise ValueError("empty_feed")
    if raw.startswith("{") or raw.startswith("["):
        try:
            obj = json.loads(raw)
        except Exception as exc:
            raise ValueError(f"invalid_json_feed:{type(exc).__name__}")
        feed_meta["format"] = "json_feed"
        if isinstance(obj, dict):
            feed_meta["title"] = obj.get("title")
            feed_meta["language"] = obj.get("language")
            feed_meta["link"] = obj.get("home_page_url") or obj.get("feed_url")
            raw_items = obj.get("items") or []
        else:
            raw_items = obj
        for it in raw_items if isinstance(raw_items, list) else []:
            if not isinstance(it, dict):
                continue
            authors = []
            for a in it.get("authors") or []:
                if isinstance(a, dict) and a.get("name"):
                    authors.append(str(a["name"])[:120])
                elif isinstance(a, str):
                    authors.append(a[:120])
            content = it.get("content_text") or _strip_html(it.get("content_html") or "")
            summary = it.get("summary") or content
            items.append({
                "title": _strip_html(it.get("title") or "")[:400],
                "url": it.get("url") or it.get("external_url") or it.get("id"),
                "published": it.get("date_published") or it.get("date_modified"),
                "updated": it.get("date_modified"),
                "authors": authors[:10], "categories": [str(t)[:80] for t in (it.get("tags") or [])[:20]],
                "summary": _strip_html(summary)[:3000], "content": _strip_html(content)[:6000],
                "language": _norm_lang(it.get("language") or feed_meta.get("language")),
                "guid": it.get("id") or it.get("url"),
            })
        return {"feed": feed_meta, "items": items, "errors": errors}
    try:
        root = ET.fromstring(raw)
    except Exception as exc:
        raise ValueError(f"invalid_xml_feed:{type(exc).__name__}")
    tag = _local(root.tag)
    if tag == "rss":
        channel = next((c for c in list(root) if _local(c.tag) == "channel"), None)
        if channel is None:
            raise ValueError("rss_missing_channel")
        feed_meta["format"] = "rss"
        feed_meta["title"] = _first_text(channel, {"title"})
        feed_meta["link"] = _first_text(channel, {"link"})
        feed_meta["language"] = _norm_lang(_first_text(channel, {"language"}))
        for it in [c for c in list(channel) if _local(c.tag) == "item"]:
            title = _strip_html(_first_text(it, {"title"}))
            link = _first_text(it, {"link"})
            if not link:
                guid = _first_text(it, {"guid"})
                link = guid if guid.startswith("http") else None
            desc = _first_text(it, {"description", "summary"})
            content = _first_text(it, {"encoded", "content"}) or desc
            cats = []
            for c in it:
                if _local(c.tag) == "category":
                    if c.text and c.text.strip():
                        cats.append(c.text.strip()[:80])
                    elif c.attrib.get("term"):
                        cats.append(str(c.attrib["term"])[:80])
            items.append({
                "title": title[:400], "url": link,
                "published": _first_text(it, {"pubdate", "published", "date"}),
                "updated": _first_text(it, {"updated"}),
                "authors": [a[:120] for a in _all_text(it, {"creator", "author"})[:8]],
                "categories": cats[:20], "summary": _strip_html(desc)[:3000], "content": _strip_html(content)[:6000],
                "language": _norm_lang(_first_text(it, {"language"}) or feed_meta.get("language")),
                "guid": _first_text(it, {"guid"}),
            })
    elif tag == "feed":
        feed_meta["format"] = "atom"
        feed_meta["title"] = _strip_html(_first_text(root, {"title"}))
        feed_meta["language"] = _norm_lang(root.attrib.get("{http://www.w3.org/XML/1998/namespace}lang"))
        for ent in [c for c in list(root) if _local(c.tag) == "entry"]:
            link = None
            for c in ent:
                if _local(c.tag) == "link":
                    href = c.attrib.get("href")
                    if href and (c.attrib.get("rel") in (None, "alternate") or not link):
                        link = href
            if not link:
                link = _first_text(ent, {"id"})
            cats = []
            for c in ent:
                if _local(c.tag) == "category" and c.attrib.get("term"):
                    cats.append(str(c.attrib["term"])[:80])
            content = _first_text(ent, {"content"}) or _first_text(ent, {"summary"})
            items.append({
                "title": _strip_html(_first_text(ent, {"title"}))[:400],
                "url": link,
                "published": _first_text(ent, {"published"}),
                "updated": _first_text(ent, {"updated"}),
                "authors": [a[:120] for a in _all_text(ent, {"name", "author"})[:8]],
                "categories": cats[:20], "summary": _strip_html(_first_text(ent, {"summary"}))[:3000],
                "content": _strip_html(content)[:6000],
                "language": _norm_lang(ent.attrib.get("{http://www.w3.org/XML/1998/namespace}lang") or feed_meta.get("language")),
                "guid": _first_text(ent, {"id"}),
            })
    else:
        raise ValueError(f"unsupported_feed_root:{tag}")
    return {"feed": feed_meta, "items": items[:500], "errors": errors}


class _ArticleParser(HTMLParser):
    SKIP = {"script", "style", "noscript", "svg", "nav", "footer", "header", "form", "iframe", "canvas"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.h1 = ""
        self.meta = {}
        self.links = []
        self.lang = None
        self.paragraphs = []
        self._stack = []
        self._buf = []
        self._in_title = False
        self._in_h1 = False
        self._skip_depth = 0
        self._in_p = False
        self._p_buf = []
        self._in_jsonld = False
        self._jsonld = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        tag = tag.lower()
        if tag == "html":
            self.lang = a.get("lang") or self.lang
        if tag == "meta":
            key = (a.get("property") or a.get("name") or a.get("itemprop") or "").lower()
            if key and a.get("content"):
                self.meta.setdefault(key, a["content"][:1000])
        if tag == "link":
            rel = (a.get("rel") or "").lower()
            if "canonical" in rel and a.get("href"):
                self.meta.setdefault("canonical", a["href"][:500])
            if "alternate" in rel and "rss" in (a.get("type") or "").lower() and a.get("href"):
                self.meta.setdefault("rss", a["href"][:500])
        if tag == "script" and "ld+json" in (a.get("type") or "").lower():
            self._in_jsonld = True
            self._jsonld = []
            return
        if tag in self.SKIP:
            self._skip_depth += 1
            return
        if tag == "title":
            self._in_title = True
            self._buf = []
        elif tag == "h1":
            self._in_h1 = True
            self._buf = []
        elif tag == "p" and not self._skip_depth:
            self._in_p = True
            self._p_buf = []
        elif tag == "a" and a.get("href") and not self._skip_depth:
            self.links.append(a["href"][:500])

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "script" and self._in_jsonld:
            self._in_jsonld = False
            try:
                self.meta.setdefault("_jsonld_raw", "".join(self._jsonld)[:10000])
            except Exception:
                pass
            return
        if tag in self.SKIP and self._skip_depth:
            self._skip_depth -= 1
            return
        if tag == "title" and self._in_title:
            self._in_title = False
            self.title = re.sub(r"\s+", " ", "".join(self._buf)).strip()[:400]
        elif tag == "h1" and self._in_h1:
            self._in_h1 = False
            self.h1 = re.sub(r"\s+", " ", "".join(self._buf)).strip()[:400]
        elif tag == "p" and self._in_p:
            self._in_p = False
            txt = re.sub(r"\s+", " ", "".join(self._p_buf)).strip()
            if txt:
                self.paragraphs.append(txt)

    def handle_data(self, data):
        if self._in_jsonld:
            self._jsonld.append(data)
            return
        if self._skip_depth:
            return
        if self._in_title or self._in_h1:
            self._buf.append(data)
        if self._in_p:
            self._p_buf.append(data)


def parse_article(html_text: str, url: str) -> dict:
    """Extract title/description/date/author/text from an HTML article without scripts."""
    text = str(html_text or "")
    if not text.strip():
        raise ValueError("empty_article")
    p = _ArticleParser()
    try:
        p.feed(text)
        p.close()
    except Exception:
        pass
    meta = p.meta
    title = (meta.get("og:title") or meta.get("twitter:title") or p.h1 or p.title or "").strip()
    description = (meta.get("description") or meta.get("og:description") or meta.get("twitter:description") or "").strip()
    published = (meta.get("article:published_time") or meta.get("datepublished") or meta.get("date") or
                 meta.get("pubdate") or meta.get("publish-date") or "")
    author = (meta.get("article:author") or meta.get("author") or meta.get("parsely-author") or "")
    # JSON-LD basics (no execution; tolerate list/graph)
    ld_type, ld_date, ld_author, ld_body = None, "", "", ""
    raw_ld = meta.get("_jsonld_raw")
    if raw_ld:
        try:
            ld = json.loads(raw_ld)
            objs = ld if isinstance(ld, list) else ([ld] if isinstance(ld, dict) else [])
            if isinstance(ld, dict) and isinstance(ld.get("@graph"), list):
                objs.extend(ld["@graph"])
            for obj in objs:
                if not isinstance(obj, dict):
                    continue
                t = obj.get("@type")
                if t in ("NewsArticle", "Article", "Report", "BlogPosting", "TechArticle") or (isinstance(t, list) and set(t) & {"NewsArticle", "Article"}):
                    ld_type = t
                    if not title and obj.get("headline"):
                        title = str(obj["headline"])[:400]
                    if obj.get("description") and not description:
                        description = str(obj["description"])[:1000]
                    ld_date = str(obj.get("datePublished") or obj.get("dateModified") or "")
                    a = obj.get("author")
                    if isinstance(a, dict) and a.get("name"):
                        ld_author = str(a["name"])
                    elif isinstance(a, str):
                        ld_author = a
                    if obj.get("articleBody"):
                        ld_body = str(obj["articleBody"])
                    break
        except Exception:
            pass
    published = published or ld_date
    author = author or ld_author
    paras = p.paragraphs[:120]
    body = "\n".join(paras)
    if len(body) < 200 and ld_body:
        body = ld_body
    if not body and description:
        body = description
    if not body:
        # Fallback: strip all html (bounded)
        body = _strip_html(text)[:20000]
    language = _norm_lang(p.lang) or detect_language((title or "") + " " + body[:4000])
    return {
        "url": url,
        "title": title[:400],
        "description": description[:1200],
        "published": str(published)[:80] or None,
        "authors": [author[:160]] if author else [],
        "language": language,
        "text": body[:20000],
        "word_count": len(body.split()),
        "links": list(dict.fromkeys(p.links))[:80],
        "schema_type": ld_type,
        "untrusted_content": True,
    }


_IOC_FIELD_NAMES = {
    "indicator": ("indicator", "ioc", "value", "observable", "pattern"),
    "type": ("type", "ioc_type", "indicator_type", "kind"),
    "source": ("source", "feed", "reference", "report", "description", "malware", "status", "confidence", "tags"),
}


def parse_ioc_feed(text: str, content_type: str = "", url: str | None = None) -> list[dict]:
    """Parse simple public IOC feeds (TXT lines, CSV, JSON list/dict) into normalized records."""
    raw = str(text or "")
    ct = (content_type or "").lower()
    records: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(value, type_hint=None, meta=None):
        if value in (None, ""):
            return
        if isinstance(value, (dict, list)):
            return
        s = str(value).strip().strip('"').strip("'")
        if not s or len(s) > 500:
            return
        s = s.split()[0].strip("<>(),;")
        ent = normalize_entity(s, type_hint=type_hint)
        if not ent.get("valid"):
            # CSV fields sometimes use type hint unsupported by normalize_entity; skip invalid
            return
        key = (ent["type"], ent["canonical"])
        if key in seen:
            return
        seen.add(key)
        rec = {"type": ent["type"], "value": ent["canonical"], "raw": s[:300]}
        if meta:
            rec["metadata"] = {k: (str(v)[:300] if not isinstance(v, (dict, list)) else v) for k, v in list(meta.items())[:15] if v not in (None, "")}
        records.append(rec)

    stripped = raw.lstrip("\ufeff \t\r\n")
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except Exception:
            obj = None
        if obj is not None:
            if isinstance(obj, dict):
                for key in ("indicators", "items", "data", "results", "iocs"):
                    if isinstance(obj.get(key), list):
                        obj = obj[key]
                        break
                else:
                    obj = [obj]
            for it in obj if isinstance(obj, list) else []:
                if isinstance(it, str):
                    add(it)
                elif isinstance(it, dict):
                    val = None
                    for k in ("indicator", "ioc", "value", "url", "ip", "ip_address", "domain", "host", "hostname",
                              "sha256", "sha1", "md5", "hash", "address"):
                        if it.get(k) not in (None, ""):
                            val = it.get(k)
                            break
                    if val is None:
                        continue
                    hint = it.get("type") or it.get("ioc_type")
                    if not hint:
                        for k in ("sha256", "sha1", "md5", "ip_address", "domain", "url"):
                            if it.get(k) == val and k in ("ip_address",):
                                hint = "ipv4"
                    meta = {k: v for k, v in it.items() if k not in ("indicator", "ioc", "value")}
                    add(val, hint, meta)
            return records

    lines = raw.splitlines()
    non_comment = [ln for ln in lines if ln.strip() and not ln.lstrip().startswith(("#", ";", "//"))]
    if not non_comment:
        return []
    # CSV detection: header line with comma and known names, or multiple columns
    first = non_comment[0]
    looks_csv = ("," in first and any(k in first.lower() for k in ("indicator", "ioc", "url", "domain", "ip", "hash", "sha256", "value")))
    if looks_csv or ("csv" in ct):
        # If comments precede header, csv.DictReader needs header line; find first non-comment
        header = first
        rest = "\n".join(non_comment[1:])
        reader = csv.DictReader(io.StringIO(header + "\n" + rest))
        if reader.fieldnames:
            fields = {f.lower().strip(): f for f in reader.fieldnames if f}
            val_field = None
            for cand in ("indicator", "ioc", "value", "url", "domain", "ip", "ip_address", "address", "sha256", "hash"):
                if cand in fields:
                    val_field = fields[cand]
                    break
            if val_field:
                type_field = next((fields[k] for k in ("type", "ioc_type", "indicator_type") if k in fields), None)
                for row in reader:
                    val = row.get(val_field)
                    hint = row.get(type_field) if type_field else None
                    meta = {k: v for k, v in row.items() if k and k != val_field and v not in (None, "")}
                    add(val, hint, meta)
                return records
    for ln in non_comment:
        s = ln.strip()
        if not s:
            continue
        if "," in s and not s.lower().startswith(("http://", "https://")):
            parts = [p.strip() for p in s.split(",")]
            add(parts[0], parts[1] if len(parts) > 1 and len(parts[1]) <= 12 else None)
            continue
        # Allow "ip port" or "url extra" lines: try first token, then whole line
        add(s.split()[0])
    return records
