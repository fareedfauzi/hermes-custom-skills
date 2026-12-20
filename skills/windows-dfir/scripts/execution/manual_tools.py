#!/usr/bin/env python3
"""Manual-only tool exclusion helpers (Phase 5B).

Manual-only tools are administrative references. They are excluded from automatic
discovery, default reference loading, tool selection and automated execution.
The explicit MANUAL_ONLY registry remains the primary deny list; the Manual Tools
directory check is a second defense in depth.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

HERE = Path(__file__).resolve().parent
MANUAL_ONLY_PATH = HERE / "manual_only_tools.json"
LOCAL_MANIFEST = HERE / "manual_tools_manifest.json"
DEFAULT_MANUAL_ROOT = r"D:\DFIR-Tools\Manual Tools"


def manual_root() -> Path:
    return Path(os.environ.get("DFIR_MANUAL_TOOLS_ROOT", DEFAULT_MANUAL_ROOT))


def _norm(p) -> str:
    import ntpath
    import re
    s = str(p).replace("\\", "/")
    if re.match(r"^[A-Za-z]:/", s):
        return ntpath.normcase(ntpath.normpath(s))
    return os.path.normcase(os.path.abspath(s))


def is_under_manual_tools(path) -> bool:
    """True when path is inside the configured Manual Tools root (lexically)."""
    if not path:
        return False
    import ntpath
    target = _norm(path)
    root = _norm(manual_root())
    try:
        if ntpath.splitdrive(target)[0] or ntpath.splitdrive(root)[0]:
            return ntpath.commonpath([target, root]) == root
        return os.path.commonpath([target, root]) == root
    except ValueError:
        return False


def is_manual_tool(tool_id: str) -> bool:
    return tool_id in manual_ids()


def manual_ids() -> set[str]:
    if not MANUAL_ONLY_PATH.is_file():
        return set()
    try:
        data = json.loads(MANUAL_ONLY_PATH.read_text(encoding="utf-8-sig"))
        return {str(x.get("tool_id")) for x in data.get("tools", []) if x.get("tool_id")}
    except Exception:
        return set()


def load_manifest(path=None) -> dict:
    candidate = Path(path) if path else LOCAL_MANIFEST
    if not candidate.is_file():
        # On Windows the authoritative manifest lives at the Manual Tools root.
        candidate = manual_root() / "MANIFEST.json"
    if not candidate.is_file():
        return {}
    try:
        return json.loads(candidate.read_text(encoding="utf-8-sig"))
    except Exception:
        return {}


def exclusion_reason(path) -> str | None:
    if is_under_manual_tools(path):
        return "MANUAL_TOOLS_DIRECTORY_EXCLUDED"
    return None


def default_manual_reference() -> dict:
    """Administrative reference only; never used for automatic selection."""
    m = load_manifest()
    return {
        "schema": "windows-dfir.manual-tools-reference.v1",
        "root": str(manual_root()),
        "excluded_from": ["auto_discovery", "reference_loading", "tool_selection", "automated_execution"],
        "manifest_loaded": bool(m),
        "tools": m.get("tools", []),
        "shortcuts": m.get("shortcuts", []),
        "broken_references": m.get("broken_references", []),
    }
