#!/usr/bin/env python3
"""Allowlisted forensic tool adapters for dfir_exec.py.

No adapter accepts arbitrary executable paths, shell commands or free-form argv.
Each adapter has typed options and builds an argv list; input/output paths are
supplied by the execution engine after case/evidence validation.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

RISK_FLAGS = ("live_collection", "elevation", "destructive", "security_configuration_change")

def _spec(kind="str", **kw):
    d = {"type": kind}
    d.update(kw)
    return d

ADAPTERS = {
    "hashdeep": {
        "tool_id": "hashdeep",
        "display_name": "hashdeep",
        "category": "File hashing and integrity",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\hashdeep\hashdeep64.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "stdout",
    },
    "ssdeep": {
        "tool_id": "ssdeep",
        "display_name": "ssdeep",
        "category": "Fuzzy hashing",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\ssdeep\ssdeep.exe"],
        "dependencies": [r"D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\ssdeep\fuzzy.dll"],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "stdout",
    },
    "trid": {
        "tool_id": "trid",
        "display_name": "TrID",
        "category": "File type identification",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\TrID\trid.exe"],
        "dependencies": [r"D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\TrID\triddefs.trd"],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "stdout",
    },
    "exiftool": {
        "tool_id": "exiftool",
        "display_name": "ExifTool",
        "category": "Metadata extraction",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"C:\Program Files\ShareX\exiftool.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "stdout",
    },
    "7-zip": {
        "tool_id": "7-zip",
        "display_name": "7-Zip",
        "category": "Archive inspection",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"C:\Program Files\7-Zip\7z.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "stdout",
    },
    "strings": {
        "tool_id": "strings",
        "display_name": "Strings",
        "category": "String extraction",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [
            r"D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\strings64.exe",
            r"C:\msys64\mingw32\bin\strings.exe",
        ],
        "dependencies": [],
        "options": {"min_length": _spec("int", default=4, minimum=4, maximum=20)},
        "success_exit_codes": [0],
        "outputs": "stdout",
    },
    "pdfid": {
        "tool_id": "pdfid",
        "display_name": "PDFiD",
        "category": "Document keyword scanning",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\14-Email-and-Document-Forensics\PDFiD\.venv\Scripts\python.exe"],
        "argv_prefix": [r"D:\DFIR-Tools\14-Email-and-Document-Forensics\PDFiD\.venv\Scripts\python.exe", r"D:\DFIR-Tools\14-Email-and-Document-Forensics\PDFiD\pdfid.py"],
        "dependencies": [r"D:\DFIR-Tools\14-Email-and-Document-Forensics\PDFiD\pdfid.py"],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "stdout",
    },
    "oledump": {
        "tool_id": "oledump",
        "display_name": "oledump",
        "category": "OLE document inspection",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\14-Email-and-Document-Forensics\oledump\.venv\Scripts\python.exe"],
        "argv_prefix": [r"D:\DFIR-Tools\14-Email-and-Document-Forensics\oledump\.venv\Scripts\python.exe", r"D:\DFIR-Tools\14-Email-and-Document-Forensics\oledump\oledump.py"],
        "dependencies": [r"D:\DFIR-Tools\14-Email-and-Document-Forensics\oledump\oledump.py"],
        "options": {},
        # oledump.py 0.0.85 OLESub()-for-jsonoutput returns (1, 0) even when valid JSON is emitted;
        # accept 0/1 and rely on the JSON parser/workflow to reject invalid output.
        "success_exit_codes": [0, 1],
        "outputs": "stdout",
    },
    "ripgrep": {
        "tool_id": "ripgrep",
        "display_name": "ripgrep",
        "category": "Text and log search",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"C:\Program Files\Microsoft VS Code\resources\app\node_modules\@vscode\ripgrep\bin\rg.exe"],
        "dependencies": [],
        "options": {"pattern": _spec("str", required=True, min_length=1, max_length=256)},
        "success_exit_codes": [0, 1],  # 1 = no matches, a valid search result
        "outputs": "stdout",
    },
    "tshark": {
        "tool_id": "tshark",
        "display_name": "TShark",
        "category": "Network forensics",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"C:\Program Files\Wireshark\tshark.exe"],
        "dependencies": [],
        "options": {"display_filter": _spec("str", required=False, default="", min_length=1, max_length=256, allowed_chars="A-Za-z0-9_.:=!<>() &|\\-")},
        "success_exit_codes": [0],
        "outputs": "stdout",
    },
    "evtxecmd": {
        "tool_id": "evtxecmd",
        "display_name": "EvtxECmd",
        "category": "Windows Event Log parsing",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\EvtxECmd\EvtxECmd.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "csv",
        "cwd_mode": "tool_dir",
    },
    "regripper": {
        "tool_id": "regripper",
        "display_name": "RegRipper (rip.exe)",
        "category": "Registry analysis",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\RegRipper3.0-master\rip.exe"],
        "dependencies": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\RegRipper3.0-master\plugins"],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "stdout",
        "cwd_mode": "tool_dir",
    },
    "mftecmd": {
        "tool_id": "mftecmd",
        "display_name": "MFTECmd",
        "category": "Filesystem metadata analysis",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\MFTECmd.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "csv",
    },
    "pecmd": {
        "tool_id": "pecmd",
        "display_name": "PECmd",
        "category": "Program execution artifacts",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\PECmd.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "csv",
    },
    "lecmd": {
        "tool_id": "lecmd",
        "display_name": "LECmd",
        "category": "Shell link artifacts",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\LECmd.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "json",
    },
    "jlecmd": {
        "tool_id": "jlecmd",
        "display_name": "JLECmd",
        "category": "Jump List artifacts",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\JLECmd.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "json",
    },
    "wxtcmd": {
        "tool_id": "wxtcmd",
        "display_name": "WxTCmd",
        "category": "User activity timelines",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\WxTCmd.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "csv",
    },
    "volatility-3": {
        "tool_id": "volatility-3",
        "display_name": "Volatility 3",
        "category": "Memory forensics",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"C:\Users\<USER>\AppData\Local\Programs\Python\Python311\Scripts\vol.exe"],
        "dependencies": [r"D:\DFIR-Tools\03-Memory-Analysis\symbols",
                         r"D:\DFIR-Tools\03-Memory-Analysis\symbols\windows\ntkrnlmp.pdb\CA8E2F01B822EDE6357898BFBF862997-1.json.xz"],
        "options": {
            "plugin": _spec("enum", default="windows.pslist", choices=[
                "windows.info", "windows.pslist", "windows.pstree", "windows.cmdline", "windows.dlllist",
                "windows.modules", "windows.netscan", "windows.handles", "windows.svclist", "windows.driverscan",
                "windows.malfind", "windows.vadinfo", "windows.registry.hivelist", "windows.registry.userassist"]),
            "pid": _spec("int", required=False, default=0, minimum=0, maximum=1000000),
        },
        "success_exit_codes": [0],
        "outputs": "stdout",
    },
    "plaso-log2timeline": {
        "tool_id": "plaso-log2timeline",
        "display_name": "Plaso log2timeline",
        "category": "Timeline generation",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"C:\Program Files\Autopsy-4.22.1\autopsy\plaso\plaso-20180818-amd64\log2timeline.exe"],
        "dependencies": [r"C:\Program Files\Autopsy-4.22.1\autopsy\plaso\plaso-20180818-amd64\psort.exe"],
        "options": {"stage": _spec("enum", default="timeline", choices=["timeline", "psort"])},
        "success_exit_codes": [0],
        "outputs": "storage_or_jsonl",
        "cwd_mode": "tool_dir",
    },
    "memprocfs": {
        "tool_id": "memprocfs",
        "display_name": "MemProcFS",
        "category": "Memory forensics",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\03-Memory-Analysis\MemProcFS\MemProcFS.exe"],
        "dependencies": [r"D:\DFIR-Tools\03-Memory-Analysis\MemProcFS\vmm.dll",
                         r"D:\DFIR-Tools\03-Memory-Analysis\MemProcFS\leechcore.dll",
                         r"D:\DFIR-Tools\03-Memory-Analysis\MemProcFS\info.db"],
        "options": {"forensic": _spec("enum", default="1", choices=["1", "2"])},
        "success_exit_codes": [0],
        "outputs": "csv",
        "cwd_mode": "tool_dir",
        "env": {"MEMPROCFS_OUT": "{output_dir}"},
    },
    "sqlecmd": {
        "tool_id": "sqlecmd",
        "display_name": "SQLECmd",
        "category": "SQLite forensic artifact analysis",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SQLECmd\SQLECmd.exe"],
        "dependencies": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SQLECmd\Maps_Clean"],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "csv",
        "cwd_mode": "tool_dir",
    },
    "juntei": {
        "tool_id": "juntei",
        "display_name": "Juntei",
        "category": "Windows forensic artifact parser",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Juntei\juntei-1.3.1-win-x64.exe"],
        "dependencies": [],
        "options": {"mode": _spec("enum", default="browser", choices=["browser", "prefetch", "persistence", "system_info"])},
        "success_exit_codes": [0],
        "outputs": "jsonl",
        "input_mode": "file",
        "cwd_mode": "tool_dir",
    },
    "hayabusa": {
        "tool_id": "hayabusa",
        "display_name": "Hayabusa",
        "category": "Windows Event Log hunting",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\hayabusa-3.10.0-win-x64\hayabusa-3.10.0-win-x64.exe"],
        "dependencies": [r"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\hayabusa-3.10.0-win-x64\rules"],
        "options": {"format": _spec("enum", default="csv", choices=["csv", "jsonl"])},
        "success_exit_codes": [0],
        "outputs": "csv_or_jsonl",
        "cwd_mode": "tool_dir",
    },
    "chainsaw": {
        "tool_id": "chainsaw",
        "display_name": "Chainsaw",
        "category": "Windows Event Log hunting",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Chainsaw\chainsaw.exe"],
        "dependencies": [r"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Chainsaw\rules\sigma",
                        r"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Chainsaw\mappings\sigma-event-logs-all.yml"],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "json",
    },
    "zircolite": {
        "tool_id": "zircolite",
        "display_name": "Zircolite",
        "category": "Windows Event Log Sigma detection",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Zircolite\Zircolite.exe"],
        "dependencies": [r"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Zircolite\rules\rules_windows_merged.json",
                        r"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Zircolite\config"],
        "options": {
            "ruleset": _spec("enum", default="rules_windows_merged.json",
                             choices=["rules_windows_merged.json", "rules_windows_sysmon.json", "rules_windows_generic.json", "rules_windows_all.json"]),
            "timeline_scope": _spec("enum", default="detections", choices=["detections", "all"]),
            "min_level": _spec("enum", default="informational",
                               choices=["informational", "low", "medium", "high", "critical"]),
        },
        "success_exit_codes": [0],
        "outputs": "json_csv",
        "cwd_mode": "tool_dir",
    },
    "takajo": {
        "tool_id": "takajo",
        "display_name": "Takajo",
        "category": "Hayabusa timeline post-processing",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Takajo\takajo-2.17.0-win-x64.exe"],
        "dependencies": [r"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Takajo\conf",
                        r"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Takajo\templates"],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "directory",
        "cwd_mode": "tool_dir",
    },
    "apt-hunter": {
        "tool_id": "apt-hunter",
        "display_name": "APT-Hunter",
        "category": "Windows Event Log hunting",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\APT-Hunter\APT-Hunter.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "xlsx_reports",
        "input_mode": "directory",
    },
    "recmd": {
        "tool_id": "recmd",
        "display_name": "RECmd",
        "category": "Registry analysis",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\RECmd\RECmd.exe"],
        "dependencies": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\RECmd\BatchExamples"],
        "options": {"batch": _spec("enum", default="BasicSystemInfo", choices=["BasicSystemInfo", "RegistryASEPs", "UserActivity", "SoftwareASEPs", "SystemASEPs"])},
        "success_exit_codes": [0],
        "outputs": "csv",
        "cwd_mode": "tool_dir",
    },
    "rla": {
        "tool_id": "rla",
        "display_name": "RLA (Registry Log Analyzer)",
        "category": "Registry transaction analysis",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\rla.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "hive_copy",
    },
    "rbcmd": {
        "tool_id": "rbcmd",
        "display_name": "RBCmd",
        "category": "Recycle Bin analysis",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\RBCmd.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "csv",
    },
    "amcacheparser": {
        "tool_id": "amcacheparser",
        "display_name": "AmcacheParser",
        "category": "Program execution artifacts",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\AmcacheParser.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "csv",
    },
    "appcompatcacheparser": {
        "tool_id": "appcompatcacheparser",
        "display_name": "AppCompatCacheParser",
        "category": "Program execution artifacts",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\AppCompatCacheParser.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "csv",
    },
    "sbecmd": {
        "tool_id": "sbecmd",
        "display_name": "SBECmd",
        "category": "User activity / ShellBags",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SBECmd.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "csv",
        "input_mode": "directory",
    },
    "srumecmd": {
        "tool_id": "srumecmd",
        "display_name": "SrumECmd",
        "category": "Resource usage / user activity",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SrumECmd.exe"],
        "dependencies": [],
        "options": {},
        "success_exit_codes": [0],
        "outputs": "csv",
    },
    "hindsight": {
        "tool_id": "hindsight",
        "display_name": "Hindsight",
        "category": "Browser forensics",
        "mode": "offline",
        "risk_flags": [],
        "executable_candidates": [r"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Hindsight\hindsight.exe"],
        "dependencies": [],
        "options": {"format": _spec("enum", default="jsonl", choices=["jsonl", "sqlite", "xlsx"])},
        "success_exit_codes": [0],
        "outputs": "jsonl_sqlite_xlsx",
        "input_mode": "profile",
    },
}


def _test_adapters():
    """Validation-only adapters; enabled only when the self-test sets the env gate."""
    if os.environ.get("DFIR_EXEC_ENABLE_TEST_ADAPTERS") != "1":
        return {}
    code = (
        "import os,sys,time;"
        "out=sys.argv[1]; secs=float(sys.argv[2]);"
        "os.makedirs(out,exist_ok=True);"
        "open(os.path.join(out,'started.txt'),'w').write('started');"
        "time.sleep(secs);"
        "open(os.path.join(out,'finished.txt'),'w').write('finished')"
    )
    return {
        "__test_sleep": {
            "tool_id": "__test_sleep",
            "display_name": "Validation-only sleep helper",
            "category": "Validation only",
            "mode": "offline",
            "risk_flags": [],
            "test_only": True,
            "executable_candidates": [sys.executable],
            "dependencies": [],
            "options": {"seconds": _spec("int", default=3, minimum=1, maximum=60)},
            "success_exit_codes": [0],
            "outputs": "custom",
        },
        "__test_missing_dependency": {
            "tool_id": "__test_missing_dependency",
            "display_name": "Validation-only missing dependency helper",
            "category": "Validation only",
            "mode": "offline",
            "risk_flags": [],
            "test_only": True,
            "executable_candidates": [sys.executable],
            "dependencies": [r"Z:\__p4f_missing__\dependency.dll"],
            "options": {},
            "success_exit_codes": [0],
            "outputs": "custom",
        },
    }


def all_adapters():
    a = dict(ADAPTERS)
    a.update(_test_adapters())
    return a


def get_adapter(tool_id):
    return all_adapters().get(tool_id)


def resolve_executable(adapter):
    """Return first existing absolute executable path, or (None, error)."""
    for p in adapter.get("executable_candidates", []):
        path = Path(p)
        if path.is_absolute() and path.is_file():
            return str(path), None
    return None, "executable_not_found"


def check_dependencies(adapter):
    missing = []
    for d in adapter.get("dependencies", []):
        if not Path(d).exists():
            missing.append(d)
    for p in adapter.get("argv_prefix", []):
        if not Path(p).is_file():
            missing.append(p)
    return missing


def validate_options(adapter, raw_options):
    """Validate and normalise typed options. Reject unknown keys/unsafe values."""
    specs = adapter.get("options", {})
    opts = {}
    unknown = [k for k in raw_options if k not in specs]
    if unknown:
        return None, f"unsupported option(s): {', '.join(sorted(unknown))}"
    for key, spec in specs.items():
        val = raw_options.get(key, spec.get("default"))
        if val is None or val == "":
            if spec.get("required"):
                return None, f"required option missing: {key}"
            opts[key] = spec.get("default", "")
            continue
        typ = spec.get("type", "str")
        if typ == "int":
            try:
                val = int(val)
            except (TypeError, ValueError):
                return None, f"option {key} must be an integer"
            if val < spec.get("minimum", -10**9) or val > spec.get("maximum", 10**9):
                return None, f"option {key} out of range"
        elif typ == "enum":
            if val not in spec.get("choices", []):
                return None, f"option {key} not in allowlist"
        else:
            val = str(val)
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
                return None, f"option {key} contains control characters"
            if len(val) < spec.get("min_length", 1) or len(val) > spec.get("max_length", 512):
                return None, f"option {key} length out of range"
            allowed = spec.get("allowed_chars")
            if allowed and not re.fullmatch("[" + allowed + "]+", val):
                return None, f"option {key} contains disallowed characters"
        opts[key] = val
    return opts, None


def build_argv(adapter, executable, input_path, output_dir, options):
    """Build an argv list using only allowlisted tool switches."""
    tid = adapter["tool_id"]
    exe = executable
    inp = str(input_path)
    out = str(output_dir)
    prefix = list(adapter.get("argv_prefix", [])) or [exe]
    if tid == "hashdeep":
        return [exe, "-c", "sha256", inp]
    if tid == "ssdeep":
        return [exe, inp]
    if tid == "trid":
        return [exe, "-ns", inp]
    if tid == "exiftool":
        return [exe, "-json", "-a", "-G1", inp]
    if tid == "7-zip":
        return [exe, "l", "-slt", "-bd", inp]
    if tid == "strings":
        return [exe, "-accepteula", "-n", str(options.get("min_length", 4)), inp]
    if tid == "pdfid":
        return prefix + ["-n", inp]
    if tid == "oledump":
        return prefix + ["-j", inp]
    if tid == "ripgrep":
        return [exe, "--no-config", "--no-heading", "--line-number", "--color", "never", "--fixed-strings", "--", str(options["pattern"]), inp]
    if tid == "tshark":
        argv = [exe, "-n", "-r", inp, "-T", "fields", "-E", "header=y", "-E", "separator=,", "-E", "quote=d",
                "-e", "frame.number", "-e", "frame.time_epoch", "-e", "ip.src", "-e", "ip.dst",
                "-e", "tcp.srcport", "-e", "tcp.dstport", "-e", "udp.srcport", "-e", "udp.dstport",
                "-e", "dns.qry.name"]
        if options.get("display_filter"):
            argv = argv[:2] + ["-Y", str(options["display_filter"])] + argv[2:]
        return argv
    if tid == "evtxecmd":
        return [exe, "-f", inp, "--csv", out, "--csvf", "evtx.csv"]
    if tid == "regripper":
        return [exe, "-r", inp, "-a"]
    if tid == "mftecmd":
        return [exe, "-f", inp, "--csv", out, "--csvf", "mft.csv"]
    if tid == "pecmd":
        return [exe, "-f", inp, "--csv", out, "--csvf", "pecmd.csv"]
    if tid == "lecmd":
        return [exe, "-f", inp, "--json", out, "--pretty"]
    if tid == "jlecmd":
        return [exe, "-f", inp, "--json", out, "--pretty"]
    if tid == "wxtcmd":
        return [exe, "-f", inp, "--csv", out]
    if tid == "volatility-3":
        plugin = str(options.get("plugin", "windows.pslist"))
        symbols = r"D:\DFIR-Tools\03-Memory-Analysis\symbols"
        argv = [exe, "--offline", "-q", "-f", inp, "-s", symbols, "-r", "json", plugin]
        pid = int(options.get("pid", 0) or 0)
        if pid:
            if plugin not in ("windows.malfind", "windows.vadinfo", "windows.handles"):
                raise ValueError(f"pid option is not supported for volatility plugin {plugin!r}")
            argv += ["--pid", str(pid)]
        return argv
    if tid == "plaso-log2timeline":
        if options.get("stage", "timeline") == "psort":
            psort = Path(exe).parent / "psort.exe"
            return [str(psort), "--status_view", "none", "-q", "-o", "json_line",
                    "-w", str(Path(out) / "psort_events.jsonl"), inp]
        return [exe, "--status_view", "none", "--no_dependencies_check", str(Path(out) / "timeline.plaso"), inp]
    if tid == "memprocfs":
        helper = Path(__file__).resolve().parent / "memprocfs_export.py"
        return [exe, "-device", inp, "-forensic", str(options.get("forensic", "1")),
                "-disable-symbolserver", "-pythonexec", str(helper)]
    if tid == "sqlecmd":
        maps = Path(exe).parent / "Maps_Clean"
        return [exe, "-f", inp, "--csv", out, "--maps", str(maps)]
    if tid == "juntei":
        mode = options.get("mode", "browser")
        jout = str(Path(out) / "juntei.jsonl")
        if mode == "browser":
            return [exe, "parse-sqlite", "browser", "-f", inp, "-o", jout, "-t", "jsonl", "-q", "-K", "-C"]
        if mode == "prefetch":
            return [exe, "parse-file", "prefetch", "-f", inp, "-o", jout, "-t", "jsonl", "-q", "-K", "-C"]
        if mode == "persistence":
            return [exe, "parse-registry", "persistence", "-f", inp, "-o", jout, "-t", "jsonl", "-q", "-K", "-C"]
        if mode == "system_info":
            return [exe, "parse-registry", "system-info", "-f", inp, "-o", jout, "-t", "jsonl", "-q", "-K", "-C"]
        raise ValueError(f"unsupported juntei mode {mode!r}")
    if tid == "hayabusa":
        fmt = options.get("format", "csv")
        if fmt == "jsonl":
            return [exe, "json-timeline", "-f", inp, "-o", str(Path(out) / "hayabusa.jsonl"), "-L", "-w", "-q", "-C"]
        return [exe, "csv-timeline", "-f", inp, "-o", str(Path(out) / "hayabusa.csv"), "-w", "-q", "-C"]
    if tid == "chainsaw":
        tdir = Path(exe).parent
        return [exe, "--no-banner", "hunt", inp,
                "-s", str(tdir / "rules" / "sigma"),
                "-m", str(tdir / "mappings" / "sigma-event-logs-all.yml"),
                "--json", "-o", str(Path(out) / "chainsaw.json"), "-q", "--skip-errors"]
    if tid == "zircolite":
        ruleset = options.get("ruleset", "rules_windows_merged.json")
        rules_path = Path(exe).parent / "rules" / ruleset
        scope = options.get("timeline_scope", "detections")
        return [exe, "-e", inp, "-r", str(rules_path),
                "--min-level", str(options.get("min_level", "informational")),
                "-o", str(Path(out) / "detected.json"),
                "--timeline", str(Path(out) / "detections.csv"),
                "--timeline-scope", str(scope),
                "-l", str(Path(out) / "zircolite.log")]
    if tid == "takajo":
        return [exe, "automagic", "-t", inp, "-o", str(Path(out) / "takajo"), "-q", "-s"]
    if tid == "apt-hunter":
        return [exe, "-p", inp, "-o", "apt_hunter_report", "-allreport", "-cores", "1"]
    if tid == "recmd":
        batch = options.get("batch", "BasicSystemInfo")
        return [exe, "-f", inp, "--csv", out, "--csvf", "recmd.csv", "--nl",
                "--bn", str(Path(exe).parent / "BatchExamples" / f"{batch}.reb")]
    if tid == "rla":
        return [exe, "-f", inp, "--out", out]
    if tid == "rbcmd":
        return [exe, "-f", inp, "--csv", out, "--csvf", "rbcmd.csv"]
    if tid == "amcacheparser":
        return [exe, "-f", inp, "--csv", out, "--csvf", "amcache.csv", "--nl"]
    if tid == "appcompatcacheparser":
        return [exe, "-f", inp, "--csv", out, "--csvf", "appcompat.csv", "--nl"]
    if tid == "sbecmd":
        return [exe, "-d", inp, "--csv", out, "--csvf", "sbecmd.csv", "--nl"]
    if tid == "srumecmd":
        return [exe, "-f", inp, "--csv", out]
    if tid == "hindsight":
        return [exe, "-i", inp, "-o", str(Path(out) / "hindsight"), "-f", str(options.get("format", "jsonl")), "--nocopy"]
    if tid == "__test_sleep":
        return [sys.executable, "-c", code_sleep(), out, str(options.get("seconds", 3))]
    if tid == "__test_missing_dependency":
        return [sys.executable, "-c", "pass"]
    raise ValueError(f"no argv builder for adapter {tid}")


def code_sleep():
    return (
        "import os,sys,time;"
        "out=sys.argv[1]; secs=float(sys.argv[2]);"
        "os.makedirs(out,exist_ok=True);"
        "open(os.path.join(out,'started.txt'),'w').write('started');"
        "time.sleep(secs);"
        "open(os.path.join(out,'finished.txt'),'w').write('finished')"
    )
