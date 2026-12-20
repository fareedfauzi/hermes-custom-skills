"""Explicit Phase 4G registry for all processing-validated tools."""
from __future__ import annotations

from fnmatch import fnmatchcase
from pathlib import PurePosixPath
from types import MappingProxyType
from .base import FieldMapping, OutputSelector, ParseContext, ParserRegistration


def S(role: str, glob: str, *formats: str, required: bool = True, allow_empty: bool = False, logs: bool = False, opaque: bool = False, note: str = "") -> OutputSelector:
    return OutputSelector(role, glob, tuple(formats), required, allow_empty, logs, opaque, note)


def M(record_type: str, subtype: str, artifact: str, *, status: str = "parsed_evidence", times=(), summary=(), aliases=None) -> FieldMapping:
    return FieldMapping(record_type, subtype, artifact, status, tuple(times), tuple(summary), aliases or {})

COMMON_ALIASES = {
    "hostname": ("Computer", "ComputerName", "Computer Name", "Hostname", "host", "computer", "Host"),
    "user_name": ("UserName", "User", "Account Name", "AccountName", "user", "username", "TargetUserName",
                  "SubjectUserName", "TargetUser", "SourceUser", "TgtUser"),
    "sid": ("SID", "Sid", "UserSid", "user_sid", "UserId", "SubjectUserSid", "TargetSid", "TargetUserSid",
            "SrcSID", "TgtSID"),
    "pid": ("ProcessId", "ProcessID", "PID", "Pid", "process_id"),
    "path_raw": ("Path", "FullPath", "TargetPath", "SourceFile", "SourceFilename", "path", "file_path",
                 "ProcessName", "Process Name", "Image", "NewProcessName", "ParentImage", "LocalPath",
                 "TargetIDAbsolutePath"),
    "hash_sha256": ("SHA256", "Sha256", "sha256"),
    "src_ip": ("SourceIp", "SrcIP", "ip.src", "src_ip", "Source IP", "SourceIP"),
    "dst_ip": ("DestinationIp", "DstIP", "ip.dst", "dst_ip", "Destination IP", "DestinationIP"),
    "domain": ("Domain", "QueryName", "dns.qry.name", "domain", "Account Domain", "AccountDomain",
               "TargetDomainName", "SubjectDomainName"),
    "url": ("URL", "Url", "url"),
}


def R(tool: str, parser: str, strategy: str, selectors, mappings, *, validated=False, support="supported", types=(), notes=()) -> ParserRegistration:
    # `fixture_validated` is reserved for tools whose retained, hash-addressed
    # raw output fixtures were actually parsed and verified on Windows in
    # Phase 4G.1. Unsupported opaque registrations never claim validation.
    if support != "supported":
        status = "unsupported"
    elif validated or tool in _FIXTURE_VALIDATED_TOOLS:
        status = "fixture_validated"
    else:
        status = "parser_defined"
    return ParserRegistration(tool, parser, "1.0.0", strategy, tuple(selectors), MappingProxyType(dict(mappings)), status, support, ("*",), tuple(types), tuple(notes))


# Populated only after Phase 4G.1 Windows validation against the retained
# Phase 4F/4F.2 synthetic/public outputs (see windows-dfir-parser-coverage.json).
_FIXTURE_VALIDATED_TOOLS = frozenset({
    "hashdeep", "ssdeep", "trid", "exiftool", "7-zip", "strings", "pdfid", "ripgrep", "tshark",
    "evtxecmd", "hayabusa", "chainsaw", "apt-hunter", "zircolite", "recmd", "regripper", "mftecmd", "rbcmd",
    "pecmd", "amcacheparser", "appcompatcacheparser", "jlecmd", "lecmd", "sbecmd", "hindsight", "takajo",
    "memprocfs", "sqlecmd", "juntei", "plaso-log2timeline", "volatility-3", "srumecmd", "wxtcmd", "oledump",
})


_AMCACHE_MAPPINGS = {
    "device_containers": M("process", "amcache_device_containers", "windows_amcache",
        times=(("KeyLastWriteTimestamp", "registry_last_write"),),
        summary=("FriendlyName", "ModelName"),
        aliases={**COMMON_ALIASES, "path_raw": ("FriendlyName", "ModelName")}),
    "device_pnps": M("process", "amcache_device_pnps", "windows_amcache",
        times=(("KeyLastWriteTimestamp", "registry_last_write"),),
        summary=("Description", "Model", "DriverName"),
        aliases={**COMMON_ALIASES, "path_raw": ("Description", "Model", "DriverName")}),
    "drive_binaries": M("process", "amcache_drive_binaries", "windows_amcache",
        times=(("KeyLastWriteTimestamp", "registry_last_write"),),
        summary=("DriverName", "DriverCompany"),
        aliases={**COMMON_ALIASES, "path_raw": ("DriverName",)}),
    "driver_packages": M("process", "amcache_driver_packages", "windows_amcache",
        times=(("KeyLastWriteTimestamp", "registry_last_write"),),
        summary=("Inf", "Provider", "Directory"),
        aliases={**COMMON_ALIASES, "path_raw": ("Directory", "Inf")}),
    "shortcuts": M("process", "amcache_shortcuts", "windows_amcache",
        times=(("KeyLastWriteTimestamp", "registry_last_write"),),
        summary=("LnkName",),
        aliases={**COMMON_ALIASES, "path_raw": ("LnkName",)}),
    "unassociated": M("process", "amcache_unassociated", "windows_amcache",
        times=(("FileKeyLastWriteTimestamp", "file_key_last_write"),),
        summary=("FullPath", "Name"),
        aliases={**COMMON_ALIASES, "path_raw": ("FullPath", "Name")}),
}

_REGISTRATIONS = (
    R("hashdeep", "hashdeep_manifest_v1", "hashdeep", [S("primary_stdout", "_execution_stdout.log", "text", logs=True)], {"primary_stdout": M("file", "hash", "file_hash", summary=("filename",), aliases={"path_raw": ("filename",), "hash_sha256": ("sha256",)})}, types=("file/hash",)),
    R("ssdeep", "ssdeep_csv_v1", "ssdeep", [S("primary_stdout", "_execution_stdout.log", "csv", logs=True)], {"primary_stdout": M("file", "fuzzy_hash", "file_hash", summary=("filename",), aliases={**COMMON_ALIASES, "path_raw": ("filename",), "hash_ssdeep": ("ssdeep",)})}, types=("file/fuzzy_hash",)),
    R("trid", "trid_human_text_v1", "trid", [S("primary_stdout", "_execution_stdout.log", "text", logs=True)], {"primary_stdout": M("file", "file_type_candidate", "file_type", summary=("description", "extension"), aliases={**COMMON_ALIASES, "path_raw": ("SourceFile",)})}),
    R("exiftool", "exiftool_json_v1", "json", [S("primary_stdout", "_execution_stdout.log", "json", logs=True)], {"primary_stdout": M("file", "metadata", "file_metadata", times=(("System:FileModifyDate", "file_modified"), ("System:FileAccessDate", "file_accessed"), ("System:FileCreateDate", "file_created")), summary=("System:FileName", "File:FileType"), aliases={**COMMON_ALIASES, "path_raw": ("SourceFile",), "hash_sha256": ("File:SHA256", "System:SHA256")})}),
    R("7-zip", "sevenzip_slt_v1", "sevenzip", [S("primary_stdout", "_execution_stdout.log", "text", logs=True)], {"archive": M("archive", "archive", "archive", summary=("Path", "Type"), aliases={**COMMON_ALIASES, "path_raw": ("Path",)}), "entry": M("archive", "archive_entry", "archive_entry", times=(("Modified", "file_modified"), ("Created", "file_created"), ("Accessed", "file_accessed")), summary=("Path",), aliases={**COMMON_ALIASES, "path_raw": ("Path",)})}),
    R("strings", "line_text_v1", "lines", [S("primary_stdout", "_execution_stdout.log", "text", logs=True, allow_empty=True)], {"primary_stdout": M("document", "string", "extracted_string", summary=("value",))}),
    R("pdfid", "pdfid_text_v1", "pdfid", [S("primary_stdout", "_execution_stdout.log", "text", logs=True)], {"primary_stdout": M("document", "pdf_indicator", "pdf", summary=("indicator", "value"), aliases={**COMMON_ALIASES, "path_raw": ("SourceFile",)})}),
    R("ripgrep", "rg_line_match_v1", "ripgrep", [S("primary_stdout", "_execution_stdout.log", "text", logs=True, allow_empty=True)], {"primary_stdout": M("document", "text_match", "text_match", summary=("match",))}),
    R("tshark", "tshark_fields_csv_v1", "csv", [S("primary_stdout", "_execution_stdout.log", "csv", logs=True)], {"primary_stdout": M("network", "packet_observation", "network_packet", times=(("frame.time_epoch", "observed"),), summary=("frame.number", "dns.qry.name"), aliases=COMMON_ALIASES)}),
    R("evtxecmd", "evtxecmd_csv_v1", "csv", [S("events", "evtx.csv", "csv")], {"events": M("event", "windows_event", "windows_event_log", times=(("TimeCreated", "event_created"), ("TimeCreatedUtc", "event_created")), summary=("MapDescription", "Payload"), aliases=COMMON_ALIASES)}, types=("event/windows_event",)),
    R("hayabusa", "hayabusa_timeline_v1", "auto_structured", [S("timeline_csv", "hayabusa.csv", "csv", required=False), S("timeline_jsonl", "hayabusa.jsonl", "jsonl", required=False)], {"timeline_csv": M("detection", "hayabusa_rule_hit", "windows_event_detection", status="detection_result", times=(("Timestamp", "event_created"), ("datetime", "event_created")), summary=("RuleTitle", "Title"), aliases=COMMON_ALIASES), "timeline_jsonl": M("detection", "hayabusa_rule_hit", "windows_event_detection", status="detection_result", times=(("Timestamp", "event_created"), ("datetime", "event_created")), summary=("RuleTitle", "Title"), aliases=COMMON_ALIASES)}, types=("detection/hayabusa_rule_hit",)),
    R("chainsaw", "chainsaw_hunt_json_v1", "json", [S("hunt", "chainsaw.json", "json")], {"hunt": M("detection", "chainsaw_rule_hit", "windows_event_detection", status="detection_result", times=(("timestamp", "event_created"), ("Timestamp", "event_created"), ("SystemTime", "event_created")), summary=("name", "title"), aliases=COMMON_ALIASES)}),
    R("apt-hunter", "apt_hunter_bundle_v1", "csv", [S("timesketch", "apt_hunter_report/*_TimeSketch.csv", "csv"), S("logons", "apt_hunter_report/*_Logon_Events.csv", "csv", required=False, allow_empty=True), S("objects", "apt_hunter_report/*_Object_Access_Events.csv", "csv", required=False, allow_empty=True), S("processes", "apt_hunter_report/*_Process_Execution_Events.csv", "csv", required=False, allow_empty=True), S("sids", "apt_hunter_report/*_Collected_SIDs.csv", "csv", required=False, allow_empty=True), S("workbook_companion", "apt_hunter_report/*_Report.xlsx", "xlsx", required=False, opaque=True, note="retained companion; stdlib parser intentionally unavailable")], {"timesketch": M("detection", "apt_hunter_event", "windows_event_detection", status="detection_result", times=(("datetime", "event_created"), ("timestamp", "event_created", "unix_seconds")), summary=("message", "Event Description"), aliases=COMMON_ALIASES), "logons": M("event", "logon", "windows_event_log", times=(("timestamp", "event_created", "unix_seconds"),), summary=("Account Name", "Event ID"), aliases=COMMON_ALIASES), "objects": M("event", "object_access", "windows_event_log", times=(("timestamp", "event_created", "unix_seconds"),), summary=("Object Name", "Process Name"), aliases=COMMON_ALIASES), "processes": M("process", "execution", "windows_event_log", times=(("timestamp", "event_created", "unix_seconds"),), summary=("ProcessName", "User"), aliases=COMMON_ALIASES), "sids": M("identity", "sid", "windows_identity", summary=("User", "SID"), aliases=COMMON_ALIASES)}),
    R("recmd", "recmd_csv_bundle_v1", "csv", [S("batch", "recmd.csv", "csv"), S("mounted_devices", "*/recmd_MountedDevices.csv", "csv", required=False), S("timezone_info", "*/recmd_TimeZoneInfo.csv", "csv", required=False)], {"batch": M("registry", "batch_result", "registry", times=(("LastWriteTimestamp", "registry_last_write"),), summary=("Description", "ValueName"), aliases={**COMMON_ALIASES, "path_raw": ("KeyPath", "HivePath")}), "mounted_devices": M("registry", "mounted_device", "registry", summary=("DeviceName",), aliases={**COMMON_ALIASES, "path_raw": ("DeviceName",)}), "timezone_info": M("registry", "timezone_info", "registry", summary=("ValueName", "ValueData"), aliases={**COMMON_ALIASES, "path_raw": ("BatchKeyPath",)})}),
    R("regripper", "regripper_plugin_text_v1", "regripper", [S("primary_stdout", "_execution_stdout.log", "text", logs=True)], {"primary_stdout": M("registry", "plugin_result", "registry", summary=("plugin",))}),
    R("rla", "registry_hive_derived_v1", "opaque", [S("derived_hive", "*SYSTEM", "registry_hive", opaque=True, note="opaque registry hive; register provenance only")], {}, support="unsupported_opaque", notes=("Binary hive row parsing is intentionally unsupported.",)),
    R("mftecmd", "mftecmd_csv_v1", "csv", [S("entries", "mft.csv", "csv")], {"entries": M("file", "filesystem_entry", "ntfs_mft", times=(("Created0x10", "file_created"), ("LastModified0x10", "file_modified"), ("LastRecordChange0x10", "metadata_changed"), ("LastAccess0x10", "file_accessed"), ("Created0x30", "filename_created"), ("LastModified0x30", "filename_modified")), summary=("FileName", "ParentPath"), aliases={**COMMON_ALIASES, "path_raw": ("ParentPath", "FileName")})}),
    R("rbcmd", "rbcmd_csv_v1", "csv", [S("items", "rbcmd.csv", "csv", allow_empty=True)], {"items": M("file", "recycle_bin_item", "recycle_bin", times=(("DeletedOn", "deleted"), ("DeletionTime", "deleted")), summary=("FileName", "FileType"), aliases={**COMMON_ALIASES, "path_raw": ("FileName", "SourceName")})}),
    R("pecmd", "pecmd_csv_bundle_v1", "csv", [S("detail", "pecmd.csv", "csv"), S("timeline", "pecmd_Timeline.csv", "csv", required=False, allow_empty=True)], {"detail": M("process", "prefetch", "windows_prefetch", times=(("LastRun", "last_run"), ("SourceCreated", "file_created"), ("SourceModified", "file_modified")), summary=("ExecutableName", "SourceFilename"), aliases={**COMMON_ALIASES, "path_raw": ("SourceFilename", "ExecutableName")}), "timeline": M("event", "prefetch_timeline", "windows_prefetch", times=(("RunTime", "last_run"), ("Timestamp", "last_run")), summary=("ExecutableName",), aliases={**COMMON_ALIASES, "path_raw": ("ExecutableName",)})}),
    R("amcacheparser", "amcacheparser_csv_family_v1", "csv", [S("device_containers", "amcache_DeviceContainers.csv", "csv", required=False, allow_empty=True), S("device_pnps", "amcache_DevicePnps.csv", "csv", required=False, allow_empty=True), S("drive_binaries", "amcache_DriveBinaries.csv", "csv", required=False, allow_empty=True), S("driver_packages", "amcache_DriverPackages.csv", "csv", required=False, allow_empty=True), S("shortcuts", "amcache_ShortCuts.csv", "csv", required=False, allow_empty=True), S("unassociated", "amcache_UnassociatedFileEntries.csv", "csv", required=False, allow_empty=True)], _AMCACHE_MAPPINGS),
    R("appcompatcacheparser", "appcompatcache_csv_v1", "csv", [S("entries", "appcompat.csv", "csv")], {"entries": M("process", "shimcache_entry", "windows_shimcache", times=(("LastModifiedTimeUTC", "file_modified"),), summary=("Path", "Executed"), aliases={**COMMON_ALIASES, "path_raw": ("Path",)})}, notes=("Presence is not proof of execution.",)),
    R("jlecmd", "jlecmd_json_v1", "relaxed_json", [S("jumplist", "*_JumpList.automaticDestinations-ms.json", "json")], {"jumplist": M("user_activity", "jumplist", "windows_jumplist", times=(("TargetCreated", "target_created"), ("TargetModified", "target_modified"), ("TargetAccessed", "target_accessed")), summary=("SourceFile",), aliases={**COMMON_ALIASES, "path_raw": ("SourceFile",)})}),
    R("lecmd", "lecmd_json_v1", "relaxed_json", [S("link", "*_LECmd_Output.json", "json")], {"link": M("user_activity", "shell_link", "windows_lnk", times=(("TargetCreated", "target_created"), ("TargetModified", "target_modified"), ("TargetAccessed", "target_accessed")), summary=("LocalPath", "SourceFile"), aliases={**COMMON_ALIASES, "path_raw": ("LocalPath", "TargetIDAbsolutePath", "SourceFile")})}),
    R("sbecmd", "sbecmd_csv_v1", "csv", [S("shellbags", "*_sbecmd.csv", "csv"), S("messages", "!SBECmd_Messages.txt", "text", required=False, opaque=True, note="diagnostics only")], {"shellbags": M("user_activity", "shellbag", "windows_shellbag", times=(("LastWriteTime", "registry_last_write"),), summary=("AbsolutePath", "Value"), aliases={**COMMON_ALIASES, "path_raw": ("AbsolutePath", "Value")})}),
    R("hindsight", "hindsight_jsonl_v1", "jsonl", [S("events", "hindsight.jsonl", "jsonl", allow_empty=True)], {"events": M("browser", "browser_event", "browser_history", times=(("datetime", "observed"), ("timestamp", "observed"), ("visit_time", "visited")), summary=("title", "url"), aliases=COMMON_ALIASES)}),
    R("zircolite", "zircolite_detections_v1", "csv", [S("detections", "detections.csv", "csv"), S("detected_json", "detected.json", "json", required=False, opaque=True, note="raw JSON detection bundle retained; CSV timeline is normalized")], {"detections": M("detection", "zircolite_rule_hit", "windows_event_detection", status="detection_result", times=(("Timestamp", "event_created"),), summary=("RuleTitle", "Details"), aliases={**COMMON_ALIASES, "path_raw": ("SourceFile",)})}, types=("detection/zircolite_rule_hit",), notes=("JSON detection bundle is retained raw/opaque; CSV timeline rows are normalized.",)),
    R("plaso-log2timeline", "plaso_psort_jsonl_v1", "jsonl", [S("storage", "timeline.plaso", "plaso_storage", required=False, opaque=True, note="vendor storage; use stage=psort to export JSONL"), S("psort_events", "psort_events.jsonl", "jsonl", required=False, allow_empty=True, note="derived psort JSONL export")], {"psort_events": M("event", "plaso_event", "plaso_timeline", times=(("datetime", "event_created"), ("timestamp", "event_created", "unix_microseconds")), summary=("message", "source_name", "computer_name"), aliases={**COMMON_ALIASES, "hostname": ("computer_name", "Hostname", "Host"), "event_id": ("event_identifier", "EventID")})}, types=("event/plaso_event",), notes=("Direct storage parsing is opaque; psort JSONL output is normalized after fixture validation.",)),
    R("memprocfs", "memprocfs_csv_family_v1", "csv", [S("processes", "process.csv", "csv"), S("network", "net.csv", "csv", required=False, allow_empty=True), S("services", "services.csv", "csv", required=False, allow_empty=True), S("drivers", "drivers.csv", "csv", required=False, allow_empty=True), S("findevil", "findevil.csv", "csv", required=False, allow_empty=True), S("timeline_process", "timeline_process.csv", "csv", required=False, allow_empty=True), S("modules", "modules.csv", "csv", required=False, allow_empty=True), S("handles", "handles.csv", "csv", required=False, allow_empty=True), S("timeline_all_raw", "timeline_all.csv", "csv", required=False, opaque=True, note="large raw timeline retained; not normalized"), S("timeline_registry_raw", "timeline_registry.csv", "csv", required=False, opaque=True, note="large raw registry timeline retained; not normalized"), S("files_raw", "files.csv", "csv", required=False, opaque=True, note="raw files listing retained; not normalized")], {"processes": M("memory", "process", "memory_process", times=(("CreateTime", "process_created"), ("ExitTime", "process_exited")), summary=("Name", "CommandLine"), aliases={**COMMON_ALIASES, "path_raw": ("UserPath", "KernelPath", "CommandLine")}), "network": M("memory", "network_connection", "memory_network", summary=("Process", "ProcessPath"), aliases={**COMMON_ALIASES, "src_ip": ("SrcAddr",), "dst_ip": ("DstAddr",), "path_raw": ("ProcessPath",)}), "services": M("memory", "service", "memory_service", summary=("ServiceName", "DisplayName"), aliases={**COMMON_ALIASES, "path_raw": ("ImagePath", "DriverpathOrCmdline")}), "drivers": M("memory", "driver", "memory_driver", summary=("Name", "DriverName"), aliases={**COMMON_ALIASES, "path_raw": ("DriverPath", "DriverName")}), "findevil": M("detection", "memprocfs_findevil", "memory_indicator", status="detection_result", summary=("ProcessName", "Type", "Description"), aliases={**COMMON_ALIASES, "path_raw": ("ProcessName",)}), "timeline_process": M("event", "memory_process_event", "memory_timeline", times=(("Time", "event_created"),), summary=("Action", "Text"), aliases={**COMMON_ALIASES, "path_raw": ("Text",)}), "modules": M("memory", "module", "memory_module", summary=(), aliases=COMMON_ALIASES), "handles": M("memory", "handle", "memory_handle", summary=(), aliases=COMMON_ALIASES)}, types=("memory/process", "memory/network", "memory/service", "memory/driver", "memory/module", "memory/handle", "detection/memprocfs_findevil")),
    R("sqlecmd", "sqlsecmd_csv_v1", "csv", [S("csv_rows", "*.csv", "csv", allow_empty=True)], {"csv_rows": M("artifact", "sqlite_record", "sqlite_artifact", times=(("VisitTime (Local)", "visited"), ("LastVisitedTime (Local)", "visited"), ("LastVisitTime", "visited"), ("Timestamp", "timestamp")), summary=("URL", "Title", "URLTitle", "KeywordSearchTerm", "SourceFile"), aliases={**COMMON_ALIASES, "path_raw": ("SourceFile",), "url": ("URL",)})}, types=("artifact/sqlite_record",), notes=("Bundled Maps_Clean excludes malformed tab-indented .smap files without modifying the original Maps directory.",)),
    R("juntei", "juntei_jsonl_v1", "jsonl", [S("records", "juntei.jsonl", "jsonl", allow_empty=True)], {"records": M("artifact", "juntei_record", "forensic_artifact", times=(("VisitTime", "visited"), ("LastVisitTime", "visited"), ("KeyLastWritten", "registry_last_write")), summary=("RecordType", "URL", "Title", "ExecutableName", "Mechanism", "Data", "Host"), aliases={**COMMON_ALIASES, "path_raw": ("ExecutablePath", "ImagePath", "SourceFile"), "url": ("URL",)})}, types=("artifact/juntei_record",), notes=("Preserves per-mode JSONL fields including Juntei-specific metadata; unsupported modes are not advertised.",)),
    R("takajo", "takajo_directory_v1", "auto_structured", [S("csv", "takajo/*.csv", "csv", required=False, allow_empty=True), S("ioc_text", "takajo/*.txt", "text", required=False, allow_empty=True)], {"csv": M("event", "takajo_output", "event_postprocessing", times=(("Timestamp", "observed"), ("datetime", "observed")), summary=("Computer", "RuleTitle", "Count"), aliases=COMMON_ALIASES), "ioc_text": M("indicator", "takajo_ioc", "indicator", summary=("value",))}),
    R("volatility-3", "volatility3_json_v1", "json", [S("plugin_json", "_execution_stdout.log", "json", logs=True)], {"plugin_json": M("memory", "volatility_record", "memory_volatility", times=(("CreateTime", "process_created"), ("ExitTime", "process_exited")), summary=("ImageFileName", "Name", "CommandLine", "LocalAddr", "ForeignAddr", "HandleValue", "Type", "ServiceName", "Path"), aliases={**COMMON_ALIASES, "path_raw": ("ImageFileName", "Name", "Path", "DriverName", "ServiceName")})}, types=("memory/volatility_record",), notes=("Volatility 3 plugin JSON output; plugin name is recorded in run options/provenance and all original fields are preserved in attributes.",)),
    R("srumecmd", "srumecmd_csv_v1", "csv", [S("srum_rows", "*_SrumECmd_*_Output.csv", "csv", allow_empty=True)], {"srum_rows": M("artifact", "srum_record", "srum_database", times=(("Timestamp", "observed"), ("ExeTimestamp", "file_modified"), ("EndTime", "observed")), summary=("ExeInfo", "ExeInfoDescription", "Sid", "UserName", "AppId", "ProfileName"), aliases={**COMMON_ALIASES, "path_raw": ("ExeInfo", "ExeInfoDescription"), "sid": ("Sid",), "user_name": ("UserName",)})}, types=("artifact/srum_record",), notes=("Per-table SrumECmd CSV rows are preserved; source filename identifies the SRUM table and all original columns remain in attributes.",)),
    R("wxtcmd", "wxtcmd_csv_bundle_v1", "csv", [S("activity", "*_Activity.csv", "csv", allow_empty=True), S("package_ids", "*_Activity_PackageIDs.csv", "csv", allow_empty=True)], {"activity": M("activity", "wxt_activity", "windows_timeline", times=(("StartTime", "activity_started"), ("EndTime", "activity_ended"), ("LastModifiedTime", "modified"), ("ExpirationTime", "expired")), summary=("DisplayText", "Executable", "ActivityType", "AppActivityId"), aliases={**COMMON_ALIASES, "path_raw": ("Executable", "DisplayText")}), "package_ids": M("artifact", "wxt_package_id", "windows_timeline", times=(("Expires", "expired"),), summary=("Platform", "Name", "AdditionalInformation"), aliases={**COMMON_ALIASES, "path_raw": ("Name",)})}, types=("activity/wxt_activity", "artifact/wxt_package_id"), notes=("WxTCmd Activity and Activity_PackageIDs CSVs are retained separately and normalized with original columns preserved.",)),
    R("oledump", "oledump_json_v1", "json_items", [S("streams", "_execution_stdout.log", "json", logs=True, allow_empty=True)], {"streams": M("document", "ole_stream", "ole_document", summary=("name",), aliases={"path_raw": ("name",)})}, types=("document/ole_stream",), notes=("OLEDump -j stream inventory JSON is normalized; stream content remains available as base64 in attributes and is not interpreted.",)),
)

REGISTRY = MappingProxyType({registration.tool_id: registration for registration in _REGISTRATIONS})


def get_registration(tool_id: str) -> ParserRegistration:
    try:
        return REGISTRY[tool_id]
    except KeyError as exc:
        raise KeyError(f"PARSER_NOT_REGISTERED: {tool_id}") from exc


def normalize_relative_path(value: str) -> str:
    path = value.replace("\\", "/")
    while "//" in path:
        path = path.replace("//", "/")
    if path.startswith("/") or any(part == ".." for part in PurePosixPath(path).parts):
        raise ValueError("OUTPUT_PATH_ESCAPE")
    return path


def select_output(tool_id: str, relative_path: str) -> tuple[ParserRegistration, OutputSelector] | None:
    registration = get_registration(tool_id)
    normalized = normalize_relative_path(relative_path)
    lowered = normalized.lower()
    for selector in registration.selectors:
        if fnmatchcase(lowered, selector.relative_path_glob.lower()):
            return registration, selector
    return None


class ParserStreamError(RuntimeError):
    """A selected source failed after binding or while streaming records."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _raise_ingestion_error(code: str, message: str):
    """Raise the normalization layer's stable error when it is available."""
    try:
        from normalization.errors import NormalizationError
    except ImportError as exc:  # Registry remains usable without normalization on sys.path.
        raise ParserStreamError(code, message) from exc
    raise NormalizationError(code, message, 4)


def _ingestion_id_for_source(source) -> str:
    source_output_id = str(getattr(source, "source_output_id", ""))
    prefix, separator, suffix = source_output_id.rpartition("-S")
    if separator and suffix.isdigit() and prefix:
        return prefix
    return "I-00000000-000000-000000"


def _parse_source(source):
    """Adapt normalization.models.SourceOutput to the parser streaming contract."""
    # Lazy import avoids registry <-> engine import recursion.
    from .engine import parse_output

    context = ParseContext(
        case_id=source.case_id,
        ingestion_id=_ingestion_id_for_source(source),
        run_id=source.run_id,
        case_job_id=source.case_job_id,
        evidence_ids=tuple(source.evidence_ids),
        tool_id=source.tool_id,
        tool_version=source.tool_version,
        source_file=str(source.path),
        source_relative_path=source.relative_path,
        source_sha256=source.expected_sha256,
    )
    result = parse_output(source.path, context, role=source.parser_role)
    for record in result.records:
        yield record
    # Rejections are emitted after the record generator has populated the list.
    for rejection in result.rejections:
        yield {
            "kind": "rejection",
            "rejection": {
                "error_code": rejection.error_code,
                "error_message": rejection.error_message,
                "source_locator": dict(rejection.source_locator),
                "raw": rejection.raw_excerpt,
                "raw_sha256": rejection.raw_sha256,
                "field_name": rejection.field_name,
            },
        }
    report = result.report
    if report.status == "unsupported":
        raise ParserStreamError(report.error_code or "UNSUPPORTED_OUTPUT_ROLE", report.error_message or "Unsupported parser output role")
    # Row rejections alone produce a safe partial result. A file-level error has
    # error_code set and must mark this source failed in normalization.
    if report.status == "failed" or report.error_code:
        raise ParserStreamError(report.error_code or "PARSER_SOURCE_FAILED", report.error_message or "Parser source failed")


def resolve_for_job(job: dict, outputs: list[dict]) -> dict:
    """Return a normalization-compatible parser binding for an execution job."""
    tool_id = str(job.get("tool_id", ""))
    try:
        registration = get_registration(tool_id)
    except KeyError:
        _raise_ingestion_error("PARSER_NOT_REGISTERED", f"No parser registered for tool {tool_id!r}")

    if registration.support_status != "supported":
        _raise_ingestion_error(
            "UNSUPPORTED_OUTPUT_ROLE",
            f"{tool_id} output is registered as {registration.support_status}; direct ingestion is unavailable",
        )

    selected_outputs = []
    matched_roles: set[str] = set()
    opaque_matches: list[str] = []
    for output in outputs:
        relative = normalize_relative_path(str(output.get("relative_path", "")))
        match = select_output(tool_id, relative)
        if match is None:
            continue
        selector = match[1]
        if selector.opaque:
            opaque_matches.append(relative)
            continue
        selected_outputs.append({
            **output,
            "relative_path": relative,
            "role": selector.role,
            "parser_role": selector.role,
            "format": selector.formats[0],
        })
        matched_roles.add(selector.role)

    missing_required = [
        selector.role for selector in registration.selectors
        if selector.required and not selector.opaque and selector.role not in matched_roles
    ]
    if missing_required:
        _raise_ingestion_error(
            "UNSUPPORTED_OUTPUT_ROLE",
            f"{tool_id} is missing required parser output role(s): {', '.join(missing_required)}",
        )
    if not selected_outputs:
        detail = f"; opaque matches: {', '.join(opaque_matches)}" if opaque_matches else ""
        _raise_ingestion_error("UNSUPPORTED_OUTPUT_ROLE", f"No supported output role selected for {tool_id}{detail}")

    return {
        "parser_id": registration.parser_id,
        "parser_version": registration.parser_version,
        "parse": _parse_source,
        "selected_outputs": selected_outputs,
        "metadata": {
            "validation_status": registration.validation_status,
            "support_status": registration.support_status,
            "limitations": list(registration.notes),
            "opaque_companions": opaque_matches,
        },
    }


def registry_document() -> dict:
    return {
        "schema_version": "1.0",
        "processing_validated_tool_count": len(REGISTRY),
        "tools": [
            {
                "tool_id": r.tool_id,
                "parser_id": r.parser_id,
                "parser_version": r.parser_version,
                "strategy": r.strategy,
                "validation_status": r.validation_status,
                "support_status": r.support_status,
                "expected_record_types": list(r.expected_record_types),
                "selectors": [s.__dict__ for s in r.selectors],
                "notes": list(r.notes),
            }
            for r in _REGISTRATIONS
        ],
    }
