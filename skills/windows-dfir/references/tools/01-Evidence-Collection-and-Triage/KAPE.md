# KAPE

**Category:** `01-Evidence-Collection-and-Triage`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD/GUI`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/01-Evidence-Collection-and-Triage/KAPE.md`

## Purpose and supported forensic artifacts

Kroll Artifact Parser and Extractor: target/module based live or mounted-source triage collection and bundled processing.

- **Artifacts / inputs:** Triage file collection, registry/event artifacts via Targets and Modules.
- **Matrix supported inputs:** live triage targets / paths

## Installed version and verified executable path

- **Inventory version:** `1.3.0.2`
- **Verified file/version output:** `1.3.0.2`
- `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\KAPE\kape.exe` — verified exists (file); file_version=1.3.0.2
- `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\KAPE` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** KAPE Modules/Targets (bundled); .NET Framework
- **Privileges:** Administrator/elevated
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\01-Evidence-Collection-and-Triage\KAPE\kape.exe" --help` | ran | 0 | stdout 5736 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\KAPE\kape.exe --help` (exit 0):

```text
KAPE version 1.3.0.2 Author: Eric Zimmerman (kape@kroll.com)

	tsource		Target source drive to copy files from (C, D:, or F:\ for example)
	target		Target configuration to use
	tdest		Destination directory to copy files to. If --vhdx, --vhd or --zip is set, files will end up in VHD(X) container or zip file
	tlist		List available Targets. Use . for Targets directory or name of subdirectory under Targets.
	tdetail		Dump Target file details
	tflush		Delete all files in 'tdest' prior to collection
	tvars		Provide a list of key:value pairs to be used for variable replacement in Targets. Ex: --tvars user:eric would allow for using %user% in a Target which is replaced with eric at runtime. Multiple pairs should be separated by ^
	tdd		Deduplicate files from --tsource (and VSCs, if enabled) based on SHA-1. First file found wins. Default is TRUE

	msource		Directory containing files to process. If using Targets and this is left blank, it will be set to --tdest automatically
	module		Module configuration to use
	mdest		Destination directory to save output to
	mlist		List available Modules. Use . for Modules directory or name of subdirectory under Modules.
	mdetail		Dump Module processors details
	mflush		Delete all files in 'mdest' prior to running Modules
	mvars		Provide a list of key:value pairs to be used for variable replacement in Modules. Ex: --mvars foo:bar would allow for using %foo% in a module which is replaced with bar at runtime. Multiple pairs should be separated by ^
	mef		Export format (csv, html, json, etc.). Overrides what is in Module config

	sim		Do not actually copy files to --tdest. Default is FALSE
	vss		Process all Volume Shadow Copies that exist on --tsource. Default is FALSE

	vhdx		The base name of the VHDX file to create from --tdest. This should be an identifier, NOT a filename. Use this or --vhd or --zip
	vhd		The base name of the VHD file to create from --tdest. This should be an identifier, NOT a filename. Use this or --vhdx or --zip
	zip		The base name of the ZIP file to create from --tdest. This should be an identifier, NOT a filename. Use this or --vhdx or --vhd

	scs		SFTP server host/IP for transferring *compressed VHD(X)* container
	scp		SFTP server port. Default is 22
	scu		SFTP server username. Required when using --scs
	scpw		SFTP server password
	scd		SFTP default directory to upload to. Will be created if it does not exist
	scc		Comment to include with transfer. Useful to include where a transfer came from. Defaults to the name of the machine where KAPE is running

	s3p		S3 provider name. Example: spAmazonS3 or spGoogleStorage. See 'https://bit.ly/34s9nS6' for list of providers. Default is 'spAmazonS3'
	s3r		S3 region name. Example: us-west-1 or ap-southeast-2. See 'https://bit.ly/3aNxXhc' for list of regions by provider
	s3b		S3 bucket name
	s3k		S3 Access key
	s3s		S3 Access secret
	s3st		S3 Session token
	s3kp		S3 Key prefix. When set, this value is used as the beginning of the key. Example: 'US1012/KapeData'
	s3o		When using 'spOracle' provider, set this to the 'Object Storage Namespace' to use
	s3c		Comment to include with transfer. Useful to include where a transfer came from. Defaults to the name of the
...[truncated; run the installed command with -h for full options]
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `kape.exe --help  (verified)`
- `kape.exe --tsource C: --tdest "D:\DFIR-Cases\cases\<case_id>\output\KAPE" --target <Target> --module <Module>  (baseline inventory pattern; flags shown in verified help)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** txt,csv,jsonl
- **Output formats (Phase 4A / help-derived):** help mentions: CSV, JSON/JSONL, Markdown/HTML
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Admin for many targets

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Partial
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\kape\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "KAPE" --tool-version "1.3.0.2" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\kape\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor-kape
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

