# IDALib on Linux (IDA 9.3)

Use this path on the Linux VPS instead of the Windows PowerShell / `ida-pro-mcp` workflow. It is headless, deterministic, and verified against a compiled benign ELF fixture.

## Verified layout

- IDA root: `/opt/security-tools/ida-pro` (IDA 9.3, build `260213`, SDK `930`)
- Dedicated interpreter: `/opt/security-tools/ida-python/bin/python3` (Python 3.14.4, isolated venv)
- Official wheel: `/opt/security-tools/ida-pro/idalib/python/idapro-0.0.7-py3-none-any.whl`
- Activation script: `/opt/security-tools/ida-pro/idalib/python/py-activate-idalib.py`
- User config: `/root/.idapro/ida-config.json` (`Paths.ida-install-dir`)
- IDALib bridge: `/opt/security-tools/ida-pro/libidalib.so`
- IDAPython modules: `/opt/security-tools/ida-pro/python`

## Configuration procedure

Run only from the dedicated environment; never install the IDALib package from PyPI or another source.

```bash
VENV=/opt/security-tools/ida-python
PY="$VENV/bin/python3"
WHEEL=/opt/security-tools/ida-pro/idalib/python/idapro-0.0.7-py3-none-any.whl
PIP_NO_INDEX=1 "$PY" -m pip install --no-deps --force-reinstall "$WHEEL"
"$PY" /opt/security-tools/ida-pro/idalib/python/py-activate-idalib.py -d /opt/security-tools/ida-pro
```

The configuration file should contain:

```json
{"Paths": {"ida-install-dir": "/opt/security-tools/ida-pro"}}
```

Do not touch licence files or licensing components. `IDADIR` is not required when the config file is set, but if present it overrides the config.

## Recommended invocation

Always invoke the dedicated interpreter by absolute path with `-I` and a sanitised environment:

```bash
env -i \
  HOME=/root \
  PATH=/usr/local/bin:/usr/bin:/bin \
  LANG=C.UTF-8 \
  TMPDIR=/path/to/task/workspace \
  PYTHONNOUSERSITE=1 \
  /opt/security-tools/ida-python/bin/python3 -I /path/to/script.py
```

If the caller needs inherited non-IDA variables, at minimum set `PATH=/usr/local/bin:/usr/bin:/bin` before launching Python.

### Why the sanitised PATH matters

Hermes' gateway PATH puts its own Python virtual environment before `/usr/bin`. When IDALib initialises with that PATH, it changes `sys.executable` to the Hermes venv interpreter and emits RuntimeWarnings such as:

```text
Unexpected value in sys.prefix, expected .../venv, got /opt/security-tools/ida-python
```

The same effect was observed with headless `idat` (`python_executable` pointed to the Hermes venv). With the sanitised PATH, IDALib keeps `/opt/security-tools/ida-python/bin/python3` and `idat` uses `/usr/bin/python3`. `-I` also prevents `PYTHONPATH` and user-site packages from entering `sys.path`.

## Python compatibility

- `idapyswitch` says the minimum supported Python version is 3.8 and this host selected `libpython3.14.so.1.0`.
- The installed IDA Python bytecode is tagged `cpython-314`; the verified runtime is Python 3.14.4.
- The issued wheel's `Requires-Python: >=3.8` metadata does not prove the native IDA 9.3 payload works with every Python 3.8–3.13 interpreter. Do not assume; test with the actual interpreter if another version is required.
- `idapro` 0.0.7 is tied to IDA 9.3. Do not upgrade the wheel independently of IDA.

## Verified API rules (IDA 9.3 / idapro 0.0.7)

- Import `idapro` **before** any `ida_*` module. It initialises IDALib and adds IDA's Python paths.
- `idapro.open_database(path, run_auto_analysis)` returns a raw integer: `0` means success, `1` means failure in the verified setup. It does not reliably raise on open failure; check the return value.
- Wrap database work in `try/finally` and call `idapro.close_database(save=True)` to save or `save=False` to discard.
- The library is single-threaded and must be used on the thread that initialised it. Use a fresh process per parallel task. Sequential open/close cycles in one process are supported.
- Call `ida_auto.auto_wait()` after opening when autoanalysis is requested.
- Functions: `idautils.Functions()` + `ida_funcs.get_func_name(ea)`.
- Segments: `ida_segment.get_segm_qty()`, `getnseg(i)`, `get_segm_name(seg)`.
- Imports: `ida_nalt.get_import_module_qty()`, `get_import_module_name(i)`, `enum_import_names(i, callback)`. ELF import names may include version suffixes such as `printf@@GLIBC_2.2.5`; test by substring, not exact equality.
- Exports/entry points: `idautils.Entries()` returns tuples `(index, ordinal, ea, name)`. With ELF fixtures built with `-Wl,--export-dynamic`, global functions and data appear here.
- Strings: `idautils.Strings()` then `strings.setup(minlen=4, only_7bit=True)` before iterating; use `str(item)`.
- Cross-references: `idautils.XrefsTo(ea)` and `XrefsFrom(ea)`.
- Disassembly: prefer iterating `idautils.FuncItems(ea)` and applying `ida_lines.tag_remove(idc.generate_disasm_line(ea, 0))`. In the 9.3 verification, `ida_lines.generate_disassembly(main_ea, 80, False, True, None)` returned only 15 header/prologue lines and omitted the body; validate that the returned text actually contains the expected call instructions.
- Hex-Rays: call `ida_hexrays.init_hexrays_plugin()` **after** opening the database. It returns true on this licensed host (decompiler version `9.3.0.260213`). `ida_hexrays.decompile(ea)` returns a cfunc pointer; its `get_pseudocode()` items are `simpleline_t` objects, not plain strings:
  ```python
  for line in cfunc.get_pseudocode():
      text = getattr(line, "line", line)
      print(ida_lines.tag_remove(str(text)))
  ```
  Calling `str(line)` directly yields a SWIG proxy repr and will make pseudocode assertions fail.
- `ida_api.IDA_SDK_VERSION` is `930`; `idapro.get_library_version()` returned `(9, 3, 260213)`. `IDAPYTHON_VERSION` is exposed as a global in headless IDAPython scripts (`[9, 3, 0]`); do not expect the same global to exist in every IDALib process.

## Minimal working example

```python
import idapro
import ida_auto
import ida_funcs
import ida_hexrays
import ida_lines
import idautils
import idc

rc = idapro.open_database("/path/to/copy-of-benign.bin", True)
if rc != 0:
    raise RuntimeError(f"IDA open failed: {rc}")
try:
    ida_auto.auto_wait()
    for ea in idautils.Functions():
        print(hex(ea), ida_funcs.get_func_name(ea))
    main_ea = next((ea for ea in idautils.Functions()
                    if ida_funcs.get_func_name(ea) == "main"), None)
    if main_ea is not None:
        for ea in idautils.FuncItems(main_ea):
            print(ida_lines.tag_remove(idc.generate_disasm_line(ea, 0) or ""))
        if ida_hexrays.init_hexrays_plugin():
            cfunc = ida_hexrays.decompile(main_ea)
            if cfunc:
                for line in cfunc.get_pseudocode():
                    print(ida_lines.tag_remove(str(getattr(line, "line", line))))
finally:
    idapro.close_database(save=True)
```

## Smoke-test checklist

Run on a copied benign binary in a dedicated workspace; never point IDALib at unreviewed malware:

1. Import `idapro` and IDAPython modules.
2. Open a benign ELF with `open_database(..., True)`.
3. Wait with `ida_auto.auto_wait()`.
4. Enumerate segments, functions, imports, exports, and strings.
5. Verify xrefs to a known helper function and disassemble a known function.
6. Initialise Hex-Rays and decompile a known function; check known source strings/calls appear.
7. Save/close the database, then reopen the saved `.i64` and verify functions/strings persist.
8. Test a nonexistent path and check the non-zero raw return code instead of assuming an exception.

Expected performance on a tiny fixture: import-only ~0.2 s and ~95 MB RSS; full 16-operation smoke test ~0.5 s and ~127 MB RSS. Set larger limits for real binaries.
