# Go/Rust 静态工具链与工作区笔记

## Go

- 先运行 `file`、`go version -m <bin>`、`go tool buildid <bin>`、`go tool nm <bin>`。
- GoReSym 推荐命令：
  `/opt/security-tools/goresym/GoReSym -t -d -p -strings <bin> > goresym.json`
  - `-t` 才会枚举 `Types`/`Interfaces`；缺少 `-t` 时这两个字段可能为 `null`，不是“无类型”。
  - `-p` 导出源码路径，`-strings` 导出 Go internment 字符串；解析时所有 list/dict 字段都要做 `null` 归一化。
  - 已 `strip` 的 Go 二进制仍可能恢复 `UserFunctions`/`StdFunctions`/`Files`/`Strings`；`go version -m` 也常能保留 build info。
  - 上游仓库 README 已标记 archived，生产环境固定版本并记录；不要把“缺失符号”直接判为无 Go 元数据。
- Redress 常用命令：
  - `redress info <bin>`：OS/Arch/Compiler/Build ID/GoRoot/Main root/build flags。
  - `redress packages <bin> --std --vendor --unknown --filepath`：main、第三方、标准库和未知包。
  - `redress types all|struct|interface <bin> --std --vendor --methods`；`redress source <bin>`；`redress moduledata <bin>`。
  - Redress 输出为文本，保留 raw 输出后解析；它使用 GoRE 库，所以 Redress 与 GoRE 不能算独立 corroboration，GoReSym 才是独立路径。
- GoStringUngarbler 依赖 unicorn 仿真并会 patch 二进制，只覆盖旧 Go/Garble 范围；Phase 3D 默认排除，不要在“static-only”任务中自动启用。

## Rust

- 符号/地址/大小：`llvm-nm -S --defined-only <bin>`；必要时加 `-C`。
- 对同一批原始符号分别运行：
  ```bash
  rustfilt < symbols.txt > rustfilt.txt
  llvm-cxxfilt < symbols.txt > llvm.txt
  c++filt < symbols.txt > gnu.txt
  ```
  - `rustfilt 0.2.2`（`rustc-demangle 0.1.28`）通常输出 `crate::module::function`；`llvm-cxxfilt` 对 v0 符号可能保留 `crate[hash]` 的 disambiguator，GNU `c++filt` 可能有另一种 hash 形式。保留三份结果并报告 discrepancy，不要静默选一个覆盖其他。
  - 安装 rustfilt 0.2.2：`cargo install rustfilt --version 0.2.2 --root /opt/security-tools/rustfilt`，再 symlink 到 `/usr/local/bin/rustfilt`；系统 apt 版本可能较旧。
- 独立结构/DWARF 证据：`llvm-readobj`、`llvm-objdump`、`llvm-dwarfdump --debug-info <bin>`、GNU `readelf -n`/`objdump`。DWARF `DW_AT_producer` 可给出 rustc/LLVM 版本证据；build-id、`.comment`、panic 字符串和 `src/` 路径可作为编译器/目标线索，但不足以单独证明精确依赖版本。
- 完全 stripped 的 Rust 二进制没有符号可供 demangle；只能报告缺失或使用原生引擎的函数边界/字符串 xref，不能编造原始函数名。

## 原生集成与安全

- Go/Rust 二进制仍是原生二进制：语言提取器负责 compiler/metadata/package/crate/symbol/string 层；disassembly/decompiler/xref/callgraph 使用 IDA（优先）、Ghidra、radare2 的既有 Phase 3A/3D 工作区基础设施。
- 地址统一：以归一化 VA 作为主键，保留 RVA、file offset、image base、PIE/relocation 信息；跨工具合并前先核实基址和架构。
- 不自动重命名或写回 IDA 数据库、Ghidra 项目或 OmniIDB 工作区；原始符号与恢复符号独立保存，通过结构化导出供后续原生分析使用。
- 任何分析子进程以非 root（`nobody`）、`unshare --net`、`setpriv --no-new-privs`、私有 HOME/TMP/XDG 和资源限制运行；不执行/加载样本，不允许网络访问分析产物。
- 保留每个工具 raw 输出与归一化 catalog；记录工具版本、提取方法、地址、原值、归一值、置信度、缺失/冲突和截断。
