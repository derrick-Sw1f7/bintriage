# bintriage

## 说明

`bintriage` 是一个偏防御用途的开源二进制审计 CLI，面向授权评估、加固检查和教学演示。它不会生成利用链，也不尝试自动化攻击式挖洞。

### 功能

- 识别 `PE`、`ELF` 和基础 `Mach-O` 二进制
- 支持目录递归扫描
- 输出架构、位数等基础元数据
- 检查常见缓解机制
  - PE: `ASLR`、`DEP/NX`、`CFG`、`High Entropy VA`、`SafeSEH/NoSEH`
  - ELF: `PIE`、`NX`、`RELRO`、栈 canary 启发式
  - Mach-O: `PIE`、签名存在性、加密标记、栈 canary 启发式
- 提取导入 API 或动态符号
- 扫描可打印字符串并标记危险 API、函数和常见 sink
- 可选接入只读外部分析
  - `radare2/rabin2`
  - `Ghidra analyzeHeadless`
- 支持文本和 JSON 输出

### 安装


```bash
python -m pip install -e .
```

### 用法

```bash
bintriage ./sample.exe
bintriage ./sample.elf --format json
bintriage ./firmware.bin --min-string-length 6
bintriage ./samples --recursive
bintriage ./sample.exe --external auto
bintriage ./sample.exe --external r2
bintriage ./sample.exe --external ghidra
bintriage ./sample.exe --external all
```

### 外部工具说明

- `--external auto` 当前默认启用轻量级 `radare2/rabin2` 增强
- `--external ghidra` 和 `--external all` 会调用 `analyzeHeadless`，使用临时项目提取只读元数据
- 可通过以下环境变量指定工具路径
  - `BINTRIAGE_RABIN2`
  - `GHIDRA_HEADLESS`
  - `GHIDRA_INSTALL_DIR`
- Windows 下如果工具安装在 `~/Tools/radare2` 或 `~/Tools/ghidra`，项目也会尝试自动发现

### 已验证环境

- Windows PowerShell 5.1
- Python 3.12
- Java 21
- `radare2 6.1.4`
- `Ghidra 12.0.4`

### 示例输出

```text
File: sample.exe
Type: PE32+
Architecture: x86_64

Mitigations
  ASLR: enabled
  DEP/NX: enabled
  CFG: disabled

Findings
  [medium] Missing CFG
  [high] Risky import: strcpy
```

### 项目范围

这是一个 triage 辅助工具，不是反编译器、反汇编器、模糊测试器、符号执行引擎，也不是利用框架。

## Intruction

`bintriage` is a defensive open-source CLI for binary auditing. It is meant for authorized assessment, hardening review, and teaching. It does not generate exploits or automate offensive vulnerability discovery.

### Features

- Detects `PE`, `ELF`, and basic `Mach-O` binaries
- Recursively scans directories
- Reports metadata such as architecture and bitness
- Checks common mitigation features
  - PE: `ASLR`, `DEP/NX`, `CFG`, `High Entropy VA`, `SafeSEH/NoSEH`
  - ELF: `PIE`, `NX`, `RELRO`, stack canary heuristics
  - Mach-O: `PIE`, code signature presence, encryption marker, stack canary heuristics
- Extracts imports or dynamic symbols
- Scans printable strings and flags risky APIs, functions, and sink patterns
- Optionally enriches reports with read-only external analysis from
  - `radare2/rabin2`
  - `Ghidra analyzeHeadless`
- Produces text and JSON output

### Installation


```bash
python -m pip install -e .
```

### Usage

```bash
bintriage ./sample.exe
bintriage ./sample.elf --format json
bintriage ./firmware.bin --min-string-length 6
bintriage ./samples --recursive
bintriage ./sample.exe --external auto
bintriage ./sample.exe --external r2
bintriage ./sample.exe --external ghidra
bintriage ./sample.exe --external all
```

### External Tooling

- `--external auto` currently enables lightweight `radare2/rabin2` enrichment
- `--external ghidra` and `--external all` invoke `analyzeHeadless` with a temporary project for read-only metadata extraction
- You can override tool discovery with
  - `BINTRIAGE_RABIN2`
  - `GHIDRA_HEADLESS`
  - `GHIDRA_INSTALL_DIR`
- On Windows, installs under `~/Tools/radare2` or `~/Tools/ghidra` are also auto-discovered

### Verified Setup

- Windows PowerShell 5.1
- Python 3.12
- Java 21
- `radare2 6.1.4`
- `Ghidra 12.0.4`

### Example Output

```text
File: sample.exe
Type: PE32+
Architecture: x86_64

Mitigations
  ASLR: enabled
  DEP/NX: enabled
  CFG: disabled

Findings
  [medium] Missing CFG
  [high] Risky import: strcpy
```

### Scope

This project is a triage helper. It is not a decompiler, disassembler, fuzzer, symbolic execution engine, or exploit framework.

