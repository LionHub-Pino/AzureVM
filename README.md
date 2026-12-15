# HydroVm v5.0 (formerly AzureVM)

<div align="center">

```text
   __  __          __         _    __         
  / / / /_  ______/ /________| |  / /___ ___  
 / /_/ / / / / __  / ___/ __ \ | / / __ `__ \ 
/ __  / /_/ / /_/ / /  / /_/ / |/ / / / / / / 
/_/ /_/\__, /\__,_/_/   \____/|___/_/ /_/ /_/  
      /____/                                   
```

### Pure-Lua Clean-Room VM Obfuscator
*Custom opcode mapping • keyed SPN dispatch • rolling instruction encoding • IR transforms*

[![Website: pinoazure.xyz](https://img.shields.io/badge/Website-pinoazure.xyz-00b4d8.svg?style=flat-square)](https://pinoazure.xyz)
[![GitHub Stars](https://img.shields.io/github/stars/LionHub-Pino/HydroVm?style=flat-square&color=yellow)](https://github.com/LionHub-Pino/HydroVm/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/LionHub-Pino/HydroVm?style=flat-square&color=blue)](https://github.com/LionHub-Pino/HydroVm/network/members)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](LICENSE)
[![Lua 5.1](https://img.shields.io/badge/Lua-5.1-blue.svg?style=flat-square)](https://www.lua.org/)
[![LuaJIT](https://img.shields.io/badge/LuaJIT-Supported-blue.svg?style=flat-square)](https://luajit.org/)
[![Luau](https://img.shields.io/badge/Luau-Transpilation-yellow.svg?style=flat-square)](https://luau-lang.org/)
[![Inspired By: Prometheus](https://img.shields.io/badge/Foundation-Prometheus-blueviolet.svg?style=flat-square)](https://github.com/prometheus-lua/Prometheus)

</div>

---

## Attribution & Credits

> [!IMPORTANT]
> **Historical Foundation Notice:**  
> **HydroVm** (formerly AzureVM) builds upon the AST pipeline concepts and historical foundation of **[Prometheus Lua Obfuscator](https://github.com/prometheus-lua/Prometheus)** by **levno-710**.
>
> - **Prometheus (by levno-710):** Credited as the historical AST pipeline foundation and design inspiration.
> - **HydroVm v5.0 Engine:** Standalone clean-room Pure-Lua implementation under `src/azurevm/` featuring both the hardened Bytecode VM (`AzureGodUltra`) and the new Per-Function Numeric State-Machine + Method-Factory backend (`HydroMax` / `HydroV5`), with zero Prometheus runtime dependency and zero `loadstring` requirement.

---

## Overview

**AzureVM v7.3.0** is a self-contained, clean-room Lua/Luau virtualizer written in Pure Lua. It parses source directly through its own frontend (`src/azurevm/frontend/`), lowers to an internal IR (`src/azurevm/compiler/`), applies optional IR obfuscation passes (`src/azurevm/passes/`), and emits a polymorphic Lua VM runtime (`src/azurevm/vm/`).

- **Official Website:** [https://pinoazure.xyz](https://pinoazure.xyz)
- **Repository:** [https://github.com/LionHub-Pino/AzureVM](https://github.com/LionHub-Pino/AzureVM)

Obfuscation raises static and dynamic reverse-engineering effort, though no client-side interpreter can guarantee secrecy against an analyst with full control over the execution environment. 

---

## Key Architecture & Features

### 1. Clean-Room Frontend & Compiler
- **Luau Pre-Transpiler & Parser (`src/azurevm/frontend/`):** Parses Lua 5.1 / LuaJIT / Luau syntax directly into an internal AST without invoking `loadstring`.
- **IR Lowering & Macro Fusion (`src/azurevm/compiler/`):** Lowers AST to register-based VM IR with optional macro-opcode fusion across non-jump-target sequences.

### 2. IR Hardening Passes (`src/azurevm/passes/`)
- **String Splitting (`SplitStrings` / `ir_strings.lua`):** Breaks up literal strings before VM encoding.
- **Number Expressions & MBA (`NumbersToExpressions`, `MixedBooleanArithmetic` / `ir_mba.lua`):** Rewrites integer constants using mixed boolean-arithmetic identities.
- **Opaque Predicates (`OpaquePredicates` / `ir_opaque.lua`):** Injects invariant predicates into eligible blocks.
- **Deep Control-Flow Flattening (`DeepControlFlowFlattening` / `ir_cff.lua`):** Flattens basic blocks in IR by allocating `state_reg`/`cmp_reg`, shuffling block order, and routing transitions through an 18-bit `LOADK` + `EQ` + `JMP` state dispatcher (preserving `FORPREP`/`FORLOOP`/`TFORLOOP` and conditional skip semantics).

### 3. Polymorphic Virtual Machine (`src/azurevm/vm/`)
- **Keyed 2-Round SPN S-Box Dispatch & Shuffled State Table `S[]`:** Replaces affine opcode formulas with LCG-masked Base85 packed S-Boxes (`inv_sbox`, `spn_s1`, `spn_s2`) and consolidates VM frame state into a per-build shuffled `S[]` table.
- **Isolated Polymorphic Handlers & 2-Bank Dispatch:** Splits opcodes into 3 variants across ~194 isolated closures (real + realistic decoys without `%8` tells), wrapped in runtime-dependent opaque predicates and randomized branch inversion.
- **Dynamic Rolling Keystream & Shuffled Payload Chunks:** Couples per-PC instruction decoding (`144` `w1` bitfield layouts, arithmetic-decomposed constants) to `ew1`, Adler-32 integrity diff, and `poison_v`, packed across 4 out-of-order Base85 chunks.
- **Zero-Lag `v[c]` Lookup Decoding:** Uses a prebuilt byte lookup table for fast payload decoding on Lua 5.1, LuaJIT, and Luau.
- **Anti-Hook / Anti-Tamper / Anti-Sandbox Armor:** Optional `RuntimeChecks`, Pure Lua 5.1 primitive consistency checks (`rawequal`, `setmetatable` `__call`, `pcall` error propagation, `coroutine.status`), C-closure dump traps, string metatable guards, traceback scanners, and Roblox executor API honeypots (`RobloxAntiTamper` + `SilentPoisoning`).
- **SafeRetryWrapper:** Optional bounded fresh-state payload replay step (`--retry-count=N`, 0..100).

### 4. Output Format
- **Default:** Line 1 header comment (`-- ...`), line 2 blank, line 3 single physical line `return(function(...) ... end)(...);`.
- **`--compact`:** Emits exactly one physical line including the header comment.

---

## Presets (`src/presets.lua`)

All presets map exclusively to active pipeline steps in `src/azurevm/pipeline.lua` (no stale Prometheus-only steps).

| Preset | Pipeline Steps | Mode | Decoys | Aliases |
| :--- | :--- | :---: | :---: | :--- |
| **`AzureCore`** *(default)* | AzureVM only | 14 | default | `Classic`, `Default` |
| **`Azure14`** | SplitStrings, NumbersToExpressions, AzureVM | 14 | 1.0 | `Stealth` |
| **`Azure15`** | SplitStrings, NumbersToExpressions, AzureVM | 15 | 1.2 | `v15` |
| **`Azure15_2`** | MBA, Opaque, DeepCFF, SplitStrings, NumbersToExpressions, AzureVM (SPN, Fusion, Anti-Tamper) | 15 | 1.5 | `v15.2`, `v15_2` |
| **`AzureUltra`** | Pure VM only (SPN, Fusion, TailCallChain, Anti-Tamper) + SafeRetryWrapper (3) | 15 | 1.8 | `PureVM`, `pure` |
| **`AzureGod`** | SplitStrings, NumbersToExpressions, AzureVM | 14 | 1.5 | `Khoidieu`, `khoidieu` |
| **`AzureGod15`** | SplitStrings, NumbersToExpressions, AzureVM | 15 | 1.5 | `Biendieu`, `biendieu`, `Hardcore`, `Armor` |
| **`AzureGodUltra`** | MBA, Opaque, DeepCFF, SplitStrings, NumbersToExpressions, AzureVM (SPN, Fusion, TailCallChain, Anti-Tamper) + SafeRetryWrapper (3) | 15 | 1.8 | `Dudieu`, `dudieu`, `Immortal`, `HardcoreUltra`, `AzureGod15_2` |
| **`Fast`** | AzureVM only | 14 | 0.2 | — |
| **`Balanced`** | SplitStrings, NumbersToExpressions, AzureVM | 14 | 1.0 | — |
| **`Hardened`** | MBA, Opaque, DeepCFF, SplitStrings, NumbersToExpressions, AzureVM (SPN, Fusion) + SafeRetryWrapper (3) | 15 | 1.5 | — |
| **`Research`** | Deterministic seed (`12345`) + MBA, Opaque, SplitStrings, NumbersToExpressions, AzureVM | 15 | 1.0 | — |
| **`Weak`** | SplitStrings, AzureVM | 14 | 0.5 | `Basic`, `Life` |
| **`Medium`** | SplitStrings, NumbersToExpressions, AzureVM | 14 | 1.0 | `Standard` |
| **`Strong`** | MBA, Opaque, SplitStrings, NumbersToExpressions, AzureVM (SPN, Fusion) | 15 | 1.4 | `Solid`, `Shield` |
| **`Vmify`** | Pure VM only | 14 | 0.5 | — |
| **`Minify`** | Minimal VM wrapper | 14 | 0.0 | `Clean`, `Lite` |

---

## CLI Usage

```bash
lua5.1 azure_obf.lua <input.lua> [options]
```

### Options
```text
  -o, --out <file>       Output destination (default: <input>_protected.lua)
  --preset <name>        Protection preset (default: AzureCore)
  --header <text>        Custom comment header (default: AzureVM v7.3.0 header)
  --compact              Emit a single physical line, including header
  --retry-count <N>      Payload retries 0..100; also --retry-count=N (Ultra: 3)
  --seed <number>        Integer 1..2147483647 for deterministic compilation
  -v, --version          Show version info
  -h, --help             Show help menu
```

### Examples
```bash
# Default baseline build
lua5.1 azure_obf.lua script.lua -o out.lua

# Pure VM hardening with single-line compact output
lua5.1 azure_obf.lua script.lua --preset AzureUltra --compact -o out.lua

# Deterministic full-stack build with custom header and retry count
lua5.1 azure_obf.lua script.lua --preset AzureGodUltra --seed 12345 --retry-count=3 --header "Protected" -o out.lua
```

---

## Repository Structure

```text
AzureVM/
├── azure_obf.lua              # Primary CLI executable (v6.0.0)
├── cli.lua                    # Backward-compatible CLI launcher
├── README.md                  # Project overview and usage
├── CHANGELOG.md               # Release history
├── PROJECT.md                 # Project summary & stack
├── MEMORY.md                  # Architecture decisions (ADR)
├── TASKS.md                   # Roadmap & backlog
├── LICENSE                    # MIT License (with Prometheus attribution)
├── src/
│   ├── presets.lua            # Active AzureVM v7.3.0 preset definitions
│   ├── config.lua             # Runtime metadata (AzureVM v7.3.0)
│   ├── logger.lua             # Formatted logger
│   ├── colors.lua             # ANSI terminal colors
│   ├── highlightlua.lua       # Standalone Lua syntax highlighter
│   ├── prometheus.lua         # Backward-compatible shim (zero Prometheus deps)
│   ├── cli.lua                # Backward-compatible CLI module
│   └── azurevm/
│       ├── init.lua           # Top-level AzureVM API
│       ├── pipeline.lua       # Clean-room pipeline orchestrator
│       ├── frontend/          # Luau transpiler, lexer, parser, seed
│       ├── compiler/          # AST-to-IR, fusion, emitter
│       ├── passes/            # CFF, MBA, opaque predicates, string splitting
│       └── vm/                # Generator, encoder, ISA, runtime, retry wrapper
├── tests/                     # Verification, CLI, Luau, and E2E suites
├── scripts/                   # Build, benchmark, and check scripts
└── web/                       # Web-based obfuscation interface
```

---

## Contributors

- **LionHub-Pino (Azure)** — Project Creator, Architecture & Lead Maintainer
- **Antigravity & Gemini** — AI Engineering, VM Hardening, IR Passes & Security Verification

---

## License

Distributed under the **MIT License**.

- **Prometheus Lua Obfuscator:** Historical AST pipeline foundation & inspiration — Copyright (c) [levno-710](https://github.com/prometheus-lua) (MIT License).
- **AzureVM v7.3.0 Engine:** Copyright (c) 2026 **Azure**.
