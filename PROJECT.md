# Project: AzureVM v6.0.0 (Pure-Lua Clean-Room Engine)

## Core Mission
AzureVM v6.0.0 is a production-grade, clean-room Pure-Lua virtualizer and code protection engine. It parses Lua 5.1 / LuaJIT / Luau source directly into an internal AST and IR (zero Prometheus runtime dependency, zero `loadstring` requirement), applies optional IR hardening passes, and emits a self-contained polymorphic Lua VM runtime.

## Attribution
- **Historical AST Pipeline Foundation / Inspiration:** [Prometheus](https://github.com/prometheus-lua/Prometheus) by **levno-710**. AzureVM v6.0.0 replaces the runtime Prometheus dependency with a standalone clean-room engine under `src/azurevm/`.

## Core Architectural Stack
- **Frontend (`src/azurevm/frontend/`):** Luau transpiler, lexer, recursive-descent parser, deterministic PRNG seed module.
- **Compiler (`src/azurevm/compiler/`):** AST-to-IR lowering, IR helpers, macro-opcode fusion, bytecode emitter.
- **IR Passes (`src/azurevm/passes/`):** `ir_cff.lua` (deep control-flow flattening), `ir_mba.lua` (mixed boolean arithmetic / number expressions), `ir_opaque.lua` (opaque predicates), `ir_strings.lua` (string splitting).
- **Virtual Machine (`src/azurevm/vm/`):** `generator.lua`, `encoder.lua`, `isa.lua`, `runtime.lua`, `retry_wrapper.lua`, `init.lua`.
  - Keyed 2-round SPN S-Box dispatch (no affine formula inversion).
  - Multi-handler opcode splitting (`NumVariants`).
  - Dynamic rolling keystream coupled to VM state.
  - Per-build identifier mangling & realistic decoy handlers without `%8` tells.
  - Anti-hook / anti-tamper / anti-debug armor (`RuntimeChecks`, `RobloxAntiTamper`, `SilentPoisoning`).
  - `v[c]` byte lookup table decoding for low executor overhead.
  - Optional `SafeRetryWrapper` for bounded fresh-state payload retries.
- **CLI & Presets:** `azure_obf.lua` (primary CLI), `src/presets.lua` (17 core profiles + aliases), backward-compatible `cli.lua` / `src/cli.lua` / `src/prometheus.lua` shims.
- **Target Runtimes:** Lua 5.1, LuaJIT, Luau.
- **Website:** `https://pinoazure.xyz`
- **Repository:** `https://github.com/LionHub-Pino/AzureVM`
