# Memory: AzureVM Architecture & Decisions

## Key Architectural Decisions (ADR)
1. **Clean-Room Pure-Lua v6.0.0 Engine (zero Prometheus runtime dependency)**:
   - Problem: Legacy releases depended on `src/prometheus/` runtime modules, Prometheus-only AST passes (`ConstantArray`, `EncryptStrings`, `WrapInFunction`), and `loadstring` bytecode compilation.
   - Solution: All parsing, IR lowering, hardening passes, encoding, and VM emission now live under `src/azurevm/`. Legacy `src/prometheus.lua`, `src/cli.lua`, `cli.lua`, and `src/highlightlua.lua` are lightweight standalone compatibility shims with zero broken `prometheus.*` requires.

2. **Preset Hygiene & Zero Dead Steps (`src/presets.lua`)**:
   - Problem: `Weak`, `Medium`, and `Strong` still listed Prometheus-only step names silently ignored by `src/azurevm/pipeline.lua`. Additionally, `presets["Balanced"]` was defined and then overwritten by `presets["Balanced"] = presets["Medium"]`.
   - Solution: Removed all stale Prometheus step names and duplicate `Vmify` entries; fixed the `Balanced` overwrite; wired every preset solely to supported pipeline steps (`SplitStrings`, `NumbersToExpressions`, `MixedBooleanArithmetic`, `OpaquePredicates`, `DeepControlFlowFlattening`, `AzureVM`/`Vmify`, `SafeRetryWrapper`).

3. **Immutable Config Cloning in CLI (`azure_obf.lua` & `src/cli.lua`)**:
   - Problem: CLI mutated shared preset tables directly when setting `--header`, `--compact`, or `--retry-count`.
   - Solution: Deep-clone preset tables before applying CLI overrides, and explicitly reject `NaN`/`Inf`/non-integer values in `--seed` and `--retry-count`.

4. **Multi-Handler Opcode Splitting & Keyed SPN Dispatch**:
   - Opcodes are mapped across multiple handler variants (`NumVariants`) and dispatched through non-linear keyed S-Box tables packed as byte strings (`v[c]` lookup), avoiding affine `(op * mul + add) % 256` formulas and `%8` decoy tells.

5. **Single-Line Output Invariant & Compact Mode**:
   - Default output emits line 1 header comment (`-- ...`), line 2 blank, line 3 single physical line `return(function(...) ... end)(...);`.
   - `--compact` emits a single physical line including the header comment with zero newlines.

6. **Attribution Invariant**:
   - All documentation and core entrypoints publicly credit **Prometheus** (by levno-710) as the historical AST pipeline foundation / inspiration.
