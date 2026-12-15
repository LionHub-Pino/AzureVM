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

7. **v8.0.0 Anti-Deobfuscation Hardening (Luraph v15.2+ & Anti-`getgc()` Parity)**:
   - Encrypted all boot/retry/runtime error & keyword strings (`KS0`, `ERR_*`, `TRACE_NEEDLES`) with per-build rolling-key decoders (`DEC0`), removing `string.char(...)` plaintext tells and dead `if true`/`if not true` branches.
   - Added runtime-coupled `obf_num_rt` (`rtz_v = #vtab - 255`), shuffled `w2` bitfields in `isa.lua`/`encoder.lua`/`generator.lua`, expanded true polymorphic opcode variants (`CALL`, `RETURN`, `CLOSURE`, `FORLOOP`, `EQ`, `LT`, `TEST`, `DIV`, `MOD`, `GETGLOBAL_CALL`, `MOVE_RETURN`), added `rawget(_G, k)` fast-path, mid-VM integrity check, `debug.getinfo(2, "S")` call-stack check, and a 4-slot LRU ephemeral string cache (cleared on exit) to resist Roblox `getgc(true)` harvesting.
   - Eliminated the central `w1`/`w2` operand unpacker in the `while` loop (shrunk `S_MAP` to 5 shuffled slots `R, pc, top, w1, w2` with on-demand per-handler decoding) and coupled `k1`/`k2` instruction PRFs non-linearly to `inv_sbox[(pc + ek) % 256]`.

8. **v5.0 State-Machine + Method-Factory Backend (`src/azurevm/vm/statemachine.lua`, preset `HydroMax`)**:
   - Triggered by blind LLM deobf test #1 (`10dee990`) cracking the v4.0 Bytecode VM (`AzureGodUltra`) in 118s by reversing the single Base85 blob + central constant pool + 1-to-1 opcode map.
   - `HydroMax` removes the Base85 blob, constant pool, `parse_proto`, and `dtbl0..3` completely: each proto compiles to a standalone numeric state-machine dispatched by an `O(log N)` BST (`st < mid`) with non-linear modular/affine transitions, `st`-keyed inline numbers/strings via an 8-slot method-factory (4 real + 4 fake decoders), permuted shared mutable cells, and honeypot decoy states. Blind LLM test #2 (`935d8b35`) hung/failed with zero secrets recovered.
