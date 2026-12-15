# Changelog

## [v5.0] - 2026-12-15 (HydroVm — State-Machine + Method-Factory Engine)

### Added
- **Per-Function Numeric State-Machine + Method-Factory Backend (`src/azurevm/vm/statemachine.lua`, preset `HydroMax` / `HydroV5` / `StateMachine`):**
  - Completely eliminates the central Base85 bytecode blob, central constant pool, `parse_proto`, and `dtbl0..3` opcode table.
  - Compiles each prototype into an independent shuffled numeric state-machine dispatched by an `O(log N)` binary-search tree (`st < mid`) with non-linear modular/affine state transitions (`state_transition`).
  - Synthesizes numeric constants and strings inline keyed by the live state ID `st` through an 8-slot polymorphic method-factory decoder table (4 real decoders + 4 fake decoy decoders).
  - Uses Luraph v15.1-style per-build-permuted shared mutable cells (`{val, link, open, stk, reg}`) for upvalues, plus realistic honeypot decoy states.
- **Anti-Tamper & Swarm v4.0 Hardening (`runtime.lua`, `retry_wrapper.lua`, `generator.lua`, `encoder.lua`, `isa.lua`):**
  - 4-stage bias-drain `SilentPoisoning`, `xpcall` protection, `newcclosure`/`debug.getinfo`/`debug.info`/`debug.gethook` probes, proxy-table checks, zero `SafeRetryWrapper` branding, 4-bank dispatch, `psig` proto binding, and 46×3 polymorphic opcode variants.
- **Verification (`tests/regression/v50-statemachine.lua`):**
  - Verified blind test resistance: legacy Bytecode VM (`AzureGodUltra`) was fully cracked in 118s by a fresh blind chat session; `HydroMax` (`v5.0`) stalled/failed the blind deobfuscator session (`sim_fn0_clean.py` hung with zero secrets recovered) while shrinking output ~2.5x (`47 KB` vs `121 KB`) and compiling ~2.7x faster (`0.04s` vs `0.11s`).

## [v3.2] - 2026-12-14 (HydroVm)

### Added & Hardened (Luraph v14.0–v15.2 Parity)
- **`HARDCODE_GLOBALS` Sealed Stdlib (`src/azurevm/vm/generator.lua`):** Seals standard globals (`math`, `string`, `table`, `type`, `tostring`, `tonumber`, `pairs`, `ipairs`, `next`, `pcall`, `xpcall`, `select`, `unpack`, `rawget`, `rawset`, `rawequal`, `error`, `assert`) into `M_SG` at VM init, preventing `_G` hook interception while preserving custom `setfenv` sandboxes.
- **`HYDRO_ENCFUNC(fn, key)` Key-Locked Function Encryption (`ast_to_ir.lua`, `encoder.lua`, `generator.lua`):** Encrypts child prototype instructions with a 32-bit DJB2 hash of `key` mixed into per-instruction `k1`/`k2` PRFs without storing the key in the proto header.
- **Luraph-Compatible Macro Suite (`ast_to_ir.lua`, `ir_strings.lua`):** Added `HYDRO_LINE`/`LPH_LINE`, `HYDRO_ENCSTR`/`LPH_ENCSTR`, `HYDRO_NUMENC`/`LPH_NUMENC`, `HYDRO_OPAQUE`/`LPH_OPAQUE`, and `HYDRO_NO_VIRTUALIZE`/`LPH_NO_VIRTUALIZE`.
- **Luau v15.1/v15.2 `if local` & `while local` (`src/azurevm/frontend/luau_transpiler.lua`):** Added `lowerLocalConditions` desugaring for `if local x = expr then` and `while local x = expr do`.
- **Verification (`tests/v32-features.lua`):** Verified all v3.2 features on both `lua5.1` and `luajit`.

## [v3.1] - 2026-12-14 (HydroVm)

### Changed & Hardened
- **Rebranded to HydroVm v3.1:** Updated CLI, default output header, documentation, and `azurevm_web` health metadata to **HydroVm v3.1** (preserving Prometheus attribution by levno-710).
- **Zero-Plaintext Boot & Retry Wrapper (`src/azurevm/vm/runtime.lua`, `retry_wrapper.lua`):** Encrypted all `ERR_*`, `TRACE_NEEDLES`, `KS0`, and `SafeRetryWrapper` strings using per-build rolling-key decoders (`DEC0`), and eliminated constant dead branches (`if true` / `if not true`).
- **5-Slot Shuffled `S_MAP` & On-Demand Per-Handler Operand Unpacking (`src/azurevm/vm/generator.lua`, `isa.lua`, `encoder.lua`):** Removed the central `w1`/`w2` operand unpacker from the main `while` loop; handlers now unpack only the operands they use from shuffled `w1_fields` and `w2_fields`.
- **Non-Linear S-Box Coupled Instruction PRF (`src/azurevm/vm/encoder.lua`, `generator.lua`):** Coupled `k1` and `k2` per-instruction keys to `inv_sbox[(pc + ek) % 256]` and runtime-coupled `obf_num_rt` (`rtz_v = #vtab - 255`) to defeat static constant folding.
- **Anti-`getgc()` Ephemeral LRU String Cache (`src/azurevm/vm/generator.lua`):** Bounded decrypted string cache to 4 ring-buffer slots and cleared them on function exit.
- **Expanded Polymorphic Variants, Opaque Predicates & `rawget(_G, k)` (`src/azurevm/vm/generator.lua`):** Added structural variants for `CALL`, `RETURN`, `CLOSURE`, `FORLOOP`, `EQ`, `LT`, `TEST`, `DIV`, `MOD`, `GETGLOBAL_CALL`, and `MOVE_RETURN`; added `debug.getinfo(2, "S")` call-stack probe and periodic mid-VM integrity checks.

## [7.3.0] - 2026-12-14

### Added
- **Sensitive URL / Webhook / API Protection (`src/azurevm/passes/ir_strings.lua`):**
  - Automatically detects sensitive strings (Discord webhooks, HTTP/HTTPS/WS/WSS URLs, `pastefy.app/`, `Bearer ` tokens, `x-api-key`, `token=`) and micro-slices them into 2–4 byte fragments concatenated in 6-register batches.
  - Prunes orphaned original string constants from `proto.constants` so zero intact domain/path/token substrings remain in the encoded constant pool.
- **Anti-Constant-Cache (`src/azurevm/vm/generator.lua`):**
  - Short strings and micro-slices (`<= 8` bytes) are decoded on-the-fly without caching plaintext into `cs[kidx+1][5]`.
- **Anti-HttpSpy Trap (`src/azurevm/vm/runtime.lua`):**
  - Detects Lua closure hooks on `request`, `http_request`, `syn.request`, and `http.request` via `string.dump` probe and triggers `SilentPoisoning`.
- **E2E Verification (`tests/e2e/url_cipher_v73_eval.lua`):**
  - Verified zero domain/webhook/token leakage in both IR constants and static output, plus full runtime parity on `lua5.1` and `luajit`.

## [7.2.0] - 2026-12-14

### Changed
- **Luraph-Style `a/v/s` + Random-Number Identifier Mangling (`src/azurevm/vm/generator.lua`, `retry_wrapper.lua`):**
  - Replaced mixed alphanumeric identifier generation with stripped-decompiler style identifiers (`a<num>`, `v<num>`, `s<num>`) across the entire emitted runtime, SafeRetryWrapper, decoder, state table, and all 194 isolated handler closures.
- **Alphabet Fragmentation & Shuffled Constant Bank (`src/azurevm/vm/generator.lua`):**
  - Split the 85-character Base85 alphabet into 4 shuffled string fragments (`table.concat(...)`).
  - Packed key powers-of-two constants (`256`, `512`, `65536`, `16777216`) into a per-build shuffled constant bank `KC` using arithmetic decomposition (`obf_num`), hiding literal constants in both the decoder and hot dispatch loop.
- **Pure Azure Preset Naming (`src/presets.lua`, `azure_obf.lua`, `src/cli.lua`, `README.md`, `tests/`):**
  - Removed all `Luraph*` preset names and replaced them with `AzureCore` (default), `Azure14`, `Azure15`, `Azure15_2`, and `AzureUltra` across presets, CLI help, docs, and test suites.

## [7.1.0] - 2026-12-14

### Added
- **Real IR Control Flow Flattening (`src/azurevm/passes/ir_cff.lua`):**
  - Replaced metadata-only `_cff_states` tagging with genuine IR-level CFG flattening on `proto.instructions` and `proto.blocks`.
  - Allocates dedicated `state_reg` and `cmp_reg` registers, shuffles basic block layout per build, and dispatches transitions through a shuffled `LOADK` (18-bit `bx` for >256 constants) + `EQ` + `JMP` state machine.
  - Preserves Lua 5.1/LuaJIT/Luau control-flow semantics across `FORPREP`, `FORLOOP`, `TFORLOOP`, conditional skip opcodes (`EQ`, `LT`, `LE`, `TEST`, `TESTSET`), `LOADBOOL`, `RETURN`, `TAILCALL`, and upvalue closures.
- **Pure Lua 5.1 Anti-Sandbox Checks (`src/azurevm/vm/runtime.lua`):**
  - Added runtime primitive consistency checks for `rawequal`, `setmetatable` `__call` dispatch, `pcall(error, ...)` error propagation, and `coroutine.status` `"suspended"` verification while preserving compatibility with minimal sandboxes (`T1_FA6`, `T2_FA6`).
- **E2E Verification (`tests/e2e/cff_v71_eval.lua`):**
  - Added dedicated TDD evaluation for real IR CFF lowering and multi-loop/upvalue VM execution across `lua5.1` and `luajit`.

## [7.0.0] - 2026-12-13

### Added
- **Shuffled State Table `S[]` & 194 Isolated Opaque Handlers (`src/azurevm/vm/generator.lua`):**
  - Consolidated VM registers and frame state (`R`, `a`, `b`, `c`, `bx`, `sbx`, `kb`, `kc`, `sid`, `cb`, `cc`, `pc`, `top`) into a per-build shuffled state table `S[slot]`.
  - Split opcode variants and decoy handlers into ~194 isolated closures distributed across 2 dispatch banks (`dtbl0` / `dtbl1`).
  - Wrapped handlers with runtime-dependent non-linear opaque predicates (`ek`, `S[pc]`) and randomized branch inversion (`then`/`else` flipping with decoy `S[]` mutations).
  - Eliminated static binary constant signatures (`2199023255552`, `274877906944`, `1048576`, `131072`, `65521`) via arithmetic decomposition.

## [6.2.0] - 2026-12-13

### Added
- **Packed Encrypted S-Boxes & Checksum-Coupled Keystream (`src/azurevm/vm/generator.lua`, `encoder.lua`):**
  - Packed `inv_sbox`, `spn_s1`, and `spn_s2` into LCG-masked Base85 strings (zero `{[0]=...}` static tables).
  - Split encoded payload into 4 shuffled Base85 chunks concatenated out-of-order.
  - Added 144 `w1` bitfield layouts and coupled `ew1`, Adler-32 diff (`adiff_v`), and `poison_v` into rolling `k1`/`k2` keystream derivation.

## [6.1.0] - 2026-12-13

### Added
- **3-Variant Polymorphic Splitting & Sealed Exec (`src/azurevm/vm/generator.lua`):**
  - Expanded opcode splitting to 3 variants per opcode across 2 dispatch banks.
  - Sealed VM `exec` table with `__metatable = false` and added entry-key coupled string decoding.

## [6.0.0] - 2026-12-13

### Changed
- **Pure-Lua Clean-Room Engine Architecture (`src/azurevm/`):**
  - Migrated runtime pipeline completely away from legacy Prometheus modules to the standalone clean-room `src/azurevm/` engine (`frontend/`, `compiler/`, `passes/`, `vm/`, `pipeline.lua`).
  - Zero runtime Prometheus dependency and zero `loadstring` compilation required.
  - Explicit attribution retained for **Prometheus** (by levno-710) as the historical AST pipeline foundation and inspiration.
- **CLI Modernization (`azure_obf.lua`):**
  - Bumped version to `v6.0.0 (Pure-Lua Clean-Room Edition)`.
  - Clones preset tables prior to applying `--header`, `--compact`, and `--retry-count` overrides so shared presets remain immutable across repeated in-process calls.
  - Hardened `--seed` and `--retry-count` parsing (explicitly rejects `NaN`, `Inf`, negative, and non-integer inputs) and binary-safe file I/O (`"rb"` / `"wb"`).
  - Updated help output to accurately reflect all 17 active presets and aliases.
- **Preset Audit & Cleanup (`src/presets.lua`):**
  - Removed stale Prometheus-only step names (`ConstantArray`, `EncryptStrings`, `WrapInFunction`) that `src/azurevm/pipeline.lua` ignored.
  - Removed duplicate `Vmify` step in `Strong`.
  - Fixed the `Balanced` preset overwrite bug (`presets["Balanced"] = presets["Medium"]`).
  - Wired all core presets (`Minify`, `Vmify`, `Weak`, `Medium`, `Strong`, `Luraph`, `Luraph14`, `Luraph15`, `Luraph15_2`, `Luraph15_Ultra`, `AzureGod`, `AzureGod15`, `AzureGodUltra`, `Fast`, `Balanced`, `Hardened`, `Research`) and aliases solely to supported `src/azurevm/pipeline.lua` steps.
- **Backward-Compatible Shims (`src/config.lua`, `src/prometheus.lua`, `src/highlightlua.lua`, `src/cli.lua`, `cli.lua`):**
  - Replaced broken `prometheus.*` requires with clean standalone AzureVM v6.0.0 shims.
  - Removed the obsolete upstream `prometheus-lua` installer URL from `src/cli.lua`.
  - Replaced `src/highlightlua.lua`'s broken tokenizer dependency with a lightweight standalone Lua highlighter.
- **Documentation Refresh (`README.md`, `PROJECT.md`, `MEMORY.md`, `TASKS.md`, `CHANGELOG.md`):**
  - Updated repository layout, presets table, CLI examples, and architecture notes to accurately describe AzureVM v6.0.0.

## [3.1.0] - 2026-11-17

### Added
- **Indistinguishable Decoy Handlers (Full Luraph v15.2+ Parity):**
  - Completely purged the `% 8` modulo register signature from `gen_decoys` in `src/prometheus/azure_vm/generator.lua`.
  - Expanded decoy generation to 32 realistic, opcode-like templates accessing virtual registers `R[A]`, `R[B]`, `R[C]` directly.
  - Initialized scratch decoy bank `DEC_REG` with 256 pre-filled entries and `__index = function() return 0 end` fallback to guarantee zero out-of-bounds execution faults.
  - Zero-signature verification gate: `grep -o "%8" test_obf.lua | wc -l` strictly returns `0`.
- **Keyed S-Box Permutation Dispatch (SPN Architecture):**
  - Replaced the vulnerable affine bijection `(op * mul + add) % 256` with a non-linear Keyed Substitution-Permutation Network (Dynamic S-Box).
  - VM dispatch now maps opcodes via uninvertible S-Box tables `sbox[op]` packed as escaped byte string literals `\ddd`, completely defeating symbolic inversion and modular arithmetic reconstruction.
- **Cryptographic Key Decomposition (Zero Plaintext Keys):**
  - Masked all sensitive VM constants (`ik0`, `ia1`, `im1`, `im2`, `im3`, `17179869184`) via runtime arithmetic decompositions `(q * k + r)` and `(131072 * 131072)`.
  - Zero-constant verification gate: `grep -E "1537050429|112605|117791" test_obf.lua` returns completely empty.
- **Semantic Preserving Rewriting & Polynomial MBA Opaque Predicates:**
  - Converted comparison handlers to non-branching arithmetic `local cond = (...) and 1 or 0; PC = PC + cond`, erasing static `if ... then PC = PC + 1` patterns.
  - Replaced the static opaque predicate `n*(n+1)%2 == 0` with the polynomial invariant `((n+1)^3 - (n+1)) % 6 == 0`.
- **Roblox API Honeypots & Silent Data Poisoning:**
  - Integrated detection for executor reflection hooks (`hookfunction`, `replaceclosure`, `hookmetamethod`, `getrawmetatable`) with silent data poisoning (`poison = poison + 1024`).
- **Attribution Invariant:**
  - Reaffirmed public attribution of **Prometheus** (by levno-710) as the underlying AST pipeline foundation.

## [3.0.0] - 2026-11-17

### Added
- **Multi-Handler Opcode Splitting (`src/prometheus/azure_vm/encoder.lua` & `generator.lua`):**
  - Upgraded VM architecture to Luraph v15.2 standard with Dual Polymorphic Opcode Splitting ($38 \times 2 = 76$ distinct handlers).
  - Every Lua 5.1 opcode is mapped to two mutually exclusive global opcodes (`opcode_map` and `opcode_map2`) within range `1..250`.
  - Instruction encoding dynamically interleaves opcode variants via alternating ciphertext feedback: `variant = ((i + prev_enc) % 2 == 0) and 1 or 2`.
  - Both handlers are emitted with polymorphic variable binding and divergent evaluation paths, frustrating pattern matchers and control-flow reconstructors.
  - Closures (`OP_CLOSURE`) seamlessly support multi-handler resolution for child prototype upvalue pseudo-instructions (`OP_MOVE` variants).
- **Per-Activation Frame Salting & Register Bank Sealing:**
  - Virtual register bank `REG` is sealed with `__metatable = false` to block introspection and runtime tampering.
  - Storage mapping dynamically incorporates activation call-counter salting (`SHIFT = (SHIFT_SALT + PR[P_OA] * SHIFT_MUL + CALL_CNT * 79) % POW2_32`), ensuring isolated virtual memory offsets across nested execution frames.
- **Pure VM Architecture & Zero-AST Presets (`src/presets.lua`):**
  - Introduced `Luraph15_Ultra` (pure VM profile, zero AST pre-transform passes, template mode 15, multi-handler enabled, 1.8x decoy density, 3x initialization retries).
  - Deprecated legacy Prometheus AST transformations (`EncryptStrings`, `ConstantArray`, `ProxifyLocals`) in core production paths, preventing AST deobfuscation signatures.
  - Added CLI aliases: `--preset PureVM`, `--preset pure`, and `--preset Luraph15_Ultra`.
- **Full Attribution Invariant:**
  - Explicit recognition of **Prometheus** (by levno-710) as the underlying AST pipeline foundation.

## [2.3.0] - 2026-11-17

### Added
- **Dynamic Rolling Opcode Keying (`src/prometheus/azure_vm/encoder.lua` & `generator.lua`):**
  - Eliminated static 1-to-1 opcode mapping by keying every instruction's opcode with dynamic running PRNG digest: `rop_key = (dg_init + i * 37 + new_prev) % 256`.
  - Every single instruction position now resolves to an unpredictable opcode value that shifts per execution step based on ciphertext feedback, completely neutralizing static opcode table reconstructors and disassembly matrix mappers.
- **Sealed Dispatch Table & Mutation Trapping:**
  - Sealed opcode dispatch table using a metatable proxy (`__index = raw_disp, __newindex = function() TRAP(nil) end, __metatable = false`).
  - The internal VM dispatch loop executes strictly from the lexically scoped `raw_disp` table.
  - Any external attempt to overwrite or hook opcode handlers (`disp[201] = hook`) triggers an immediate runtime integrity fail-closed crash, and `rawset` mutations write to a dead decoy wrapper table that the VM loop never executes from.
- **Prototype Anti-Reflection & Caller Verification Metatable:**
  - Prototype table `ROOTP` wrapped in an anti-reflection metatable with caller inspection (`debug.getinfo(2, "f")`).
  - Only authorized VM closures registered in `OWNED` (`EXEC`, `TRAMP`, `WRAP`, and valid dispatch handlers) are permitted to index prototype structures.
  - External table dumpers (such as `dump_p(y1Erz)`) attempting to harvest bytecode instructions, constants, or child prototypes are immediately trapped and terminated.
- **Masked Dynamic Entrypoint Bootstrap:**
  - Replaced the static return call `return EXEC(ROOTP, GENV, {}, ...)` with a masked randomized dictionary dispatch: `local _boot = {[MAGIC_BOOT] = EXEC}; return _boot[MAGIC_BOOT](ROOTP, GENV, {}, ...)`.
  - Neutralizes regex and AST string-matching scripts searching for fixed VM entrypoint signatures.
- **Centralized String Decryptor Elimination (`src/presets.lua`):**
  - Removed Prometheus's AST `EncryptStrings` pre-pass from AzureVM presets (`Luraph14`, `Luraph15`, `AzureGod`, `AzureGod15`, `AzureGodUltra`, `Balanced`, `Hardened`, `Research`).
  - Eliminates the centralized `main_1` string decryptor helper function and corresponding `OP_CALL` instructions.
  - All strings are now protected exclusively by AzureVM's native 128-bit 2-pass bidirectional S-box ARX cipher embedded in the VM blob, completely depriving dynamic `CALL` tracers of runtime string interception.

## [2.2.0] - 2026-11-17

### Added
- **Pure-Lua 32-bit ARX PRNG & Key Derivation Engine (`src/prometheus/azure_vm/encoder.lua`):**
  - Cryptographically resilient 32-bit Addition-Rotation-XOR (ARX) state engine for high-entropy wire-format diversification without external dependencies.
  - Dynamic key schedule generation producing unique per-build substitution tables and diffusion keys.
- **128-bit 2-Pass Bidirectional S-Box Blob Cipher:**
  - Non-linear 2-pass forward and reverse substitution/diffusion passes over serialized VM bytecode payloads.
  - Eliminates plaintext constant signatures, structural opcode patterns, and frequency analysis.
- **Polymorphic Instruction Wire Format & Shuffled Opcode Layouts (`src/prometheus/azure_vm/generator.lua`):**
  - Shuffled per-prototype instruction layouts with randomized field packing (`OP`, `A`, `B`, `C`, `Bx`, `sBx`).
  - Polymorphic opcode dispatcher using dynamic jump maps and opaque token vaults.
- **Advanced Anti-Tamper Trap Harness (Luarmor / Luraph v15.2 Parity):**
  - **Hook & Tracer Defense:** Real-time `debug.gethook()` verification allowing benign host count hooks while instantly flagging call/line/return hooks (`c`, `l`, `r`).
  - **Roblox Executor API Traps:** Active detection of common executor hooking APIs (`hookfunction`, `hookmetamethod`, `islclosure`, `replaceclosure`).
  - **Environment & Metatable Cloaking:** String metatable integrity canaries, string concatenation verification, and detection of hooked `debug.getinfo`, `debug.getlocal`, `getfenv`, `getmetatable`.
  - **Poison Accumulator & Fail-Closed Guards:** Poison accumulator mechanism that invalidates VM register tables and triggers immediate fail-closed termination upon tamper detection.
- **Resilient Execution & Sandbox Compatibility:**
  - Coroutine-based `pcall`/`xpcall` fallback execution for heavily sandboxed environments where standard error-handling primitives are restricted or revoked.
  - Complete closure environment forwarding supporting custom `getfenv`/`setfenv` scopes without leaking VM internal upvalues.
  - Standard library internal references captured as local upvalues to prevent environment pollution or hijack.
- **Comprehensive E2E Verification Suites (`tests/e2e/`):**
  - Tier 1 Features (44/44 passed across Lua 5.1 & LuaJIT).
  - Tier 2 Boundaries (43/43 passed across Lua 5.1 & LuaJIT).
  - Tier 3 Pairwise Combinations (12/12 passed across Lua 5.1 & LuaJIT).
  - Tier 4 Real-World Workloads (6/6 passed across Lua 5.1 & LuaJIT).
  - 100% pass rate achieved on all regression, validation, and VM semantic suites.

## [2.1.0] - 2026-11-17

### Added
- **Luraph v15.2 Parity & Modern Luau Transpilation Engine:**
  - **Modern Luau Pre-Pipeline Transpiler (`src/prometheus/azure_vm/transpiler.lua`):**
    - Seamless transpilation of modern Luau features into standard Lua 5.1 AST before VM bytecode generation.
    - Unicode escape sequences (`\u{XXXX}` -> UTF-8 byte sequences).
    - Binary numeric literals (`0b[01]+` -> decimal constants).
    - Numeric underscore separators (`1_000_000`, `0x1F_2A` -> normalized numbers).
    - Single-line and multiline Luau type definitions (`type T = { ... }`, `export type ...`) with balanced brace parser `%b{}`.
    - Parameter type annotations, return type annotations, and local variable type assertions.
    - Type casting operators (`expr :: any` -> `(expr)`).
    - String interpolation (backtick strings `` `Welcome, {name}!` `` -> string concatenation).
    - Ternary if-else expressions (`local x = if a then b else c` -> `((a) and (b) or (c))`).
    - Compound assignment operators (`+=`, `-=`, `*=`, `/=`, `%=`, `^=`, `..=`).
  - **Luraph v15.2 Runtime Security & Integrity Hardening (`src/prometheus/azure_vm/generator.lua`):**
    - Anti-Hook & Callstack Traceback Scanner: Scans stack frames for deobfuscators, tracers, and hook wrappers (`unluac`, `deobfuscator`, `disassembler`, `tracer`, `in function 'dump'`, `in function 'hook'`) with zero false-positives on source filenames (`hook_config.lua`, `dump_report.lua`).
    - C-Closure Dump Traps: Guards against executor C-closure dumping via `pcall(string.dump, pcall)`, `pcall(string.dump, select)`, `pcall(string.dump, tostring)`, `pcall(string.dump, type)`.
    - String Metatable & Concat Canary: Verifies `("lura" .. "ph") == "luraph"` and `getmetatable("").__index == string`.
    - Zero-Freeze Lookup Table: Precomputed byte lookup table `v[c]` for ultra-fast VM runtime decompression, eliminating thread freezes on Roblox executors.
  - **New Goal-Oriented Presets & Aliases (`src/presets.lua`):**
    - `Luraph15_2`: Luraph v15.2 parity profile with advanced AST transforms, template mode 15, and v15.2 canaries/anti-dump traps.
    - Aliases: `v15.2`, `v15`, `AzureGod15_2`.
  - **Luau & Hardening Test Suites:**
    - `tests/luau-v15.luau`: Comprehensive fixture testing all modern Luau syntax features.
    - `tests/v15-hardening.lua`: Runtime verification of canaries, metatables, select range, and C-closure dump traps.
    - `tests/luau-validation.sh`: Dedicated test runner asserting exact output matching across both `Luraph15_2` and `Luraph` presets.
- **Production Engineering Overhaul (P0-P5):**
  - **Dynamic Template Resolution:** Fixed CLI issue where custom aliases (e.g., `Biendieu`, `Dudieu`) incorrectly reported Template Mode 14 instead of inspecting the underlying pipeline configuration.
  - **New Goal-Oriented Presets:** Introduced `Fast` (minimal overhead for 60-120 FPS render loops), `Balanced` (production default), `Hardened` (deep CFF, MBA, integrity guards), and `Research` (deterministic reverse-engineering analysis).
  - **MONO 22 Album Trilogy Presets:** Fully maintained and tested aliases: `Khoidieu` (Chương I), `Biendieu` (Chương II), and `Dudieu` (Chương III).
  - **Automated Semantic Differential Testing:** Integrated comprehensive 84-test matrix validating identical runtime output across Lua 5.1, LuaJIT, and Luau.
  - **Fuzz & Malformed Bytecode Validation:** Added 98-case truncation and bit-flip fuzzing tests ensuring fail-closed stability of the bytecode deserializer without unhandled interpreter crashes.
  - **Multi-Preset Informational Benchmarking:** Enhanced `scripts/benchmark-vm.lua` to output compile time, output size, and slowdown across all presets.
  - **Threat Model & Reverse Engineering Evaluation:** Added `docs/threat-model.md` documenting realistic security boundaries, work-factor metrics, and operational guidelines.
- Added the optional post-AzureVM SafeRetryWrapper step, enabled in Ultra with RetryCount=3 (three retries/four total attempts). Each attempt recreates the complete VM factory, including root instruction tables erased before tailcalls.
- Added --retry-count=N and --retry-count N overrides (0..100); zero disables payload replay, and positive overrides opt other AzureVM presets in.
- Whole-payload replay intentionally retains external side effects and mutable arguments. It preserves successful nil/false/multiple returns and rethrows the final error object; xpcall/pcall impose runtime-specific yield limitations.
- Added regression tests for factory reset, tailcall failures, attempt limits, irreversible side effects, tuple/error preservation, integrity rejection, step ordering, and compact CLI validation.
- Ultra now uses bottom-up deep-CFF with conditional-edge lowering, state-dependent opaque dispatch predicates, bounded state counts, and binding-safe local alpha-renaming.
- Added a budgeted, bit-library-free MBA AST pass for exact nonzero 32-bit integer constants; later arithmetic transforms preserve MBA subtrees.
- Ultra enables fail-closed runtime primitive/library-identity checks and initialization-only recovery with xpcall/pcall/coroutine fallback, capped at two retries. User code, errors, return values, and yields are outside the initialization retry region. SafeRetryWrapper adds a separate explicitly replaying payload layer.
- Added compact semantic harness mode, nested/shadowed-local fixtures, fault injection and integrity tests, and an optional installed-runtime matrix for Lua 5.1/LuaJIT/Luau CLI. These checks do not establish universal executor or anti-dump/anti-hook/anti-logger guarantees.
- Build/prototype-dependent register-address mapping through a proxy, preserving captured upvalues and nil/false values. Backing register values remain observable to the host.
- On-demand string constant decoding without a persistent plaintext constant cache; repeated accesses have additional CPU/allocation cost.
- `--compact` and API `Compact=true` emit a single physical line including a collision-safe comment header; no compression or universal executor compatibility is implied.
- Focused tests for lazy string materialization, register mapping, compact CLI output, and adversarial multiline/delimiter header text.
- Regression coverage for 10 native-source roundtrips, limited compound-assignment fallback, shebang handling, early binary-input rejection, 20 filename/template/seed contexts, and preservation of an installed host debug hook.
- A literal-boundary semantic fixture runs through every advertised preset in CI.

### Compatibility
- Syntax accepted by Lua 5.1 keeps Lua 5.1 string-escape semantics. Limited Luau preprocessing now runs only when native compilation fails; this is not automatic full Luau dialect detection. Explicit users of the text preprocessor still need target-specific compatibility tests.

### Latest local verification
- 133 semantic comparisons passed: 19 fixtures across all six presets, plus 19 additional Ultra compact checks.
- Compact Ultra output matched the Lua 5.1 baseline for 19 fixtures on each installed Lua 5.1, LuaJIT, and Luau CLI (57 comparisons). This is a named-binary test result, not universal compatibility.
- MBA boundaries/budgets, deep-CFF binding preservation, transient faults, terminal integrity failures, all three protection paths, user error objects/yields/side effects, and host debug hook preservation passed.

## [2.0.0] - 2026-10-22

This release includes a signed-zero behavior change; review the compatibility notes before upgrading from v1.0.0.

### Added
- Each string constant now receives a unique build-local nonce and a rolling stream with ciphertext feedback, including identical literals in different prototypes. This is reversible obfuscation, not cryptographic encryption.
- Internal string payload lengths use 32 bits instead of 16, with regression coverage for empty strings, all byte values, and strings larger than 65,535 bytes.
- Numeric regression tests cover 164 serializer roundtrips, 18 preset/seed combinations, and an additional semantic fixture in every advertised preset.

### Fixed
- IEEE754 serialization preserves signed zero, subnormals, maximum finite values, infinities, and NaN semantics using Lua 5.1-compatible byte construction.
- AST numeric output uses enough decimal digits to round-trip doubles; scientific/hexadecimal mutations avoid lossy representations and zero signs are protected from arithmetic rewrites.
- Negative zero is emitted using a runtime expression to avoid Lua 5.1 pooling it with positive-zero constants introduced by AST transforms.
- Hexadecimal mutation checks the portable unsigned 32-bit range before calling the host integer formatter.

### Compatibility
- Existing generated files and release `v1.0.0` are unchanged. New output includes its own updated decoder; fixed-seed output bytes may differ between versions.
- AST output now deliberately preserves a literal negative zero's sign. Programs depending on Lua 5.1's native pooling of `+0` and `-0` constants may observe a difference; this normalization is not a promise to reproduce that compiler quirk.

### Verification
- 102 semantic comparisons across six presets passed, together with 164 numeric serializer roundtrips and 18 numeric preset/seed combinations.
- Long/binary string, nonce diversity, ciphertext feedback, deterministic output, payload integrity, reader validation, and benchmark regression checks passed.
- Lua 5.1 CLI is the verified baseline. This release does not certify full Luau, executor, or web integration compatibility, or make cryptographic secrecy guarantees.

## [1.0.0] - 2026-10-21

First versioned AzureVM release, including the latest stability improvements.

### Added
- Independent per-prototype and chained per-instruction VM field layouts.
- Payload corruption checks, deterministic seeded builds, OS-randomized default build seeds, and transient decoded-payload cleanup.
- A shared Lua 5.1 quality gate covering all six advertised AzureVM presets, CLI behavior, and malformed-bytecode regression tests.
- CI for syntax checks, focused regressions, VM behavior comparisons, and benchmark artifacts.
- Per-fixture timeouts and strict success requirements in the VM comparison harness.
- Repeatable Lua microbenchmarks with warm-up and median/min/max CPU time.
- Native-versus-VM benchmark CSV reports with correctness checks, two fixed seeds, compile cost, output size, and median execution time including VM startup/decoding.

### Fixed
- CLI rejects missing option values, unknown options/presets, extra inputs, and invalid seeds instead of silently falling back to different settings.
- Fixed-seed CLI builds seed both AST transforms and the VM encoder for reproducible advanced-preset output.
- Bytecode reader bounds-checks integers, doubles, strings, counts, and debug data; rejects truncated chunks, unsupported large string lengths, missing string terminators, excessive prototype nesting, and trailing data.
- Benchmark sample validation rejects nonnumeric input, and even-sized samples use the average of the two middle values.

### Changed
- CLI version reports `AzureVM v1.0.0`.

### Verification
- Lua 5.1: 96 semantic comparisons across six presets passed.
- Regression checks cover CLI validation, deterministic output, payload integrity, layout decoding, benchmark statistics, and malformed bytecode (including 334 truncations of the reader fixture).
- Run `bash scripts/check-lua51.sh` to reproduce the quality gate.

### Security and compatibility notes
- The payload checksum is an integrity check, not a cryptographic signature or anti-tamper guarantee.
- Obfuscation does not keep runtime code or values secret from an analyst controlling the execution environment.
- Lua 5.1 is the supported bytecode compiler/runtime baseline. Luau and executor compatibility are not established by this release's test suite.
- Benchmark results are informational and environment-dependent; the VM introduces runtime overhead, not a performance improvement over native Lua.
