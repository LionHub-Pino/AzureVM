# Tasks: AzureVM Roadmap

## Completed (v6.0.0 — Pure-Lua Clean-Room Engine)
- [x] Primary CLI modernized in `azure_obf.lua` (version `v6.0.0`, preset cloning, strict `--seed`/`--retry-count` validation, `--header`, `--compact`, `-o/--out`, `-v/--version`, `-h/--help`).
- [x] Preset cleanup in `src/presets.lua`: removed dead Prometheus-only step names (`ConstantArray`, `EncryptStrings`, `WrapInFunction`), removed duplicate `Vmify`, fixed `Balanced` overwrite bug, wired all 17 core presets + aliases to real `src/azurevm/pipeline.lua` steps.
- [x] Legacy shim cleanup: updated `src/config.lua`, `src/prometheus.lua`, `src/highlightlua.lua`, `src/cli.lua`, and `cli.lua` to remove broken `prometheus.*` requires and the dead upstream installer URL while preserving backward compatibility.
- [x] Documentation updated (`README.md`, `PROJECT.md`, `MEMORY.md`, `TASKS.md`, `CHANGELOG.md`) for AzureVM v6.0.0 with explicit Prometheus attribution.

## Completed (v3.1.0 / v3.0.0 Historical Milestones)
- [x] Indistinguishable decoy handlers (no `%8` tells), keyed S-Box SPN dispatch, constant decomposition, polynomial opaque predicates, Roblox API honeypots with silent poisoning.
- [x] Multi-handler opcode splitting, frame salting, sealed register bank, Pure VM presets (`Luraph15_Ultra`, `PureVM`, `pure`).

## Backlog
- [ ] Update legacy `tests/regression/*` scripts that still reference `prometheus.*` module paths to use `azurevm.*`.
- [ ] Expanded JIT trace-abort suppression benchmarks on low-end Android Roblox executors.
- [ ] Optional multi-pass variable name permutation dictionary expansions.
