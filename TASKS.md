# Tasks: AzureVM Roadmap

## Completed (v3.1.0 Release - Luraph v15.2+ Parity)
- [x] Indistinguishable Decoys: purged all `% 8` patterns from `gen_decoys`, expanded to 32 opcode templates (`grep -o "%8"` == 0).
- [x] Keyed S-Box Dispatch (SPN): eliminated affine `(op * mul + add) % 256`, replaced with dynamic S-box lookup.
- [x] Cryptographic Constant Masking: decomposed `ik0`, `ia1`, `im1`, `im2`, `im3`, `17179869184` via runtime arithmetic (`grep -E "1537050429|112605|117791"` is empty).
- [x] Semantic Preserving Rewriting: converted comparison handlers to non-branching arithmetic expressions (`PC = PC + cond`).
- [x] Polynomial Invariant Predicates: replaced static `n*(n+1)%2` with `((n+1)^3 - (n+1)) % 6 == 0`.
- [x] Roblox API Honeypots: silent data poisoning on executor hooks (`hookfunction`, `replaceclosure`, etc.).
- [x] 100% test pass on `tests/verify-vm.sh Luraph15_2`, `tests/luau-validation.sh`, and `scripts/check-lua51.sh`.

## Completed (v3.0.0 Release)
- [x] Multi-Handler Opcode Splitting: 76 polymorphic handlers across 38 opcodes with alternating ciphertext selection.
- [x] Dynamic Register Permutation & Frame Salting (`CALL_CNT * 79`) with sealed `REG` (`__metatable = false`).
- [x] Roblox Executor Anti-Hook & Anti-Tamper Armor (C-closure verification, hook scanners, traceback monitors).
- [x] Pure VM presets (`Luraph15_Ultra`, `PureVM`, `pure`) with zero AST pre-transform passes.
- [x] 100% test pass across all regression, CLI, harness, Luau, and E2E suites.
- [x] Git release tagged `v3.0.0`, pushed to remote, and published to GitHub Releases.
- [x] 1-Click Roblox Executor payload uploaded to Pastefy (`https://pastefy.app/eX1wTF1Y/raw`).

## Backlog
- [ ] JIT trace-abort suppression for low-end Android Roblox executors.
- [ ] Optional multi-pass variable name permutation dictionary expansions.
