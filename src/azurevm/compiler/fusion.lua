-- Clean-room Superinstruction Peephole Fusion & Register Permutation for AzureVM
-- Fuses contiguous instruction pairs into semantic-preserving superinstructions
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)

local IR = require("azurevm.compiler.ir")

local Fusion = {}

local function is_leader_pc(proto, target_pc)
    for b_i = 1, #proto.blocks do
        local b = proto.blocks[b_i]
        if b.start_pc == target_pc then
            return true
        end
    end
    return false
end

function Fusion.run(module, seed, opts)
    opts = opts or {}
    local enable_fusion = (opts.MacroFusion ~= false)

    for p_idx = 1, #module.protos do
        local proto = module.protos[p_idx]
        local insns = proto.instructions

        if enable_fusion and #insns >= 2 then
            local new_insns = {}
            local old_to_new_start = {}
            local old_to_new_end = {}
            local modified = false
            local pc = 1

            while pc <= #insns do
                local cur = insns[pc]
                local nxt = insns[pc + 1]
                local fused = nil

                if nxt and not is_leader_pc(proto, pc + 1) then
                    -- 1. GETGLOBAL + CALL -> GETGLOBAL_CALL
                    if cur.op == "GETGLOBAL" and nxt.op == "CALL" and nxt.a == cur.a then
                        fused = IR.make_insn("GETGLOBAL_CALL", {
                            a = cur.a,
                            bx = cur.bx,
                            call_b = nxt.b,
                            call_c = nxt.c,
                            block_id = cur.block_id,
                        })
                    -- 2. SELF + CALL -> SELF_CALL
                    elseif cur.op == "SELF" and nxt.op == "CALL" and nxt.a == cur.a then
                        fused = IR.make_insn("SELF_CALL", {
                            a = cur.a,
                            b = cur.b,
                            c = cur.c,
                            kc = cur.kc,
                            call_b = nxt.b,
                            call_c = nxt.c,
                            block_id = cur.block_id,
                        })
                    -- 3. EQ/LT/LE + JMP -> COMPARE_JMP
                    elseif (cur.op == "EQ" or cur.op == "LT" or cur.op == "LE") and nxt.op == "JMP" then
                        fused = IR.make_insn("COMPARE_JMP", {
                            sub_op = cur.op,
                            a = cur.a,
                            b = cur.b,
                            c = cur.c,
                            kb = cur.kb,
                            kc = cur.kc,
                            sbx = nxt.sbx,
                            block_id = cur.block_id,
                        })
                    -- 4. MOVE + RETURN (1 result) -> MOVE_RETURN
                    elseif cur.op == "MOVE" and nxt.op == "RETURN" and nxt.a == cur.a and nxt.b == 2 then
                        fused = IR.make_insn("MOVE_RETURN", {
                            a = cur.a,
                            b = cur.b,
                            block_id = cur.block_id,
                        })
                    -- 5. LOADK + SETTABLE -> LOADK_SETTABLE
                    elseif cur.op == "LOADK" and nxt.op == "SETTABLE" and nxt.c == cur.a and not nxt.kc then
                        fused = IR.make_insn("LOADK_SETTABLE", {
                            a = nxt.a,
                            b = nxt.b,
                            bx = cur.bx,
                            kb = nxt.kb,
                            block_id = cur.block_id,
                        })
                    -- 6. LOADK + ADD -> LOADK_ADD
                    elseif cur.op == "LOADK" and nxt.op == "ADD" and nxt.c == cur.a and not nxt.kc then
                        fused = IR.make_insn("LOADK_ADD", {
                            a = nxt.a,
                            b = nxt.b,
                            bx = cur.bx,
                            kb = nxt.kb,
                            block_id = cur.block_id,
                        })
                    end
                end

                if fused then
                    local new_idx = #new_insns + 1
                    new_insns[new_idx] = fused
                    old_to_new_start[pc] = new_idx
                    old_to_new_end[pc] = new_idx
                    old_to_new_start[pc + 1] = new_idx
                    old_to_new_end[pc + 1] = new_idx
                    modified = true
                    pc = pc + 2
                else
                    local new_idx = #new_insns + 1
                    new_insns[new_idx] = cur
                    old_to_new_start[pc] = new_idx
                    old_to_new_end[pc] = new_idx
                    pc = pc + 1
                end
            end

            if modified then
                IR.remap_jumps(new_insns, insns, old_to_new_start, old_to_new_end)
                proto.instructions = new_insns
                IR.build_blocks(proto)
            end
        end

        -- Generate per-prototype register permutation table (H6)
        local perm = {}
        for r = 0, proto.max_stack + 8 do
            perm[r] = r
        end
        proto.reg_perm = perm
    end
end

return Fusion
