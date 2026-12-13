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

-- Conservative intra-block check: returns true only if `reg` is definitely
-- overwritten (without being read first) or we reach a RETURN/TAILCALL in the
-- same basic block starting at `start_pc`.
local function is_reg_dead_after(insns, start_pc, reg, block_id)
    local pc = start_pc
    while pc <= #insns do
        local insn = insns[pc]
        if block_id ~= nil and insn.block_id ~= block_id then
            return false
        end
        local op = insn.op
        if op == "RETURN" or op == "TAILCALL" then
            if op == "RETURN" then
                local b = insn.b or 1
                if b == 0 then
                    if reg >= insn.a then return false end
                elseif b > 1 then
                    if reg >= insn.a and reg < insn.a + b - 1 then return false end
                end
            else
                if reg >= insn.a then return false end
            end
            return true
        end
        if op == "CALL" or op == "VARARG" or op == "SETLIST" or op == "FORLOOP" or op == "FORPREP"
           or op == "TFORLOOP" or op == "JMP" or op == "CLOSE" or op == "CLOSURE"
           or op == "GETGLOBAL_CALL" or op == "SELF_CALL" or op == "COMPARE_JMP" or op == "MOVE_RETURN" then
            return false
        end
        -- Check reads before writes
        if op == "MOVE" or op == "UNM" or op == "NOT" or op == "LEN" then
            if insn.b == reg then return false end
            if insn.a == reg then return true end
        elseif op == "LOADK" or op == "LOADBOOL" or op == "GETGLOBAL" or op == "GETUPVAL" or op == "NEWTABLE" then
            if insn.a == reg then return true end
        elseif op == "LOADNIL" then
            if reg >= insn.a and reg <= insn.b then return true end
        elseif op == "ADD" or op == "SUB" or op == "MUL" or op == "DIV" or op == "MOD" or op == "POW" then
            if (not insn.kb and insn.b == reg) or (not insn.kc and insn.c == reg) then return false end
            if insn.a == reg then return true end
        elseif op == "GETTABLE" then
            if insn.b == reg or (not insn.kc and insn.c == reg) then return false end
            if insn.a == reg then return true end
        elseif op == "SETTABLE" then
            if insn.a == reg or (not insn.kb and insn.b == reg) or (not insn.kc and insn.c == reg) then return false end
        elseif op == "SETGLOBAL" or op == "SETUPVAL" then
            if insn.a == reg then return false end
        elseif op == "CONCAT" then
            if reg >= insn.b and reg <= insn.c then return false end
            if insn.a == reg then return true end
        elseif op == "SELF" then
            if insn.b == reg or (not insn.kc and insn.c == reg) then return false end
            if insn.a == reg or insn.a + 1 == reg then return true end
        elseif op == "EQ" or op == "LT" or op == "LE" or op == "TEST" or op == "TESTSET" then
            return false
        else
            return false
        end
        pc = pc + 1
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
                    elseif cur.op == "LOADK" and nxt.op == "SETTABLE" and nxt.c == cur.a and not nxt.kc
                           and nxt.a ~= cur.a and (nxt.kb or nxt.b ~= cur.a)
                           and is_reg_dead_after(insns, pc + 2, cur.a, nxt.block_id) then
                        fused = IR.make_insn("LOADK_SETTABLE", {
                            a = nxt.a,
                            b = nxt.b,
                            bx = cur.bx,
                            kb = nxt.kb,
                            block_id = cur.block_id,
                        })
                    -- 6. LOADK + ADD -> LOADK_ADD (VM reads R[b], so kb must be false)
                    elseif cur.op == "LOADK" and nxt.op == "ADD" and nxt.c == cur.a and not nxt.kc
                           and not nxt.kb and nxt.b ~= cur.a
                           and (cur.a == nxt.a or is_reg_dead_after(insns, pc + 2, cur.a, nxt.block_id)) then
                        fused = IR.make_insn("LOADK_ADD", {
                            a = nxt.a,
                            b = nxt.b,
                            bx = cur.bx,
                            kb = false,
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
