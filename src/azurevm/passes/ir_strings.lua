-- Clean-room IR String Splitting & Sensitive URL Micro-Slicing Pass for AzureVM
-- Splits string constants into concatenated slices at IR level and purges orphaned originals
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)

local IR = require("azurevm.compiler.ir")

local IrStrings = {}

local function is_sensitive_str(s)
    if #s < 6 then return false end
    local low = s:lower()
    if low:find("https?://") or low:find("wss?://") then return true end
    if low:find("discord", 1, true) and low:find("webhook", 1, true) then return true end
    if low:find("pastefy%.app/") or low:find("api_key") or low:find("x%-api%-key") then return true end
    if low:find("bearer ", 1, true) or low:find("token=", 1, true) then return true end
    return false
end

local function prune_unused_str_constants(proto)
    local used = {}
    local insns = proto.instructions
    for i = 1, #insns do
        local inst = insns[i]
        local op = inst.op
        if op == "LOADK" or op == "GETGLOBAL" or op == "SETGLOBAL"
           or op == "LOADK_SETTABLE" or op == "GETGLOBAL_CALL" then
            if inst.bx ~= nil then used[inst.bx] = true end
        end
        if inst.kb and inst.b ~= nil then used[inst.b] = true end
        if inst.kc and inst.c ~= nil then used[inst.c] = true end
    end
    for idx0 = 0, #proto.constants - 1 do
        local c = proto.constants[idx0 + 1]
        if c and c.kind == "str" and not used[idx0] then
            c.kind = "nil"
            c.val = nil
        end
    end
end

function IrStrings.run(module, seed, opts)
    opts = opts or {}
    local threshold = opts.Threshold or 1.0
    local min_len = opts.MinLength or 4
    local rng = (type(seed) == "table" and seed.range) and seed or nil

    local function rand_float()
        if rng then return rng:random() end
        return math.random()
    end

    local function rand_int(low, high)
        if rng then return rng:range(low, high) end
        return math.random(low, high)
    end

    for p_idx = 1, #module.protos do
        local proto = module.protos[p_idx]
        local insns = proto.instructions
        local new_insns = {}
        local old_to_new_start = {}
        local old_to_new_end = {}
        local modified = false
        local scratch_base = nil

        local function ensure_scratch(needed)
            if not scratch_base then
                scratch_base = proto.max_stack
                proto.max_stack = proto.max_stack + 6
            elseif scratch_base + needed > proto.max_stack then
                proto.max_stack = scratch_base + needed
            end
            return scratch_base
        end

        for pc = 1, #insns do
            local inst = insns[pc]
            old_to_new_start[pc] = #new_insns + 1

            if inst.op == "LOADK" and inst.bx ~= nil and proto.constants[inst.bx + 1] and not inst._str_internal then
                local k = proto.constants[inst.bx + 1]
                if k.kind == "str" and ((inst._force_split and #k.val >= 2) or (#k.val >= min_len and (is_sensitive_str(k.val) or rand_float() <= threshold))) then
                    local s = k.val
                    local len = #s
                    if is_sensitive_str(s) and proto.max_stack < 240 then
                        -- Micro-slice sensitive URLs/tokens into 2..4 byte fragments (zero domain/path substrings)
                        local slices = {}
                        local pos = 1
                        while pos <= len do
                            local step = rand_int(2, 4)
                            if pos + step - 1 > len then step = len - pos + 1 end
                            slices[#slices + 1] = s:sub(pos, pos + step - 1)
                            pos = pos + step
                        end

                        local base = ensure_scratch(6)
                        local idx = 1
                        local n_slices = #slices

                        -- First batch: up to 6 slices into base..base+k-1, concatenated into base
                        local first_cnt = math.min(6, n_slices)
                        for j = 1, first_cnt do
                            local ks = IR.add_constant(proto, "str", slices[idx])
                            idx = idx + 1
                            new_insns[#new_insns + 1] = IR.make_insn("LOADK", {
                                a = base + j - 1, bx = ks, block_id = inst.block_id, _str_internal = true,
                            })
                        end
                        if first_cnt >= 2 then
                            local dest = (idx > n_slices) and inst.a or base
                            new_insns[#new_insns + 1] = IR.make_insn("CONCAT", {
                                a = dest, b = base, c = base + first_cnt - 1, block_id = inst.block_id, _str_internal = true,
                            })
                        elseif idx > n_slices then
                            new_insns[#new_insns + 1] = IR.make_insn("MOVE", {
                                a = inst.a, b = base, block_id = inst.block_id, _str_internal = true,
                            })
                        end

                        -- Subsequent batches: up to 5 slices into base+1..base+cnt, concatenated with acc at base
                        while idx <= n_slices do
                            local cnt = math.min(5, n_slices - idx + 1)
                            for j = 1, cnt do
                                local ks = IR.add_constant(proto, "str", slices[idx])
                                idx = idx + 1
                                new_insns[#new_insns + 1] = IR.make_insn("LOADK", {
                                    a = base + j, bx = ks, block_id = inst.block_id, _str_internal = true,
                                })
                            end
                            local dest = (idx > n_slices) and inst.a or base
                            new_insns[#new_insns + 1] = IR.make_insn("CONCAT", {
                                a = dest, b = base, c = base + cnt, block_id = inst.block_id, _str_internal = true,
                            })
                        end
                        modified = true
                    elseif len >= 9 and proto.max_stack < 245 then
                        local p1 = rand_int(2, math.floor(len / 2) - 1)
                        local p2 = rand_int(p1 + 2, len - 2)
                        local k1 = IR.add_constant(proto, "str", s:sub(1, p1))
                        local k2 = IR.add_constant(proto, "str", s:sub(p1 + 1, p2))
                        local k3 = IR.add_constant(proto, "str", s:sub(p2 + 1))
                        local r1 = ensure_scratch(3)
                        local r2, r3 = r1 + 1, r1 + 2

                        new_insns[#new_insns + 1] = IR.make_insn("LOADK", {
                            a = r1, bx = k1, block_id = inst.block_id, _str_internal = true,
                        })
                        new_insns[#new_insns + 1] = IR.make_insn("LOADK", {
                            a = r2, bx = k2, block_id = inst.block_id, _str_internal = true,
                        })
                        new_insns[#new_insns + 1] = IR.make_insn("LOADK", {
                            a = r3, bx = k3, block_id = inst.block_id, _str_internal = true,
                        })
                        new_insns[#new_insns + 1] = IR.make_insn("CONCAT", {
                            a = inst.a, b = r1, c = r3, block_id = inst.block_id, _str_internal = true,
                        })
                        modified = true
                    elseif proto.max_stack < 245 then
                        local split_pt = (len > 2) and rand_int(1, len - 1) or math.floor(len / 2)
                        if split_pt >= 1 and split_pt < len then
                            local s1 = s:sub(1, split_pt)
                            local s2 = s:sub(split_pt + 1)
                            local k1 = IR.add_constant(proto, "str", s1)
                            local k2 = IR.add_constant(proto, "str", s2)
                            local r1 = ensure_scratch(2)
                            local r2 = r1 + 1

                            new_insns[#new_insns + 1] = IR.make_insn("LOADK", {
                                a = r1, bx = k1, block_id = inst.block_id, _str_internal = true,
                            })
                            new_insns[#new_insns + 1] = IR.make_insn("LOADK", {
                                a = r2, bx = k2, block_id = inst.block_id, _str_internal = true,
                            })
                            new_insns[#new_insns + 1] = IR.make_insn("CONCAT", {
                                a = inst.a, b = r1, c = r2, block_id = inst.block_id, _str_internal = true,
                            })
                            modified = true
                        else
                            new_insns[#new_insns + 1] = inst
                        end
                    else
                        new_insns[#new_insns + 1] = inst
                    end
                else
                    new_insns[#new_insns + 1] = inst
                end
            else
                new_insns[#new_insns + 1] = inst
            end

            old_to_new_end[pc] = #new_insns
        end

        if modified then
            IR.remap_jumps(new_insns, insns, old_to_new_start, old_to_new_end)
            proto.instructions = new_insns
            IR.build_blocks(proto)
            prune_unused_str_constants(proto)
        end
    end
end

return IrStrings
