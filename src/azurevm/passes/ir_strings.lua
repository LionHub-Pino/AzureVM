-- Clean-room IR String Splitting Pass for AzureVM
-- Splits string constants into concatenated slices at IR level
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)

local IR = require("azurevm.compiler.ir")

local IrStrings = {}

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

        local function get_scratch()
            if not scratch_base then
                scratch_base = proto.max_stack
                proto.max_stack = proto.max_stack + 3
            end
            return scratch_base, scratch_base + 1, scratch_base + 2
        end

        for pc = 1, #insns do
            local inst = insns[pc]
            old_to_new_start[pc] = #new_insns + 1

            if inst.op == "LOADK" and inst.bx ~= nil and proto.constants[inst.bx + 1] and not inst._str_internal then
                local k = proto.constants[inst.bx + 1]
                if k.kind == "str" and #k.val >= min_len and rand_float() <= threshold then
                    local s = k.val
                    local len = #s
                    if len >= 9 then
                        local p1 = rand_int(2, math.floor(len / 2) - 1)
                        local p2 = rand_int(p1 + 2, len - 2)
                        local k1 = IR.add_constant(proto, "str", s:sub(1, p1))
                        local k2 = IR.add_constant(proto, "str", s:sub(p1 + 1, p2))
                        local k3 = IR.add_constant(proto, "str", s:sub(p2 + 1))
                        local r1, r2, r3 = get_scratch()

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
                    else
                        local split_pt = (len > 2) and rand_int(1, len - 1) or math.floor(len / 2)
                        if split_pt >= 1 and split_pt < len then
                            local s1 = s:sub(1, split_pt)
                            local s2 = s:sub(split_pt + 1)
                            local k1 = IR.add_constant(proto, "str", s1)
                            local k2 = IR.add_constant(proto, "str", s2)
                            local r1, r2 = get_scratch()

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
        end
    end
end

return IrStrings
