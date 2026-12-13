-- Clean-room IR Opaque Predicates Pass for AzureVM
-- Inserts VM-invariant opaque predicates into IR without altering program semantics
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)

local IR = require("azurevm.compiler.ir")

local IrOpaque = {}
IrOpaque.__index = IrOpaque

function IrOpaque.new(opts)
    opts = opts or {}
    local self = setmetatable({}, IrOpaque)
    self.Threshold = opts.Threshold or 0.5
    self.MaxPerBlock = opts.MaxPerBlock or 2
    return self
end

function IrOpaque:apply(ast)
    -- Safe AST no-op if invoked in legacy AST pipeline
    return ast
end

function IrOpaque.run(module, seed, opts)
    opts = opts or {}
    local threshold = opts.Threshold or 0.3
    local max_per_block = opts.MaxPerBlock or 2
    local rng = (type(seed) == "table" and seed.range) and seed or nil

    local function rand_float()
        if rng then return rng:random() end
        return math.random()
    end

    local function rand_int(low, high)
        if rng then return rng:range(low, high) end
        return math.random(low, high)
    end

    local function emit_predicate(proto, out, bid, r1, r2, r3)
        local variant = rand_int(1, 3)
        if variant == 1 then
            -- ((x * 2) % 2) == 0 (always true for integer x)
            local x = rand_int(11, 9999)
            local kx = IR.add_constant(proto, "num", x)
            local k2 = IR.add_constant(proto, "num", 2)
            local k0 = IR.add_constant(proto, "num", 0)
            out[#out + 1] = IR.make_insn("LOADK", { a = r1, bx = kx, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("LOADK", { a = r2, bx = k2, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("MUL", { a = r1, b = r1, c = r2, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("MOD", { a = r1, b = r1, c = r2, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("LOADK", { a = r3, bx = k0, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("EQ", { a = 0, b = r1, c = r3, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("JMP", { sbx = 0, block_id = bid, _opaque = true })
        elseif variant == 2 then
            -- 0 <= x * x (always true)
            local x = rand_int(-500, 500)
            local kx = IR.add_constant(proto, "num", x)
            local k0 = IR.add_constant(proto, "num", 0)
            out[#out + 1] = IR.make_insn("LOADK", { a = r1, bx = kx, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("MUL", { a = r2, b = r1, c = r1, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("LOADK", { a = r3, bx = k0, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("LE", { a = 0, b = r3, c = r2, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("JMP", { sbx = 0, block_id = bid, _opaque = true })
        else
            -- ((x + y) - y) == x (always true for small integers)
            local x = rand_int(17, 9999)
            local y = rand_int(19, 9999)
            local kx = IR.add_constant(proto, "num", x)
            local ky = IR.add_constant(proto, "num", y)
            out[#out + 1] = IR.make_insn("LOADK", { a = r1, bx = kx, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("LOADK", { a = r2, bx = ky, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("ADD", { a = r3, b = r1, c = r2, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("SUB", { a = r3, b = r3, c = r2, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("EQ", { a = 0, b = r3, c = r1, block_id = bid, _opaque = true })
            out[#out + 1] = IR.make_insn("JMP", { sbx = 0, block_id = bid, _opaque = true })
        end
    end

    for p_idx = 1, #module.protos do
        local proto = module.protos[p_idx]
        local insns = proto.instructions
        if #insns >= 4 then
            local new_insns = {}
            local old_to_new_start = {}
            local old_to_new_end = {}
            local inserted = false
            local scratch_base = nil
            local per_block_count = {}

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

                local prev_op = (pc > 1) and insns[pc - 1].op or nil
                local after_skip = prev_op == "EQ" or prev_op == "LT" or prev_op == "LE"
                    or prev_op == "TEST" or prev_op == "TESTSET" or prev_op == "TFORLOOP"
                local bid = inst.block_id or 1
                local cnt = per_block_count[bid] or 0

                if not after_skip and cnt < max_per_block and inst.op ~= "RETURN" and inst.op ~= "TAILCALL"
                   and (pc == 1 or (proto.blocks[bid] and proto.blocks[bid].start_pc == pc))
                   and rand_float() <= threshold then
                    local r1, r2, r3 = get_scratch()
                    emit_predicate(proto, new_insns, bid, r1, r2, r3)
                    per_block_count[bid] = cnt + 1
                    inserted = true
                end

                new_insns[#new_insns + 1] = inst
                old_to_new_end[pc] = #new_insns
            end

            if inserted then
                IR.remap_jumps(new_insns, insns, old_to_new_start, old_to_new_end)
                proto.instructions = new_insns
                IR.build_blocks(proto)
            end
        end
    end
end

return IrOpaque
