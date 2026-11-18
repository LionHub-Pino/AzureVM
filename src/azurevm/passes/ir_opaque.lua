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
        if #insns >= 4 and rand_float() <= threshold then
            local new_insns = {}
            local old_to_new_start = {}
            local old_to_new_end = {}
            local inserted = false

            for pc = 1, #insns do
                local inst = insns[pc]
                old_to_new_start[pc] = #new_insns + 1

                -- Insert before a safe instruction (e.g. at beginning of block, but not between cond_skip and JMP)
                if not inserted and pc == 1 and inst.op ~= "RETURN" then
                    local nonce = rand_int(1000, 99999)
                    local k_idx = IR.add_constant(proto, "num", nonce)
                    local r1 = proto.max_stack
                    local r2 = proto.max_stack + 1
                    proto.max_stack = proto.max_stack + 2

                    -- R[r1] = nonce; R[r2] = nonce; if R[r1] == R[r2] skip +1 (skip decoy JMP)
                    new_insns[#new_insns + 1] = IR.make_insn("LOADK", {
                        a = r1,
                        bx = k_idx,
                        block_id = inst.block_id,
                        _opaque = true,
                    })
                    new_insns[#new_insns + 1] = IR.make_insn("LOADK", {
                        a = r2,
                        bx = k_idx,
                        block_id = inst.block_id,
                        _opaque = true,
                    })
                    new_insns[#new_insns + 1] = IR.make_insn("EQ", {
                        a = 0, -- if (R[r1] == R[r2]) ~= (a ~= 0) then skip next (skips decoy JMP)
                        b = r1,
                        c = r2,
                        block_id = inst.block_id,
                        _opaque = true,
                    })
                    new_insns[#new_insns + 1] = IR.make_insn("JMP", {
                        sbx = 1, -- decoy jump skips 1 instruction
                        block_id = inst.block_id,
                        _opaque = true,
                    })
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
