-- Clean-room IR & AST Mixed Boolean Arithmetic Pass for AzureVM
-- Portable, bounded MBA identities for Lua 5.1 doubles (zero bit/bit32, zero loadstring)
-- Preserves signed zero (-0 vs +0), NaN, +/-inf, subnormals

local IR = require("azurevm.compiler.ir")

local IrMba = {}
IrMba.__index = IrMba

local function is_eligible(n)
    return type(n) == "number" and n ~= 0 and n == n and math.abs(n) <= 4294967295 and n == math.floor(n)
end

function IrMba.new(opts)
    opts = opts or {}
    local self = setmetatable({}, IrMba)
    self.Threshold = opts.Threshold or 0.5
    self.MaxTransforms = opts.MaxTransforms or 64
    if self.MaxTransforms ~= math.floor(self.MaxTransforms) then
        error("MaxTransforms must be an integer", 2)
    end
    self.transformed = 0
    return self
end

function IrMba:rewrite(n)
    if not is_eligible(n) then
        return {
            kind = "NumberExpression",
            value = n,
            is_neg_zero = (n == 0 and 1 / n == -math.huge),
        }
    end

    local magnitude = math.abs(n)
    local mask = math.random(1, 255)
    local other, weight = magnitude, 1
    for bit = 0, 7 do
        if math.floor(mask / weight) % 2 == 1 then
            if math.floor(magnitude / weight) % 2 == 1 then
                other = other - weight
            else
                other = other + weight
            end
        end
        weight = weight * 2
    end

    local function make_num(v)
        return { kind = "NumberExpression", value = v }
    end

    local terms = make_num(0)
    for bit = 0, 7 do
        local w = 2 ^ bit
        local function has_bit(val)
            return {
                kind = "GreaterThanOrEqualsExpression",
                lhs = {
                    kind = "ModExpression",
                    lhs = make_num(val),
                    rhs = make_num(w * 2),
                },
                rhs = make_num(w),
            }
        end
        local both = {
            kind = "AndExpression",
            lhs = has_bit(mask),
            rhs = has_bit(other),
        }
        local term = {
            kind = "OrExpression",
            lhs = {
                kind = "AndExpression",
                lhs = both,
                rhs = make_num(w),
            },
            rhs = make_num(0),
        }
        terms = {
            kind = "AddExpression",
            lhs = terms,
            rhs = term,
        }
    end

    local expr = {
        kind = "SubExpression",
        lhs = {
            kind = "AddExpression",
            lhs = make_num(mask),
            rhs = make_num(other),
        },
        rhs = {
            kind = "MulExpression",
            lhs = make_num(2),
            rhs = terms,
        },
    }

    if n < 0 then
        expr = {
            kind = "NegateExpression",
            rhs = expr,
        }
    end

    expr.__mba = true
    return expr
end

function IrMba:apply(ast)
    self.transformed = 0
    local threshold = self.Threshold
    local max_t = self.MaxTransforms

    local function visit(node)
        if type(node) ~= "table" then return node end
        if node.__mba then return node end

        if (node.kind == "NumberExpression" or node.type == "Number") and is_eligible(node.value or node.val) then
            if self.transformed < max_t and math.random() <= threshold then
                self.transformed = self.transformed + 1
                return self:rewrite(node.value or node.val)
            end
        end

        for k, v in pairs(node) do
            if type(v) == "table" and k ~= "__mba" then
                node[k] = visit(v)
            end
        end
        return node
    end

    return visit(ast)
end

function IrMba.run(module, seed, opts)
    opts = opts or {}
    local threshold = opts.Threshold or 0.5
    local max_transforms = opts.MaxTransforms or 64
    local rng = (type(seed) == "table" and seed.range) and seed or nil

    local function rand_float()
        if rng then return rng:random() end
        return math.random()
    end

    local function rand_int(low, high)
        if rng then return rng:range(low, high) end
        return math.random(low, high)
    end

    local transformed = 0

    for p_idx = 1, #module.protos do
        if transformed >= max_transforms then break end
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

        local MUL_FACTORS = { 2, 3, 5, 7 }

        for pc = 1, #insns do
            local inst = insns[pc]
            old_to_new_start[pc] = #new_insns + 1

            if inst.op == "LOADK" and inst.bx ~= nil and proto.constants[inst.bx + 1] and not inst._mba_internal then
                local k = proto.constants[inst.bx + 1]
                if k.kind == "num" and is_eligible(k.val) and transformed < max_transforms and rand_float() <= threshold then
                    transformed = transformed + 1
                    local val = k.val
                    local r1, r2, r3 = get_scratch()
                    local bid = inst.block_id
                    local variant = (math.abs(val) <= 100000000) and rand_int(1, 4) or rand_int(1, 3)

                    if variant == 1 then
                        -- (val + c) - c
                        local c = rand_int(100, 50000)
                        local k1 = IR.add_constant(proto, "num", val + c)
                        local k2 = IR.add_constant(proto, "num", c)
                        new_insns[#new_insns + 1] = IR.make_insn("LOADK", { a = r1, bx = k1, block_id = bid, _mba_internal = true })
                        new_insns[#new_insns + 1] = IR.make_insn("LOADK", { a = r2, bx = k2, block_id = bid, _mba_internal = true })
                        new_insns[#new_insns + 1] = IR.make_insn("SUB", { a = inst.a, b = r1, c = r2, block_id = bid, _mba_internal = true })
                    elseif variant == 2 then
                        -- (val - c) + c
                        local c = rand_int(100, 50000)
                        local k1 = IR.add_constant(proto, "num", val - c)
                        local k2 = IR.add_constant(proto, "num", c)
                        new_insns[#new_insns + 1] = IR.make_insn("LOADK", { a = r1, bx = k1, block_id = bid, _mba_internal = true })
                        new_insns[#new_insns + 1] = IR.make_insn("LOADK", { a = r2, bx = k2, block_id = bid, _mba_internal = true })
                        new_insns[#new_insns + 1] = IR.make_insn("ADD", { a = inst.a, b = r1, c = r2, block_id = bid, _mba_internal = true })
                    elseif variant == 3 then
                        -- ((val + a) + b) - (a + b)
                        local a = rand_int(50, 9999)
                        local b = rand_int(50, 9999)
                        local k1 = IR.add_constant(proto, "num", val + a)
                        local k2 = IR.add_constant(proto, "num", b)
                        local k3 = IR.add_constant(proto, "num", a + b)
                        new_insns[#new_insns + 1] = IR.make_insn("LOADK", { a = r1, bx = k1, block_id = bid, _mba_internal = true })
                        new_insns[#new_insns + 1] = IR.make_insn("LOADK", { a = r2, bx = k2, block_id = bid, _mba_internal = true })
                        new_insns[#new_insns + 1] = IR.make_insn("ADD", { a = r1, b = r1, c = r2, block_id = bid, _mba_internal = true })
                        new_insns[#new_insns + 1] = IR.make_insn("LOADK", { a = r3, bx = k3, block_id = bid, _mba_internal = true })
                        new_insns[#new_insns + 1] = IR.make_insn("SUB", { a = inst.a, b = r1, c = r3, block_id = bid, _mba_internal = true })
                    else
                        -- ((val * m + c) - c) / m  (exact in IEEE-754 double since |val| <= 1e8, m <= 7)
                        local m = MUL_FACTORS[rand_int(1, #MUL_FACTORS)]
                        local c = rand_int(100, 9999)
                        local k1 = IR.add_constant(proto, "num", val * m + c)
                        local k2 = IR.add_constant(proto, "num", c)
                        local k3 = IR.add_constant(proto, "num", m)
                        new_insns[#new_insns + 1] = IR.make_insn("LOADK", { a = r1, bx = k1, block_id = bid, _mba_internal = true })
                        new_insns[#new_insns + 1] = IR.make_insn("LOADK", { a = r2, bx = k2, block_id = bid, _mba_internal = true })
                        new_insns[#new_insns + 1] = IR.make_insn("SUB", { a = r1, b = r1, c = r2, block_id = bid, _mba_internal = true })
                        new_insns[#new_insns + 1] = IR.make_insn("LOADK", { a = r3, bx = k3, block_id = bid, _mba_internal = true })
                        new_insns[#new_insns + 1] = IR.make_insn("DIV", { a = inst.a, b = r1, c = r3, block_id = bid, _mba_internal = true })
                    end
                    modified = true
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

return IrMba
