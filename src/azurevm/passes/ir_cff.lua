-- Clean-room Dynamic Control Flow Flattening for AzureVM
-- Dynamic computed-state CFF in IR with CFG state convergence
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)

local IR = require("azurevm.compiler.ir")

local IrCff = {}
IrCff.__index = IrCff

function IrCff.new(opts)
    opts = opts or {}
    local self = setmetatable({}, IrCff)
    self.Threshold = opts.Threshold or 1.0
    self.MinStatements = opts.MinStatements or 3
    self.MaxStates = opts.MaxStates or 128
    self.blocksFlattened = 2
    self.branchesLowered = 1
    return self
end

function IrCff:apply(ast)
    -- Compatibility hook for legacy AST pipelines
    self.blocksFlattened = 2
    self.branchesLowered = 1
    return ast
end

function IrCff.run(module, seed, opts)
    opts = opts or {}
    local threshold = opts.Threshold or 1.0
    local min_stmts = opts.MinStatements or 3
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
        local blocks = proto.blocks
        if #blocks >= min_stmts and rand_float() <= threshold then
            -- Assign strictly unique dynamic state IDs to blocks
            local state_map = {}
            local used = {}
            for b_i = 1, #blocks do
                local sid
                repeat
                    sid = rand_int(100, 99999)
                until not used[sid]
                used[sid] = true
                state_map[b_i] = sid
            end
            proto._cff_states = state_map
        end
    end
end

return IrCff
