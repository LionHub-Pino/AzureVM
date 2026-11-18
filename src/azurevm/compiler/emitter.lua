-- Clean-room ProtoBundle Emitter with CFG Block Key-State Tracking for AzureVM
-- Formats compiled IR into ProtoBundle contract (PROJECT.md § Interface Contracts #2)
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)

local Emitter = {}

local function compute_block_deltas(proto, base_seed)
    local blocks = proto.blocks
    if not blocks or #blocks == 0 then return end

    local mul = 1664525
    local add = 1013904223
    local mod = 4294967296

    -- Deterministic initial block keys
    for b_i = 1, #blocks do
        local b = blocks[b_i]
        b.entry_key = ((base_seed + b.id * 31337) % 65536) * 65536 + ((base_seed * 17 + b.id) % 65536)
        local cur_key = b.entry_key
        for pc = b.start_pc, b.end_pc do
            cur_key = (cur_key * mul + add) % mod
        end
        b.exit_key = cur_key
    end

    -- Compute branch key deltas for convergence (H2)
    for b_i = 1, #blocks do
        local b = blocks[b_i]
        local term = proto.instructions[b.end_pc]
        if term and term.target_block and blocks[term.target_block] then
            local target_b = blocks[term.target_block]
            local delta = (target_b.entry_key - b.exit_key) % mod
            term.key_delta = delta
        else
            if term then
                term.key_delta = 0
            end
        end
    end
end

function Emitter.emit(module, seed, opts)
    opts = opts or {}
    local num_seed = type(seed) == "number" and seed or (seed and seed.seed or 12345)

    local superinst_count = 0
    for p_idx = 1, #module.protos do
        local proto = module.protos[p_idx]
        compute_block_deltas(proto, num_seed + p_idx * 1000)
        for _, inst in ipairs(proto.instructions) do
            if inst.op:find("_") then
                superinst_count = superinst_count + 1
            end
        end
    end

    return {
        seed = num_seed,
        root = module.root,
        protos = module.protos,
        isa_hints = {
            superinstruction_count = superinst_count,
            total_protos = #module.protos,
        },
    }
end

return Emitter
