-- Clean-room Dynamic Control Flow Flattening for AzureVM
-- Real IR-level CFG flattening: shuffles basic blocks and dispatches via state register
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)

local IR = require("azurevm.compiler.ir")

local IrCff = {}
IrCff.__index = IrCff

local COND_SKIP_OPS = {
    EQ = true,
    LT = true,
    LE = true,
    TEST = true,
    TESTSET = true,
    TFORLOOP = true,
}

function IrCff.new(opts)
    opts = opts or {}
    local self = setmetatable({}, IrCff)
    self.Threshold = opts.Threshold or 1.0
    self.MinStatements = opts.MinStatements or 3
    self.MaxStates = opts.MaxStates or 128
    self.blocksFlattened = 0
    self.branchesLowered = 0
    return self
end

function IrCff:apply(ast)
    return ast
end

local function emit_jump_to_state(out, state_reg, state_k_idx, jump_patches)
    out[#out + 1] = IR.make_insn("LOADK", { a = state_reg, bx = state_k_idx })
    local jmp_pc = #out + 1
    out[jmp_pc] = IR.make_insn("JMP", { sbx = 0 })
    jump_patches[#jump_patches + 1] = jmp_pc
end

local function flatten_proto(proto, rand_int, prng)
    local blocks = proto.blocks
    local n_blocks = #blocks
    local insns = proto.instructions

    -- Assign strictly unique random state IDs and constant indices
    local state_ids = {}
    local state_k_idxs = {}
    local used = {}
    for b_i = 1, n_blocks do
        local sid
        repeat
            sid = rand_int(100, 99999)
        until not used[sid]
        used[sid] = true
        state_ids[b_i] = sid
        state_k_idxs[b_i] = IR.add_constant(proto, "num", sid)
    end
    proto._cff_states = state_ids

    -- Allocate dedicated state register + temp compare register above existing max_stack
    local state_reg = proto.max_stack
    local cmp_reg = state_reg + 1
    proto.max_stack = proto.max_stack + 2
    proto._cff_state_reg = state_reg

    -- Build shuffled execution order for blocks 1..n_blocks
    local order = {}
    for b_i = 1, n_blocks do
        order[b_i] = b_i
    end
    if prng and prng.shuffle then
        prng:shuffle(order)
    else
        for i = n_blocks, 2, -1 do
            local j = rand_int(1, i)
            order[i], order[j] = order[j], order[i]
        end
    end

    local new_insns = {}
    local disp_patches = {} -- PCs of JMPs that must land on dispatcher_pc
    local block_start_pcs = {}

    -- Entry prologue: set initial state = state_ids[1] and jump to dispatcher
    emit_jump_to_state(new_insns, state_reg, state_k_idxs[1], disp_patches)

    -- Emit each block in shuffled order with flattened transitions
    for o_i = 1, n_blocks do
        local b_i = order[o_i]
        local b = blocks[b_i]
        block_start_pcs[b_i] = #new_insns + 1

        local start_pc = b.start_pc
        local end_pc = b.end_pc
        local term = insns[end_pc]
        local op = term.op

        -- Copy body instructions before terminator
        for pc = start_pc, end_pc - 1 do
            new_insns[#new_insns + 1] = insns[pc]
        end

        if op == "RETURN" or op == "TAILCALL" then
            new_insns[#new_insns + 1] = term
        elseif op == "JMP" then
            local target_b = term.target_block or (b_i + 1)
            if target_b < 1 or target_b > n_blocks then target_b = n_blocks end
            emit_jump_to_state(new_insns, state_reg, state_k_idxs[target_b], disp_patches)
        elseif op == "FORPREP" then
            local target_b = term.target_block
            local fp = IR.make_insn("FORPREP", { a = term.a, sbx = 0 })
            new_insns[#new_insns + 1] = fp
            emit_jump_to_state(new_insns, state_reg, state_k_idxs[target_b], disp_patches)
        elseif op == "FORLOOP" then
            local body_b = term.target_block
            local exit_b = (b_i + 1 <= n_blocks) and (b_i + 1) or b_i
            -- If loop continues, jump over the 2-instruction exit transition (sbx = 2)
            new_insns[#new_insns + 1] = IR.make_insn("FORLOOP", { a = term.a, sbx = 2 })
            emit_jump_to_state(new_insns, state_reg, state_k_idxs[exit_b], disp_patches)
            emit_jump_to_state(new_insns, state_reg, state_k_idxs[body_b], disp_patches)
        elseif COND_SKIP_OPS[op] or (op == "LOADBOOL" and (term.c or 0) ~= 0) then
            local nonskip_b = (b_i + 1 <= n_blocks) and (b_i + 1) or b_i
            local skip_b = (b_i + 2 <= n_blocks) and (b_i + 2) or nonskip_b
            new_insns[#new_insns + 1] = term
            -- Non-skip falls through to JMP +2 -> skip_b transition? No:
            -- Non-skip runs JMP +2 -> nonskip_b transition; Skip lands on skip_b transition!
            new_insns[#new_insns + 1] = IR.make_insn("JMP", { sbx = 2 })
            emit_jump_to_state(new_insns, state_reg, state_k_idxs[skip_b], disp_patches)
            emit_jump_to_state(new_insns, state_reg, state_k_idxs[nonskip_b], disp_patches)
        else
            -- Normal fallthrough block
            new_insns[#new_insns + 1] = term
            local next_b = (b_i + 1 <= n_blocks) and (b_i + 1) or 1
            emit_jump_to_state(new_insns, state_reg, state_k_idxs[next_b], disp_patches)
        end
    end

    -- Dispatcher at the end of proto
    local dispatcher_pc = #new_insns + 1
    for i = 1, #disp_patches do
        local jpc = disp_patches[i]
        new_insns[jpc].sbx = dispatcher_pc - (jpc + 1)
    end

    -- Emit state-matching LOADK + EQ + JMP pairs (using shuffled order and 18-bit bx for >256 constants)
    for o_i = 1, n_blocks do
        local b_i = order[o_i]
        new_insns[#new_insns + 1] = IR.make_insn("LOADK", {
            a = cmp_reg,
            bx = state_k_idxs[b_i],
        })
        -- a = 1: if R[state_reg] == R[cmp_reg], do NOT skip next JMP
        new_insns[#new_insns + 1] = IR.make_insn("EQ", {
            a = 1,
            b = state_reg,
            kb = false,
            c = cmp_reg,
            kc = false,
        })
        local jmp_pc = #new_insns + 1
        new_insns[jmp_pc] = IR.make_insn("JMP", {
            sbx = block_start_pcs[b_i] - (jmp_pc + 1),
        })
    end

    -- Safety fallback return (unreachable under valid states)
    new_insns[#new_insns + 1] = IR.make_insn("RETURN", { a = 0, b = 1 })

    proto.instructions = new_insns
    proto._cff_flattened = true
    IR.build_blocks(proto)
end

function IrCff.run(module, seed, opts)
    opts = opts or {}
    local threshold = opts.Threshold or 1.0
    local min_stmts = opts.MinStatements or 3
    local max_states = opts.MaxStates or 128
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
        if blocks and #blocks >= min_stmts and #blocks <= max_states and proto.max_stack < 245 and rand_float() <= threshold then
            flatten_proto(proto, rand_int, rng)
        end
    end
end

return IrCff
