-- Clean-room IR & CFG Basic Block Structures for AzureVM Compiler
-- Pure Lua 5.1 / LuaJIT compatible (zero bit/bit32, zero loadstring)

local IR = {}

function IR.new_module(seed)
    return {
        seed = seed,
        protos = {},
        root = nil,
    }
end

function IR.new_proto(module, parent_id, num_params, is_vararg)
    local id = #module.protos + 1
    local np = num_params or 0
    local proto = {
        id = id,
        parent_id = parent_id,
        num_params = np,
        is_vararg = (is_vararg == true),
        max_stack = (np > 0) and np or 1,
        has_captured_locals = false,
        upvals = {},
        constants = {},
        _const_pool = {
            nil_idx = nil,
            bool_map = {},
            pos_zero_idx = nil,
            neg_zero_idx = nil,
            nan_idx = nil,
            num_map = {},
            str_map = {},
        },
        children = {},
        _child_map = {},
        blocks = {},
        block_order = {},
        entry_block = 1,
        instructions = {},
        reg_perm = nil,
    }
    module.protos[id] = proto
    if id == 1 then
        module.root = proto
    end
    return proto
end

-- Typed constant pool deduplication returning 0-based constant index.
-- Strictly separates: nil, false, true, +0, -0, NaN, +/-inf, subnormals, binary strings.
function IR.add_constant(proto, kind, val, is_neg_zero)
    local pool = proto._const_pool
    if kind == "nil" then
        if pool.nil_idx ~= nil then
            return pool.nil_idx
        end
        proto.constants[#proto.constants + 1] = { kind = "nil", val = nil }
        local idx = #proto.constants - 1
        pool.nil_idx = idx
        return idx
    elseif kind == "bool" then
        local b = (val == true)
        if pool.bool_map[b] ~= nil then
            return pool.bool_map[b]
        end
        proto.constants[#proto.constants + 1] = { kind = "bool", val = b }
        local idx = #proto.constants - 1
        pool.bool_map[b] = idx
        return idx
    elseif kind == "num" then
        if val ~= val then
            -- NaN cannot be used as a Lua table key
            if pool.nan_idx ~= nil then
                return pool.nan_idx
            end
            proto.constants[#proto.constants + 1] = { kind = "num", val = 0 / 0 }
            local idx = #proto.constants - 1
            pool.nan_idx = idx
            return idx
        end
        if val == 0 then
            local neg = (is_neg_zero == true) or ((1 / val) == -math.huge)
            if neg then
                if pool.neg_zero_idx ~= nil then
                    return pool.neg_zero_idx
                end
                proto.constants[#proto.constants + 1] = { kind = "num", val = -0.0, is_neg_zero = true }
                local idx = #proto.constants - 1
                pool.neg_zero_idx = idx
                return idx
            else
                if pool.pos_zero_idx ~= nil then
                    return pool.pos_zero_idx
                end
                proto.constants[#proto.constants + 1] = { kind = "num", val = 0.0, is_neg_zero = false }
                local idx = #proto.constants - 1
                pool.pos_zero_idx = idx
                return idx
            end
        end
        local existing = pool.num_map[val]
        if existing ~= nil then
            return existing
        end
        proto.constants[#proto.constants + 1] = { kind = "num", val = val }
        local idx = #proto.constants - 1
        pool.num_map[val] = idx
        return idx
    elseif kind == "str" then
        local existing = pool.str_map[val]
        if existing ~= nil then
            return existing
        end
        proto.constants[#proto.constants + 1] = { kind = "str", val = val }
        local idx = #proto.constants - 1
        pool.str_map[val] = idx
        return idx
    else
        error("IR.add_constant: unknown constant kind: " .. tostring(kind))
    end
end

function IR.add_child(proto, child_proto_id)
    local existing = proto._child_map[child_proto_id]
    if existing ~= nil then
        return existing
    end
    proto.children[#proto.children + 1] = child_proto_id
    local idx = #proto.children - 1
    proto._child_map[child_proto_id] = idx
    return idx
end

function IR.new_block(proto, label)
    local id = #proto.blocks + 1
    local block = {
        id = id,
        label = label,
        insns = {},
        preds = {},
        succs = {},
        fallthrough = nil,
        terminated = false,
        start_pc = 0,
        end_pc = 0,
    }
    proto.blocks[id] = block
    proto.block_order[#proto.block_order + 1] = id
    return block
end

function IR.make_insn(op, fields)
    fields = fields or {}
    return {
        op = op,
        a = fields.a or 0,
        b = fields.b or 0,
        c = fields.c or 0,
        bx = fields.bx,
        sbx = fields.sbx,
        kb = fields.kb or nil,
        kc = fields.kc or nil,
        sub_op = fields.sub_op,
        call_b = fields.call_b,
        call_c = fields.call_c,
        block_id = fields.block_id,
        target_block = fields.target_block,
        _mba_internal = fields._mba_internal,
        _str_internal = fields._str_internal,
    }
end

function IR.emit(proto, block, op, fields)
    local insn = IR.make_insn(op, fields)
    block.insns[#block.insns + 1] = insn
    if op == "JMP" or op == "RETURN" or op == "TAILCALL" or op == "FORPREP" then
        block.terminated = true
    end
    return insn
end

local function add_unique(arr, val)
    for i = 1, #arr do
        if arr[i] == val then
            return
        end
    end
    arr[#arr + 1] = val
end

local function is_cond_skip_op(op)
    return op == "EQ" or op == "LT" or op == "LE"
        or op == "TEST" or op == "TESTSET" or op == "TFORLOOP"
end

-- Linearize block-based CFG into contiguous proto.instructions and resolve sbx.
-- Ensures no empty blocks remain and explicit fallthroughs match layout order.
function IR.linearize(proto)
    local ordered = {}
    for i = 1, #proto.block_order do
        local b = proto.blocks[proto.block_order[i]]
        if b then
            ordered[#ordered + 1] = b
        end
    end

    -- Check which empty blocks are referenced by any instruction or fallthrough
    local referenced = {}
    referenced[proto.entry_block] = true
    for i = 1, #ordered do
        local b = ordered[i]
        if b.fallthrough then
            local ft_id = type(b.fallthrough) == "table" and b.fallthrough.id or b.fallthrough
            referenced[ft_id] = true
        end
        for j = 1, #b.insns do
            local insn = b.insns[j]
            if insn.target_block then
                local tb_id = type(insn.target_block) == "table" and insn.target_block.id or insn.target_block
                referenced[tb_id] = true
            end
        end
    end

    -- Materialize or drop empty blocks
    local active = {}
    for i = 1, #ordered do
        local b = ordered[i]
        if #b.insns == 0 then
            if b.fallthrough ~= nil then
                local ft_id = type(b.fallthrough) == "table" and b.fallthrough.id or b.fallthrough
                IR.emit(proto, b, "JMP", { target_block = ft_id })
                active[#active + 1] = b
            elseif referenced[b.id] then
                IR.emit(proto, b, "RETURN", { a = 0, b = 1 })
                active[#active + 1] = b
            else
                proto.blocks[b.id] = nil
            end
        else
            active[#active + 1] = b
        end
    end

    if #active == 0 then
        local b = IR.new_block(proto, "empty_entry")
        IR.emit(proto, b, "RETURN", { a = 0, b = 1 })
        active[1] = b
        proto.entry_block = b.id
    end

    -- Ensure explicit fallthroughs and conditional-pair fallthrough bridges
    local finalized = {}
    for i = 1, #active do
        local b = active[i]
        finalized[#finalized + 1] = b
        local n = #b.insns
        local last = b.insns[n]
        local next_b = active[i + 1]
        local ft_id = b.fallthrough and (type(b.fallthrough) == "table" and b.fallthrough.id or b.fallthrough) or nil
        if last.op == "JMP" then
            -- Check if previous insn is a conditional skip op whose fallthrough skips JMP
            if n >= 2 and is_cond_skip_op(b.insns[n - 1].op) then
                if ft_id ~= nil and (not next_b or next_b.id ~= ft_id) then
                    local bridge = IR.new_block(proto, "cond_bridge")
                    IR.emit(proto, bridge, "JMP", { target_block = ft_id })
                    finalized[#finalized + 1] = bridge
                end
            end
        elseif last.op ~= "RETURN" and last.op ~= "TAILCALL" and last.op ~= "FORPREP" then
            if ft_id ~= nil and (not next_b or next_b.id ~= ft_id) then
                IR.emit(proto, b, "JMP", { target_block = ft_id })
            elseif ft_id == nil and not next_b then
                IR.emit(proto, b, "RETURN", { a = 0, b = 1 })
            end
        end
    end

    -- Assign flat PCs
    local flat = {}
    local new_order = {}
    for i = 1, #finalized do
        local b = finalized[i]
        new_order[i] = b.id
        b.start_pc = #flat + 1
        for j = 1, #b.insns do
            local insn = b.insns[j]
            flat[#flat + 1] = insn
            insn.block_id = b.id
        end
        b.end_pc = #flat
    end

    -- Resolve sbx offsets
    for pc = 1, #flat do
        local insn = flat[pc]
        if insn.target_block ~= nil then
            local tb_id = type(insn.target_block) == "table" and insn.target_block.id or insn.target_block
            local target = proto.blocks[tb_id]
            if not target then
                error("IR.linearize: missing target_block " .. tostring(tb_id))
            end
            insn.sbx = target.start_pc - (pc + 1)
        end
    end

    proto.block_order = new_order
    proto.instructions = flat
    IR.build_blocks(proto)
    return flat
end

-- Build single-entry / single-exit CFG basic blocks from proto.instructions[1..N].
-- Sets proto.blocks (1..K sequential), proto.block_order, insn.block_id, and term.target_block.
function IR.build_blocks(proto)
    local insns = proto.instructions
    local n = #insns
    if n == 0 then
        local ret = IR.make_insn("RETURN", { a = 0, b = 1 })
        insns[1] = ret
        n = 1
    end

    local is_leader = {}
    is_leader[1] = true

    for pc = 1, n do
        local inst = insns[pc]
        local op = inst.op
        if op == "JMP" or op == "FORPREP" or op == "FORLOOP" or op == "COMPARE_JMP" then
            local target = pc + 1 + (inst.sbx or 0)
            if target >= 1 and target <= n then
                is_leader[target] = true
            end
            if pc + 1 <= n then
                is_leader[pc + 1] = true
            end
        elseif is_cond_skip_op(op) then
            if pc + 1 <= n then
                is_leader[pc + 1] = true
            end
            if pc + 2 <= n then
                is_leader[pc + 2] = true
            end
        elseif op == "LOADBOOL" and (inst.c or 0) ~= 0 then
            if pc + 1 <= n then
                is_leader[pc + 1] = true
            end
            if pc + 2 <= n then
                is_leader[pc + 2] = true
            end
        elseif op == "RETURN" or op == "TAILCALL" then
            if pc + 1 <= n then
                is_leader[pc + 1] = true
            end
        end
    end

    local leaders = {}
    for pc = 1, n do
        if is_leader[pc] then
            leaders[#leaders + 1] = pc
        end
    end

    local blocks = {}
    local pc_to_block = {}
    local block_order = {}

    for idx = 1, #leaders do
        local start_pc = leaders[idx]
        local end_pc = (leaders[idx + 1] and (leaders[idx + 1] - 1)) or n
        local b = {
            id = idx,
            start_pc = start_pc,
            end_pc = end_pc,
            preds = {},
            succs = {},
        }
        blocks[idx] = b
        block_order[idx] = idx
        for pc = start_pc, end_pc do
            pc_to_block[pc] = idx
            insns[pc].block_id = idx
            insns[pc].target_block = nil
        end
    end

    for idx = 1, #blocks do
        local b = blocks[idx]
        local end_pc = b.end_pc
        local term = insns[end_pc]
        local op = term.op
        if op == "RETURN" or op == "TAILCALL" then
            term.target_block = nil
        elseif op == "JMP" or op == "FORPREP" then
            local target_pc = end_pc + 1 + (term.sbx or 0)
            local tb = pc_to_block[target_pc]
            if not tb then
                error("IR.build_blocks: invalid jump target PC " .. tostring(target_pc) .. " from PC " .. tostring(end_pc))
            end
            term.target_block = tb
            add_unique(b.succs, tb)
        elseif op == "FORLOOP" or op == "COMPARE_JMP" then
            local target_pc = end_pc + 1 + (term.sbx or 0)
            local tb = pc_to_block[target_pc]
            if not tb then
                error("IR.build_blocks: invalid branch target PC " .. tostring(target_pc) .. " from PC " .. tostring(end_pc))
            end
            term.target_block = tb
            add_unique(b.succs, tb)
            if end_pc + 1 <= n then
                add_unique(b.succs, pc_to_block[end_pc + 1])
            end
        elseif is_cond_skip_op(op) then
            local skip_pc = end_pc + 2
            local tb = pc_to_block[skip_pc]
            term.target_block = tb
            if end_pc + 1 <= n then
                add_unique(b.succs, pc_to_block[end_pc + 1])
            end
            if tb then
                add_unique(b.succs, tb)
            end
        elseif op == "LOADBOOL" and (term.c or 0) ~= 0 then
            local skip_pc = end_pc + 2
            local tb = pc_to_block[skip_pc]
            term.target_block = tb
            if tb then
                add_unique(b.succs, tb)
            end
        else
            term.target_block = nil
            if end_pc + 1 <= n then
                add_unique(b.succs, pc_to_block[end_pc + 1])
            end
        end
    end

    for idx = 1, #blocks do
        local b = blocks[idx]
        for s_i = 1, #b.succs do
            local sid = b.succs[s_i]
            add_unique(blocks[sid].preds, idx)
        end
    end

    proto.blocks = blocks
    proto.block_order = block_order
    proto.entry_block = 1
    return blocks
end

-- Remap jump targets after an instruction-level pass builds a new instruction array.
-- old_to_new_start[old_pc] = first new pc emitted for old_pc
-- old_to_new_end[old_pc]   = last new pc emitted for old_pc (where terminator lives)
function IR.remap_jumps(insns, old_insns, old_to_new_start, old_to_new_end)
    for old_pc = 1, #old_insns do
        local old_inst = old_insns[old_pc]
        local op = old_inst.op
        if op == "JMP" or op == "FORPREP" or op == "FORLOOP" or op == "COMPARE_JMP" then
            local new_pc = old_to_new_end[old_pc]
            local new_inst = insns[new_pc]
            if new_inst and new_inst.op == op then
                local old_target = old_pc + 1 + (old_inst.sbx or 0)
                local new_target = old_to_new_start[old_target]
                if not new_target then
                    error("IR.remap_jumps: missing target mapping for old PC " .. tostring(old_target))
                end
                new_inst.sbx = new_target - (new_pc + 1)
            end
        end
    end
end

return IR
