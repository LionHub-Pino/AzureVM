-- Clean-room Polymorphic ISA & Opcode Permutation Generator for AzureVM
-- Multi-handler opcode splitting & build-randomized bitfield layouts
-- Pure Lua 5.1 / LuaJIT compatible (zero bit/bit32, zero loadstring)

local Seed = require("azurevm.frontend.seed")

local ISA = {}

local CANONICAL_OPS = {
    "MOVE", "LOADK", "LOADBOOL", "LOADNIL", "GETUPVAL", "SETUPVAL",
    "GETGLOBAL", "SETGLOBAL", "NEWTABLE", "GETTABLE", "SETTABLE", "SELF",
    "ADD", "SUB", "MUL", "DIV", "MOD", "POW", "UNM", "NOT", "LEN", "CONCAT",
    "JMP", "EQ", "LT", "LE", "TEST", "TESTSET", "CALL", "TAILCALL", "RETURN",
    "FORLOOP", "FORPREP", "TFORLOOP", "SETLIST", "CLOSE", "CLOSURE", "VARARG",
    -- Superinstructions
    "LOADK_SETTABLE", "GETGLOBAL_CALL", "SELF_CALL", "COMPARE_JMP",
    "MOVE_RETURN", "ARITH_STORE", "LOADK_ADD", "GETTABLE_ADD",
}

function ISA.new(seed_val)
    local prng = Seed.new(type(seed_val) == "number" and seed_val or 12345)

    -- Multi-handler splitting: 3 distinct global opcode IDs per canonical operation
    -- Total active handlers: #CANONICAL_OPS * 3 = 138
    -- Distinct IDs drawn from 0..255, leaving 118 slots for decoys
    local available_ids = {}
    for i = 0, 255 do
        available_ids[i + 1] = i
    end
    prng:shuffle(available_ids)

    local op_map = {}
    local inv_map = {}
    local id_cursor = 1

    for _, op_name in ipairs(CANONICAL_OPS) do
        local id1 = available_ids[id_cursor]
        local id2 = available_ids[id_cursor + 1]
        local id3 = available_ids[id_cursor + 2]
        id_cursor = id_cursor + 3
        op_map[op_name] = { id1, id2, id3 }
        inv_map[id1] = { op = op_name, variant = 1 }
        inv_map[id2] = { op = op_name, variant = 2 }
        inv_map[id3] = { op = op_name, variant = 3 }
    end

    -- Remaining IDs in available_ids are unused slots for real-primitive decoys (H3)
    local decoy_ids = {}
    for i = id_cursor, #available_ids do
        decoy_ids[#decoy_ids + 1] = available_ids[i]
    end

    -- Build-randomized bitfield packing order for w1 (op:256, a:512, b:512, c:512, kb:2, kc:2, sid:16)
    local w1_fields = {
        { name = "op",  radix = 256 },
        { name = "a",   radix = 512 },
        { name = "b",   radix = 512 },
        { name = "c",   radix = 512 },
        { name = "kb",  radix = 2 },
        { name = "kc",  radix = 2 },
        { name = "sid", radix = 16 },
    }
    prng:shuffle(w1_fields)

    -- Build-randomized bitfield packing order for w2 (bx_sbx:1048576, call_b:512, call_c:512)
    local w2_fields = {
        { name = "bx_sbx", radix = 1048576 },
        { name = "call_b", radix = 512 },
        { name = "call_c", radix = 512 },
    }
    prng:shuffle(w2_fields)

    local shift_patterns = {
        { op = 1, a = 256, b = 65536, c = 16777216, bx = 65536 },
        { op = 256, a = 1, b = 65536, c = 16777216, bx = 65536 },
        { op = 1, a = 256, b = 16777216, c = 65536, bx = 65536 },
        { op = 16777216, a = 65536, b = 256, c = 1, bx = 1 },
    }
    local pattern_idx = prng:range(1, #shift_patterns)
    local layout = shift_patterns[pattern_idx]

    -- Per-build randomized sub-op IDs (1..15, fits in sid radix 16)
    local sub_ops = { "EQ", "LT", "LE", "ADD", "SUB", "MUL", "DIV", "MOD", "POW" }
    local sub_ids = {}
    for i = 1, 15 do sub_ids[i] = i end
    prng:shuffle(sub_ids)
    local sub_map = {}
    for i, sname in ipairs(sub_ops) do
        sub_map[sname] = sub_ids[i]
    end

    return {
        seed = prng.seed,
        op_map = op_map,
        inv_map = inv_map,
        decoy_ids = decoy_ids,
        layout = layout,
        pattern_idx = pattern_idx,
        w1_fields = w1_fields,
        w2_fields = w2_fields,
        sub_map = sub_map,
    }
end

return ISA
