-- HydroVm v5.0: Per-Function Numeric State-Machine + Method-Factory Backend
-- Zero bytecode stream, zero Base85 blob, zero central constant pool, zero dtbl opcode map.
-- AST pipeline design inspired by Prometheus (by levno-710).
-- Pure Lua 5.1 / LuaJIT / Luau compatible (zero bit/bit32, zero loadstring).

local Seed    = require("azurevm.frontend.seed")
local Runtime = require("azurevm.vm.runtime")

local StateMachine = {}

local SUB_OPS = {
    EQ = 1, LT = 2, LE = 3,
    ADD = 4, SUB = 5, MUL = 6, DIV = 7, MOD = 8, POW = 9,
}

local function build_safe_header(header_text, compact)
    if not header_text or header_text == "" then
        header_text = "This file was protected using HydroVm v5.0 [Protected]"
    end
    local safe_hdr = header_text:gsub("[\r\n]+", " ")
    if compact then
        local eq = "==="
        while safe_hdr:find("]" .. eq .. "]", 1, true) do
            eq = eq .. "="
        end
        return "--[" .. eq .. "[" .. safe_hdr .. "]" .. eq .. "]"
    else
        return "-- " .. safe_hdr
    end
end

local function make_name_gen(prng)
    local prefixes = { "a", "v", "s" }
    local used = { _G = true, _ENV = true }
    return function()
        while true do
            local pfx = prefixes[prng:range(1, 3)]
            local id = pfx .. tostring(prng:range(10, 999999))
            if not used[id] then
                used[id] = true
                return id
            end
        end
    end
end

-- Encode an integer literal relative to the live state variable `st_var` (whose runtime value is `sid`).
-- Static readers cannot read constants without tracing `st` from proto entry.
local function enc_int_with_state(n, sid, st_var, prng)
    if n ~= n or n == math.huge or n == -math.huge then
        if n ~= n then return "(0/0)" end
        return (n > 0) and "(1/0)" or "(-1/0)"
    end
    if n ~= math.floor(n) or math.abs(n) > 67108864 then
        return string.format("%.17g", n)
    end
    local mode = prng:range(1, 3)
    local m = prng:range(131, 499)
    local s_mod = sid % m
    if mode == 1 then
        local delta = n - s_mod
        if delta >= 0 then
            return string.format("((%s%%%d)+%d)", st_var, m, delta)
        else
            return string.format("((%s%%%d)-%d)", st_var, m, -delta)
        end
    elseif mode == 2 then
        local d = prng:range(3, 19)
        local k = math.floor(sid / d) % m
        local delta = n - k
        if delta >= 0 then
            return string.format("(MF(%s/%d)%%%d+%d)", st_var, d, m, delta)
        else
            return string.format("(MF(%s/%d)%%%d-%d)", st_var, d, m, -delta)
        end
    else
        local mul = prng:range(3, 17)
        local v = (sid % m) * mul
        local delta = n - v
        if delta >= 0 then
            return string.format("((%s%%%d)*%d+%d)", st_var, m, mul, delta)
        else
            return string.format("((%s%%%d)*%d-%d)", st_var, m, mul, -delta)
        end
    end
end

-- Build 4 distinct string decoder functions stored inside a method-factory table.
-- Decoders depend on the live state ID `sid` (`st_var`), a per-string `nonce`, and per-build random multipliers.
local function build_str_factory(prng, ng, vtab_v)
    local mf_v = ng()
    local c = {}
    for i = 1, 4 do
        c[i] = {
            a = prng:range(7, 113) * 2 + 1,
            b = prng:range(5, 97) * 2 + 1,
            m = prng:range(3, 251),
            idx = prng:range(1, 99999),
        }
    end
    -- Ensure unique method-factory keys
    local used_k = {}
    for i = 1, 4 do
        while used_k[c[i].idx] do c[i].idx = c[i].idx + 1 end
        used_k[c[i].idx] = true
    end

    local parts = {}
    parts[#parts + 1] = string.format("local %s={}", mf_v)

    -- Method 1: forward quadratic keyed by st
    do
        local t, s, n, o, i, k, x = ng(), ng(), ng(), ng(), ng(), ng(), ng()
        parts[#parts + 1] = string.format(
            "%s[%d]=function(%s,%s,%s)local %s={}for %s=1,#%s do local %s=(%s+%s+%s*%d+%s*%s*%d)%%256 local %s=(%s[%s]-%s)%%256 if %s<0 then %s=%s+256 end %s[%s]=%s[%s]end return TC(%s)end",
            mf_v, c[1].idx, t, s, n, o, i, t, k, n, s, i, c[1].a, i, i, c[1].b, x, t, i, k, x, x, x, o, i, vtab_v, x, o
        )
    end
    -- Method 2: reverse linear keyed by st
    do
        local t, s, n, o, len, i, k, x = ng(), ng(), ng(), ng(), ng(), ng(), ng(), ng()
        parts[#parts + 1] = string.format(
            "%s[%d]=function(%s,%s,%s)local %s,#%s local %s={} %s={} %s=#%s for %s=%s,1,-1 do local %s=(%s+(%s%%251)+(%s*%d)+%d)%%256 local %s=(%s[%s]-%s)%%256 if %s<0 then %s=%s+256 end %s[%s-%s+1]=%s[%s]end return TC(%s)end",
            mf_v, c[2].idx, t, s, n, o, t, o, o, len, t, i, len, k, n, s, i, c[2].a, c[2].b, x, t, i, k, x, x, x, o, len, i, vtab_v, x, o
        )
    end
    -- Method 3: rolling LCG stream keyed by st
    do
        local t, s, n, o, st, i, ks, x = ng(), ng(), ng(), ng(), ng(), ng(), ng(), ng()
        local lm = prng:range(257, 4093) * 2 + 1
        c[3].lm = lm
        parts[#parts + 1] = string.format(
            "%s[%d]=function(%s,%s,%s)local %s={}local %s=(%s+%s)%%4294967296 for %s=1,#%s do %s=(%s*%d+%s+%s)%%4294967296 local %s=MF(%s/65536)%%256 local %s=(%s[%s]-%s)%%256 if %s<0 then %s=%s+256 end %s[%s]=%s[%s]end return TC(%s)end",
            mf_v, c[3].idx, t, s, n, o, st, s, n, i, t, st, st, lm, n, i, ks, st, x, t, i, ks, x, x, x, o, i, vtab_v, x, o
        )
    end
    -- Method 4: additive paired mixer keyed by st
    do
        local t, s, n, o, i, k, x = ng(), ng(), ng(), ng(), ng(), ng(), ng()
        parts[#parts + 1] = string.format(
            "%s[%d]=function(%s,%s,%s)local %s={}for %s=1,#%s do local %s=(%s+(%s%%199)+%s*%d+%d)%%256 local %s=(%s[%s]-%s)%%256 if %s<0 then %s=%s+256 end %s[%s]=%s[%s]end return TC(%s)end",
            mf_v, c[4].idx, t, s, n, o, i, t, k, n, s, i, c[4].a, c[4].b, x, t, i, k, x, x, x, o, i, vtab_v, x, o
        )
    end
    -- Inject 4 fake decoy decoder methods to hinder method-factory fingerprinting
    for _ = 1, 4 do
        local fidx
        repeat fidx = prng:range(1, 99999) until not used_k[fidx]
        used_k[fidx] = true
        local t, s, n, o, i, x = ng(), ng(), ng(), ng(), ng(), ng()
        local fa, fb = prng:range(7, 127) * 2 + 1, prng:range(3, 97)
        parts[#parts + 1] = string.format(
            "%s[%d]=function(%s,%s,%s)local %s={}for %s=1,#%s do local %s=(%s[%s]+%s+%s*%d+%d)%%256 %s[%s]=%s[%s]end return TC(%s)end",
            mf_v, fidx, t, s, n, o, i, t, x, t, i, n, i, fa, fb, o, i, vtab_v, x, o
        )
    end

    -- Fix minor syntax glitch in method 2 above cleanly by overwriting
    do
        local t, s, n, o, len, i, k, x = ng(), ng(), ng(), ng(), ng(), ng(), ng(), ng()
        parts[3] = string.format(
            "%s[%d]=function(%s,%s,%s)local %s={}local %s=#%s for %s=%s,1,-1 do local %s=(%s+(%s%%251)+(%s*%d)+%d)%%256 local %s=(%s[%s]-%s)%%256 if %s<0 then %s=%s+256 end %s[%s]=%s[%s]end return TC(%s)end",
            mf_v, c[2].idx, t, s, n, o, len, t, i, len, k, n, s, i, c[2].a, c[2].b, x, t, i, k, x, x, x, o, i, vtab_v, x, o
        )
    end

    local function encode_str_call(str_val, sid, st_var)
        if str_val == "" then return '""' end
        local kind = prng:range(1, 4)
        local cfg = c[kind]
        local nonce = prng:range(1, 999999)
        local slen = #str_val
        local bytes = {}
        if kind == 1 then
            for i = 1, slen do
                local k = (nonce + sid + i * cfg.a + i * i * cfg.b) % 256
                bytes[i] = tostring((str_val:byte(i) + k) % 256)
            end
        elseif kind == 2 then
            for i = slen, 1, -1 do
                local k = (nonce + (sid % 251) + (i * cfg.a) + cfg.b) % 256
                bytes[i] = tostring((str_val:byte(i) + k) % 256)
            end
        elseif kind == 3 then
            local st = (sid + nonce) % 4294967296
            for i = 1, slen do
                st = (st * cfg.lm + nonce + i) % 4294967296
                local ks = math.floor(st / 65536) % 256
                bytes[i] = tostring((str_val:byte(i) + ks) % 256)
            end
        else
            for i = 1, slen do
                local k = (nonce + (sid % 199) + i * cfg.a + cfg.b) % 256
                bytes[i] = tostring((str_val:byte(i) + k) % 256)
            end
        end
        return string.format(
            "%s[%s]({%s},%s,%s)",
            mf_v,
            enc_int_with_state(cfg.idx, sid, st_var, prng),
            table.concat(bytes, ","),
            st_var,
            enc_int_with_state(nonce, sid, st_var, prng)
        )
    end

    return table.concat(parts, " "), encode_str_call, mf_v
end

-- Identify basic block start PCs for a prototype.
local function find_block_starts(proto)
    local insns = proto.instructions
    local n = #insns
    local starts = { [1] = true }
    if n == 0 then return { 1 } end

    local function mark(pc)
        if pc >= 1 and pc <= n then starts[pc] = true end
    end

    for pc = 1, n do
        local inst = insns[pc]
        local op = inst.op
        if op == "JMP" then
            mark(pc + 1 + (inst.sbx or 0))
            mark(pc + 1)
        elseif op == "FORPREP" then
            mark(pc + 1 + (inst.sbx or 0))
            mark(pc + 1)
        elseif op == "FORLOOP" then
            mark(pc + 1 + (inst.sbx or 0))
            mark(pc + 1)
        elseif op == "COMPARE_JMP" then
            mark(pc + 1 + (inst.sbx or 0))
            mark(pc + 1)
        elseif op == "LOADBOOL" then
            if (inst.c or 0) ~= 0 then
                mark(pc + 2)
                mark(pc + 1)
            end
        elseif op == "EQ" or op == "LT" or op == "LE" or op == "TEST" or op == "TESTSET" or op == "TFORLOOP" then
            mark(pc + 1)
            mark(pc + 2)
        elseif op == "RETURN" or op == "TAILCALL" or op == "MOVE_RETURN" then
            mark(pc + 1)
        end
    end

    local list = {}
    for pc = 1, n do
        if starts[pc] then list[#list + 1] = pc end
    end
    return list
end

-- Compute a non-linear state transition expression from `from_sid` to `to_sid` using `st_var`.
local function state_transition(from_sid, to_sid, st_var, prng)
    local mode = prng:range(1, 3)
    if mode == 1 then
        local delta = to_sid - from_sid
        if delta >= 0 then
            return string.format("(%s+%d)", st_var, delta)
        else
            return string.format("(%s-%d)", st_var, -delta)
        end
    elseif mode == 2 then
        local mask = prng:range(101, 9999)
        local d2 = (to_sid - (from_sid + mask))
        if d2 >= 0 then
            return string.format("((%s+%d)+%d)", st_var, mask, d2)
        else
            return string.format("((%s+%d)-%d)", st_var, mask, -d2)
        end
    else
        local p = prng:range(257, 4093)
        local m = prng:range(3, 19)
        local base = (from_sid % p) * m
        local d = to_sid - base
        if d >= 0 then
            return string.format("(((%s%%%d)*%d)+%d)", st_var, p, m, d)
        else
            return string.format("(((%s%%%d)*%d)-%d)", st_var, p, m, -d)
        end
    end
end

-- Build a balanced O(log N) binary-search dispatcher over shuffled-ID sorted states.
-- Internal nodes compare `st < mid` (midpoint only — never exact state literals at internal branches!).
local function build_bst_dispatch(states, st_var, ng)
    table.sort(states, function(a, b) return a.sid < b.sid end)
    local function rec(lo, hi)
        if lo == hi then
            return states[lo].body
        end
        local mid_i = math.floor((lo + hi) / 2)
        local split_val = math.floor((states[mid_i].sid + states[mid_i + 1].sid) / 2) + 1
        return string.format("if %s<%d then %s else %s end", st_var, split_val, rec(lo, mid_i), rec(mid_i + 1, hi))
    end
    return rec(1, #states)
end

-- Generate a plausible decoy state body (never executed).
local function make_decoy_body(R_v, st_var, sid, next_sid, encode_str_call, prng, ng)
    local kind = prng:range(1, 4)
    if kind == 1 then
        local fake_s = {}
        local flen = prng:range(8, 22)
        for i = 1, flen do fake_s[i] = string.char(prng:range(65, 90)) end
        local tmp = ng()
        return string.format("local %s=%s %s[0]=%s %s=%s", tmp, encode_str_call(table.concat(fake_s), sid, st_var), R_v, tmp, st_var, state_transition(sid, next_sid, st_var, prng))
    elseif kind == 2 then
        local a, b = prng:range(2, 99), prng:range(11, 250)
        return string.format("local %s=((%s%%%d)+%d) %s[1]=%s %s=%s", ng(), st_var, a, b, R_v, enc_int_with_state(a * b, sid, st_var, prng), st_var, state_transition(sid, next_sid, st_var, prng))
    elseif kind == 3 then
        local t = ng()
        local k = encode_str_call("state_" .. tostring(prng:range(10, 99)), sid, st_var)
        return string.format("local %s=%s[0] if %s~=nil then %s[0]=%s end %s=%s", t, R_v, t, R_v, k, st_var, state_transition(sid, next_sid, st_var, prng))
    else
        local v = enc_int_with_state(prng:range(1, 50000), sid, st_var, prng)
        return string.format("%s[2]=%s %s=%s", R_v, v, st_var, state_transition(sid, next_sid, st_var, prng))
    end
end

local function emit_proto_fn(proto, proto_fn_names, encode_str_call, helpers, prng, ng, opts)
    local insns = proto.instructions
    local n = #insns
    local block_starts = find_block_starts(proto)
    local pc_to_blk = {}
    local blk_ranges = {}
    for bi, start_pc in ipairs(block_starts) do
        local end_pc = (bi < #block_starts) and (block_starts[bi + 1] - 1) or n
        blk_ranges[bi] = { start_pc = start_pc, end_pc = end_pc }
        for pc = start_pc, end_pc do
            pc_to_blk[pc] = bi
        end
    end

    -- Assign unique random 24-bit state IDs (non-zero, sorted safely for BST)
    local used_sid = {}
    local function alloc_sid()
        local s
        repeat s = prng:range(10000, 15000000) until not used_sid[s]
        used_sid[s] = true
        return s
    end

    local blk_sids = {}
    for bi = 1, #blk_ranges do blk_sids[bi] = alloc_sid() end
    local end_sid = alloc_sid()

    local R_v = ng()
    local st_var = ng()
    local top_v = ng()
    local vargs_v = ng()
    local iuvs_v = ng()
    local fenv_v = ng()
    local ouvs_v = ng()
    local olist_v = ng()
    local get_uv_v = ng()
    local set_uv_v = ng()
    local open_uv_v = ng()
    local close_uv_v = ng()
    local gv_v = ng()

    local c_val, c_link, c_open, c_stk, c_reg = helpers.cell_slots[1], helpers.cell_slots[2], helpers.cell_slots[3], helpers.cell_slots[4], helpers.cell_slots[5]

    local function const_expr(k_idx, sid)
        local c = proto.constants[k_idx + 1]
        if not c or c.kind == "nil" then return "nil" end
        if c.kind == "bool" then return c.val and "true" or "false" end
        if c.kind == "num" then
            if c.is_neg_zero or (c.val == 0 and 1 / c.val == -math.huge) then
                return "(1/(-1/0))"
            end
            return enc_int_with_state(c.val, sid, st_var, prng)
        end
        if c.kind == "str" then
            return encode_str_call(c.val or "", sid, st_var)
        end
        return "nil"
    end

    local function rk_expr(is_const, idx, sid)
        if is_const then return const_expr(idx, sid) end
        return string.format("%s[%d]", R_v, idx)
    end

    local function g_lookup(kexpr)
        if opts.HardcodeGlobals ~= false then
            return string.format("((%s and RG(%s,%s)) or SG[%s] or RG(%s,%s) or %s[%s])", fenv_v, fenv_v, kexpr, kexpr, gv_v, kexpr, gv_v, kexpr)
        end
        return string.format("((%s and RG(%s,%s)) or RG(%s,%s) or %s[%s])", fenv_v, fenv_v, kexpr, gv_v, kexpr, gv_v, kexpr)
    end

    local function target_sid_of_pc(pc)
        local bi = pc_to_blk[pc]
        if bi then return blk_sids[bi] end
        return end_sid
    end

    local states = {}
    for bi, rng in ipairs(blk_ranges) do
        local sid = blk_sids[bi]
        local stmts = {}
        local terminated = false
        local pc = rng.start_pc
        while pc <= rng.end_pc do
            local inst = insns[pc]
            local op = inst.op
            local a, b, c = inst.a or 0, inst.b or 0, inst.c or 0
            local kb, kc = inst.kb, inst.kc
            local bx, sbx = inst.bx or 0, inst.sbx or 0
            local next_pc_sid = target_sid_of_pc(pc + 1)

            if op == "MOVE" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s[%d]", R_v, a, R_v, b)
            elseif op == "LOADK" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s", R_v, a, const_expr(bx, sid))
            elseif op == "LOADBOOL" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s", R_v, a, (b ~= 0) and "true" or "false")
                if c ~= 0 then
                    stmts[#stmts + 1] = string.format("%s=%s", st_var, state_transition(sid, target_sid_of_pc(pc + 2), st_var, prng))
                    terminated = true
                    break
                end
            elseif op == "LOADNIL" then
                stmts[#stmts + 1] = string.format("for %s=%d,%d do %s[%s]=nil end", ng(), a, b, R_v, "?")
                -- replace placeholder properly with local loop var
                local lv = ng()
                stmts[#stmts] = string.format("for %s=%d,%d do %s[%s]=nil end", lv, a, b, R_v, lv)
            elseif op == "GETUPVAL" then
                local u = ng()
                stmts[#stmts + 1] = string.format("local %s=%s[%d] %s[%d]=%s and %s(%s)", u, iuvs_v, b + 1, R_v, a, u, get_uv_v, u)
            elseif op == "SETUPVAL" then
                local u = ng()
                stmts[#stmts + 1] = string.format("local %s=%s[%d] if %s then %s(%s,%s[%d]) end", u, iuvs_v, b + 1, u, set_uv_v, u, R_v, a)
            elseif op == "GETGLOBAL" then
                local kv = ng()
                stmts[#stmts + 1] = string.format("local %s=%s %s[%d]=%s", kv, const_expr(bx, sid), R_v, a, g_lookup(kv))
            elseif op == "SETGLOBAL" then
                stmts[#stmts + 1] = string.format("%s[%s]=%s[%d]", gv_v, const_expr(bx, sid), R_v, a)
            elseif op == "NEWTABLE" then
                stmts[#stmts + 1] = string.format("%s[%d]={}", R_v, a)
            elseif op == "GETTABLE" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s[%d][%s]", R_v, a, R_v, b, rk_expr(kc, c, sid))
            elseif op == "SETTABLE" then
                stmts[#stmts + 1] = string.format("%s[%d][%s]=%s", R_v, a, rk_expr(kb, b, sid), rk_expr(kc, c, sid))
            elseif op == "SELF" then
                local o = ng()
                local k = rk_expr(kc, c, sid)
                stmts[#stmts + 1] = string.format("local %s=%s[%d] %s[%d]=%s %s[%d]=%s[%s]", o, R_v, b, R_v, a + 1, o, R_v, a, o, k)
            elseif op == "ADD" or op == "SUB" or op == "MUL" or op == "DIV" or op == "MOD" or op == "POW" then
                local sym = ({ ADD = "+", SUB = "-", MUL = "*", DIV = "/", MOD = "%", POW = "^" })[op]
                local l = rk_expr(kb, b, sid)
                local r = rk_expr(kc, c, sid)
                stmts[#stmts + 1] = string.format("%s[%d]=(%s%s%s)", R_v, a, l, sym, r)
            elseif op == "UNM" then
                stmts[#stmts + 1] = string.format("%s[%d]=-%s[%d]", R_v, a, R_v, b)
            elseif op == "NOT" then
                stmts[#stmts + 1] = string.format("%s[%d]=not %s[%d]", R_v, a, R_v, b)
            elseif op == "LEN" then
                stmts[#stmts + 1] = string.format("%s[%d]=#%s[%d]", R_v, a, R_v, b)
            elseif op == "CONCAT" then
                local sv, lv = ng(), ng()
                stmts[#stmts + 1] = string.format("local %s=%s[%d] for %s=%d,%d,-1 do %s=%s[%s]..%s end %s[%d]=%s", sv, R_v, c, lv, c - 1, b, sv, R_v, lv, sv, R_v, a, sv)
            elseif op == "JMP" then
                stmts[#stmts + 1] = string.format("%s=%s", st_var, state_transition(sid, target_sid_of_pc(pc + 1 + sbx), st_var, prng))
                terminated = true
                break
            elseif op == "EQ" or op == "LT" or op == "LE" then
                local sym = ({ EQ = "==", LT = "<", LE = "<=" })[op]
                local v1, v2 = rk_expr(kb, b, sid), rk_expr(kc, c, sid)
                local skip_sid = target_sid_of_pc(pc + 2)
                stmts[#stmts + 1] = string.format(
                    "if (%s%s%s)~=%s then %s=%s else %s=%s end",
                    v1, sym, v2, (a ~= 0) and "true" or "false",
                    st_var, state_transition(sid, skip_sid, st_var, prng),
                    st_var, state_transition(sid, next_pc_sid, st_var, prng)
                )
                terminated = true
                break
            elseif op == "TEST" then
                local skip_sid = target_sid_of_pc(pc + 2)
                stmts[#stmts + 1] = string.format(
                    "if (%s[%d]==nil or %s[%d]==false)==%s then %s=%s else %s=%s end",
                    R_v, a, R_v, a, (c ~= 0) and "true" or "false",
                    st_var, state_transition(sid, skip_sid, st_var, prng),
                    st_var, state_transition(sid, next_pc_sid, st_var, prng)
                )
                terminated = true
                break
            elseif op == "TESTSET" then
                local skip_sid = target_sid_of_pc(pc + 2)
                stmts[#stmts + 1] = string.format(
                    "if (%s[%d]==nil or %s[%d]==false)==%s then %s=%s else %s[%d]=%s[%d] %s=%s end",
                    R_v, b, R_v, b, (c ~= 0) and "true" or "false",
                    st_var, state_transition(sid, skip_sid, st_var, prng),
                    R_v, a, R_v, b,
                    st_var, state_transition(sid, next_pc_sid, st_var, prng)
                )
                terminated = true
                break
            elseif op == "CALL" then
                local av, nv, rv, lv = ng(), ng(), ng(), ng()
                local na_expr = (b == 0) and string.format("(%s-%d)", top_v, a) or tostring(b - 1)
                local post
                if c == 0 then
                    post = string.format("%s=%d+%s.n-1 for %s=1,%s.n do %s[%d+%s-1]=%s[%s] end", top_v, a, rv, lv, rv, R_v, a, lv, rv, lv)
                else
                    post = string.format("for %s=1,%d do %s[%d+%s-1]=%s[%s] end", lv, c - 1, R_v, a, lv, rv, lv)
                end
                stmts[#stmts + 1] = string.format("local %s={} local %s=%s for %s=1,%s do %s[%s]=%s[%d+%s] end local %s=PK(%s[%d](UN(%s,1,%s))) %s", av, nv, na_expr, lv, nv, av, lv, R_v, a, lv, rv, R_v, a, av, nv, post)
            elseif op == "TAILCALL" then
                local av, nv, lv = ng(), ng(), ng()
                local na_expr = (b == 0) and string.format("(%s-%d)", top_v, a) or tostring(b - 1)
                stmts[#stmts + 1] = string.format("local %s={} local %s=%s for %s=1,%s do %s[%s]=%s[%d+%s] end %s(0) return %s[%d](UN(%s,1,%s))", av, nv, na_expr, lv, nv, av, lv, R_v, a, lv, close_uv_v, R_v, a, av, nv)
                terminated = true
                break
            elseif op == "RETURN" then
                if b == 0 then
                    local rv, ri, lv = ng(), ng(), ng()
                    stmts[#stmts + 1] = string.format("%s(0) local %s={} local %s=0 for %s=%d,%s do %s=%s+1 %s[%s]=%s[%s] end return UN(%s,1,%s)", close_uv_v, rv, ri, lv, a, top_v, ri, ri, rv, ri, R_v, lv, rv, ri)
                elseif b == 1 then
                    stmts[#stmts + 1] = string.format("%s(0) return", close_uv_v)
                else
                    local rv, ri, lv = ng(), ng(), ng()
                    stmts[#stmts + 1] = string.format("%s(0) local %s={} local %s=0 for %s=%d,%d do %s=%s+1 %s[%s]=%s[%s] end return UN(%s,1,%s)", close_uv_v, rv, ri, lv, a, a + b - 2, ri, ri, rv, ri, R_v, lv, rv, ri)
                end
                terminated = true
                break
            elseif op == "FORPREP" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s[%d]-%s[%d] %s=%s", R_v, a, R_v, a, R_v, a + 2, st_var, state_transition(sid, target_sid_of_pc(pc + 1 + sbx), st_var, prng))
                terminated = true
                break
            elseif op == "FORLOOP" then
                local stp, ix, lm = ng(), ng(), ng()
                local loop_sid = target_sid_of_pc(pc + 1 + sbx)
                stmts[#stmts + 1] = string.format(
                    "local %s=%s[%d] local %s=%s[%d]+%s local %s=%s[%d] %s[%d]=%s if (%s>0 and %s<=%s) or (%s<=0 and %s>=%s) then %s[%d]=%s %s=%s else %s=%s end",
                    stp, R_v, a + 2, ix, R_v, a, stp, lm, R_v, a + 1, R_v, a, ix,
                    stp, ix, lm, stp, ix, lm,
                    R_v, a + 3, ix, st_var, state_transition(sid, loop_sid, st_var, prng),
                    st_var, state_transition(sid, next_pc_sid, st_var, prng)
                )
                terminated = true
                break
            elseif op == "TFORLOOP" then
                local gv, stv, inv, rv, lv = ng(), ng(), ng(), ng(), ng()
                local skip_sid = target_sid_of_pc(pc + 2)
                stmts[#stmts + 1] = string.format(
                    "local %s,%s,%s=%s[%d],%s[%d],%s[%d] local %s=PK(%s(%s,%s)) for %s=1,%d do %s[%d+%s]=%s[%s] end if %s[%d]~=nil then %s[%d]=%s[%d] %s=%s else %s=%s end",
                    gv, stv, inv, R_v, a, R_v, a + 1, R_v, a + 2,
                    rv, gv, stv, inv, lv, c, R_v, a + 2, lv, rv, lv,
                    R_v, a + 3, R_v, a + 2, R_v, a + 3,
                    st_var, state_transition(sid, next_pc_sid, st_var, prng),
                    st_var, state_transition(sid, skip_sid, st_var, prng)
                )
                terminated = true
                break
            elseif op == "SETLIST" then
                local cnt, off, tv, lv = ng(), ng(), ng(), ng()
                local cnt_expr = (b == 0) and string.format("(%s-%d)", top_v, a) or tostring(b)
                stmts[#stmts + 1] = string.format("local %s=%s local %s=%d local %s=%s[%d] for %s=1,%s do %s[%s+%s]=%s[%d+%s] end", cnt, cnt_expr, off, (c - 1) * 50, tv, R_v, a, lv, cnt, tv, off, lv, R_v, a, lv)
            elseif op == "CLOSE" then
                stmts[#stmts + 1] = string.format("%s(%d)", close_uv_v, a)
            elseif op == "CLOSURE" then
                local cid = proto.children[bx + 1]
                local child_p = helpers.protos_by_id[cid]
                local cuvs = ng()
                local uv_inits = {}
                for ui = 1, #child_p.upvals do
                    local ud = child_p.upvals[ui]
                    if ud.in_stack then
                        uv_inits[#uv_inits + 1] = string.format("%s(%d)", open_uv_v, ud.idx)
                    else
                        uv_inits[#uv_inits + 1] = string.format("%s[%d]", iuvs_v, ud.idx + 1)
                    end
                end
                local cfn = proto_fn_names[cid]
                local cv = ng()
                stmts[#stmts + 1] = string.format(
                    "local %s={%s} %s[%d]=function(...) return %s(%s,GF and GF(1),...) end",
                    cuvs, table.concat(uv_inits, ","), R_v, a, cfn, cuvs
                )
                local _ = cv
            elseif op == "VARARG" then
                local nv, lv = ng(), ng()
                local np = proto.num_params or 0
                if b == 0 then
                    stmts[#stmts + 1] = string.format("local %s=%s.n-%d if %s<0 then %s=0 end %s=%d+%s-1 for %s=1,%s do %s[%d+%s-1]=%s[%d+%s] end", nv, vargs_v, np, nv, nv, top_v, a, nv, lv, nv, R_v, a, lv, vargs_v, np, lv)
                else
                    stmts[#stmts + 1] = string.format("for %s=1,%d do %s[%d+%s-1]=%s[%d+%s] end", lv, b - 1, R_v, a, lv, vargs_v, np, lv)
                end
            -- Superinstructions (if MacroFusion ran)
            elseif op == "LOADK_SETTABLE" then
                stmts[#stmts + 1] = string.format("%s[%d][%s]=%s", R_v, a, rk_expr(kb, b, sid), const_expr(bx, sid))
            elseif op == "GETGLOBAL_CALL" then
                local cb, cc = inst.call_b or 0, inst.call_c or 0
                local gk, fnv, av, nv, rv, lv = ng(), ng(), ng(), ng(), ng(), ng()
                local na_expr = (cb == 0) and string.format("(%s-%d)", top_v, a) or tostring(cb - 1)
                local post
                if cc == 0 then
                    post = string.format("%s=%d+%s.n-1 for %s=1,%s.n do %s[%d+%s-1]=%s[%s] end", top_v, a, rv, lv, rv, R_v, a, lv, rv, lv)
                else
                    post = string.format("for %s=1,%d do %s[%d+%s-1]=%s[%s] end", lv, cc - 1, R_v, a, lv, rv, lv)
                end
                stmts[#stmts + 1] = string.format("local %s=%s local %s=%s %s[%d]=%s local %s={} local %s=%s for %s=1,%s do %s[%s]=%s[%d+%s] end local %s=PK(%s(UN(%s,1,%s))) %s", gk, const_expr(bx, sid), fnv, g_lookup(gk), R_v, a, fnv, av, nv, na_expr, lv, nv, av, lv, R_v, a, lv, rv, fnv, av, nv, post)
            elseif op == "SELF_CALL" then
                local cb, cc = inst.call_b or 0, inst.call_c or 0
                local ov, fnv, av, nv, rv, lv = ng(), ng(), ng(), ng(), ng(), ng()
                local na_expr = (cb == 0) and string.format("(%s-%d)", top_v, a) or tostring(cb - 1)
                local post
                if cc == 0 then
                    post = string.format("%s=%d+%s.n-1 for %s=1,%s.n do %s[%d+%s-1]=%s[%s] end", top_v, a, rv, lv, rv, R_v, a, lv, rv, lv)
                else
                    post = string.format("for %s=1,%d do %s[%d+%s-1]=%s[%s] end", lv, cc - 1, R_v, a, lv, rv, lv)
                end
                stmts[#stmts + 1] = string.format("local %s=%s[%d] %s[%d]=%s local %s=%s[%s] %s[%d]=%s local %s={%s} local %s=%s for %s=2,%s do %s[%s]=%s[%d+%s] end local %s=PK(%s(UN(%s,1,%s))) %s", ov, R_v, b, R_v, a + 1, ov, fnv, ov, rk_expr(kc, c, sid), R_v, a, fnv, av, ov, nv, na_expr, lv, nv, av, lv, R_v, a, lv, rv, fnv, av, nv, post)
            elseif op == "COMPARE_JMP" then
                local sid_sub = SUB_OPS[inst.sub_op] or 1
                local sym = (sid_sub == 1 and "==") or (sid_sub == 2 and "<") or "<="
                local v1, v2 = rk_expr(kb, b, sid), rk_expr(kc, c, sid)
                local jump_sid = target_sid_of_pc(pc + 1 + sbx)
                stmts[#stmts + 1] = string.format(
                    "if (%s%s%s)==%s then %s=%s else %s=%s end",
                    v1, sym, v2, (a ~= 0) and "true" or "false",
                    st_var, state_transition(sid, jump_sid, st_var, prng),
                    st_var, state_transition(sid, next_pc_sid, st_var, prng)
                )
                terminated = true
                break
            elseif op == "MOVE_RETURN" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s[%d] %s(0) return %s[%d]", R_v, a, R_v, b, close_uv_v, R_v, a)
                terminated = true
                break
            elseif op == "LOADK_ADD" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s[%d]+%s", R_v, a, R_v, b, const_expr(bx, sid))
            elseif op == "ARITH_STORE" then
                local sym = ({ ADD = "+", SUB = "-", MUL = "*", DIV = "/", MOD = "%", POW = "^" })[inst.sub_op] or "+"
                stmts[#stmts + 1] = string.format("%s[%d]=(%s%s%s)", R_v, a, rk_expr(kb, b, sid), sym, rk_expr(kc, c, sid))
            elseif op == "GETTABLE_ADD" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s[%d][%s]+%s", R_v, a, R_v, b, rk_expr(kc, c, sid), const_expr(bx, sid))
            end

            pc = pc + 1
        end
        if not terminated then
            local next_sid = (bi < #blk_ranges) and blk_sids[bi + 1] or end_sid
            stmts[#stmts + 1] = string.format("%s=%s", st_var, state_transition(sid, next_sid, st_var, prng))
        end
        states[#states + 1] = { sid = sid, body = table.concat(stmts, " ") }
    end

    -- Inject honeypot decoy states (scaled by DecoyDensity)
    local decoy_n = math.max(4, math.min(28, math.floor(#blk_ranges * (opts.DecoyDensity or 1.0))))
    for _ = 1, decoy_n do
        local dsid = alloc_sid()
        local dnext = (prng:range(1, 3) == 1) and end_sid or blk_sids[prng:range(1, #blk_sids)]
        states[#states + 1] = { sid = dsid, body = make_decoy_body(R_v, st_var, dsid, dnext, encode_str_call, prng, ng) }
    end

    local bst_code = build_bst_dispatch(states, st_var, ng)
    local init_sid = (blk_sids[1] or end_sid)

    local pi_v = ng()
    local fn_body = string.format(
        "function(%s,%s,...)local %s={}local %s=%s or (GF and GF()) or _ENV or _G local %s=PK(...)local %s=%d for %s=1,%d do %s[%s-1]=%s[%s]end local %s,%s={},{}local function %s(u)if u[%d]then return u[%d][u[%d]]end return u[%d][%d]end local function %s(u,v)if u[%d]then u[%d][u[%d]]=v else u[%d][%d]=v end end local function %s(lim)for i=#%s,1,-1 do local r=%s[i]if r>=lim then local u=%s[r]if u then u[%d]=u[%d][r]u[%d]=false %s[r]=nil end %s[i]=%s[#%s]%s[#%s]=nil end end end local function %s(r)local u=%s[r]if not u then u={[%d]=nil,[%d]=true,[%d]=%s,[%d]=r}u[%d]=u %s[r]=u %s[#%s+1]=r end return u end local %s=%d while %s~=%d do %s end %s(0)end",
        iuvs_v, fenv_v,
        R_v,
        gv_v, fenv_v,
        vargs_v,
        top_v, proto.max_stack or 2,
        pi_v, proto.num_params or 0, R_v, pi_v, vargs_v, pi_v,
        ouvs_v, olist_v,
        get_uv_v, c_open, c_stk, c_reg, c_link, c_val,
        set_uv_v, c_open, c_stk, c_reg, c_link, c_val,
        close_uv_v, olist_v, olist_v, ouvs_v, c_val, c_stk, c_open, ouvs_v, olist_v, olist_v, olist_v, olist_v, olist_v,
        open_uv_v, ouvs_v, c_val, c_open, c_stk, R_v, c_reg, c_link, ouvs_v, olist_v, olist_v,
        st_var, init_sid,
        st_var, end_sid,
        bst_code,
        close_uv_v
    )

    return fn_body
end

function StateMachine.emit(bundle, options)
    options = options or {}
    local prng = Seed.new(bundle.seed or 50505)
    local ng = make_name_gen(prng)
    local is_compact = (options.Compact == true)

    local protos_by_id = {}
    local proto_fn_names = {}
    for _, p in ipairs(bundle.protos) do
        protos_by_id[p.id] = p
        proto_fn_names[p.id] = ng()
    end

    -- Shuffle shared mutable cell slot indices (1..5) per build (Luraph v15.1 pattern)
    local cell_slots = { 1, 2, 3, 4, 5 }
    prng:shuffle(cell_slots)

    local vtab_v = ng()
    local mf_decl, encode_str_call = build_str_factory(prng, ng, vtab_v)

    local helpers = {
        protos_by_id = protos_by_id,
        cell_slots = cell_slots,
    }

    local decl_names = {}
    for _, p in ipairs(bundle.protos) do
        decl_names[#decl_names + 1] = proto_fn_names[p.id]
    end

    local fn_defs = {}
    for _, p in ipairs(bundle.protos) do
        fn_defs[#fn_defs + 1] = proto_fn_names[p.id] .. "=" .. emit_proto_fn(p, proto_fn_names, encode_str_call, helpers, prng, ng, options)
    end
    prng:shuffle(fn_defs)

    local pk_v, un_v, mf_v, tc_v, rg_v, sg_v, gf_v, sh_v = ng(), ng(), ng(), ng(), ng(), ng(), ng(), ng()
    local di_v = ng()
    local alias_map = {
        ["MF("] = mf_v .. "(",
        ["TC("] = tc_v .. "(",
        ["UN("] = un_v .. "(",
        ["PK("] = pk_v .. "(",
        ["RG("] = rg_v .. "(",
        ["SG["] = sg_v .. "[",
        ["GF "] = gf_v .. " ",
        ["GF("] = gf_v .. "(",
    }
    local rev_parts = {
        string.format("local %s,%s,%s,%s,%s=math.floor,table.concat,unpack or (table and table.unpack),rawget or function(t,k)return t[k]end,getfenv", mf_v, tc_v, un_v, rg_v, gf_v),
        string.format("local %s=string.char(35) local function %s(...)return{n=select(%s,...),...}end", sh_v, pk_v, sh_v),
        string.format("local %s=%s", sg_v, (options.HardcodeGlobals ~= false) and "{math=math,string=string,table=table,type=type,tostring=tostring,tonumber=tonumber,pairs=pairs,ipairs=ipairs,next=next,pcall=pcall,xpcall=xpcall,select=select,unpack=" .. un_v .. ",rawget=rawget,rawset=rawset,rawequal=rawequal,error=error,assert=assert}" or "{}"),
        string.format("local %s={} for %s=0,255 do %s[%s]=string.char(%s) end", vtab_v, di_v, vtab_v, di_v, di_v),
        mf_decl,
        "local " .. table.concat(decl_names, ","),
        table.concat(fn_defs, " "),
        string.format("return %s({},%s and %s(1),...)", proto_fn_names[bundle.root.id], gf_v, gf_v),
    }
    local assembled = table.concat(rev_parts, " ")
    for k, v in pairs(alias_map) do
        local pat = k:gsub("([%(%[%]])", "%%%1")
        assembled = assembled:gsub("%f[%w_]" .. pat, v)
    end

    local outer
    if options.RuntimeChecks or options.RobloxAntiTamper or options.SilentPoisoning then
        local poison_v = ng()
        local boot_wrapped = Runtime.wrap("local _az_ok=1", { "_az_ok" }, options, ng, nil, poison_v)
        local guard_root = string.format("if %s~=0 then return end ", poison_v)
        outer = "return(function(...) " .. boot_wrapped .. " " .. guard_root .. assembled .. " end)(...);"
    else
        outer = "return(function(...) " .. assembled .. " end)(...);"
    end
    outer = outer:gsub("[\r\n]+", " ")

    local header = build_safe_header(options.Header, is_compact)
    if is_compact then
        return (header .. " " .. outer):gsub("[\r\n]+", "")
    else
        return header .. "\n\n" .. outer
    end
end

return StateMachine
