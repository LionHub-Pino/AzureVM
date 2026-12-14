-- Clean-room AST -> IR Lowering for AzureVM
-- Consumes canonical M1 AST (PROJECT.md § Interface Contracts #1)
-- Emits IR compatible with M3 ProtoBundle (PROJECT.md § Interface Contracts #2)
-- Pure Lua 5.1 / LuaJIT compatible (zero bit/bit32, zero loadstring)

local IR = require("azurevm.compiler.ir")

local AstToIR = {}

local function scope_top_reg(cs)
    local n = #cs.scopes
    if n == 0 then
        return cs.proto.num_params
    end
    return cs.scopes[n].top_reg
end

local function new_cs(module, parent_cs, num_params, is_vararg)
    local proto = IR.new_proto(module, parent_cs and parent_cs.proto.id or nil, num_params, is_vararg)
    local entry = IR.new_block(proto, "entry")
    proto.entry_block = entry.id
    local cs = {
        module = module,
        proto = proto,
        parent = parent_cs,
        scopes = {},
        free_reg = num_params or 0,
        upval_map = {},
        loop_stack = {},
        pending_closes = {},
        cur_block = entry,
    }
    return cs
end

local function alloc_reg(cs)
    local r = cs.free_reg
    cs.free_reg = r + 1
    if cs.free_reg > cs.proto.max_stack then
        cs.proto.max_stack = cs.free_reg
    end
    return r
end

local function alloc_regs(cs, count)
    if count <= 0 then
        return cs.free_reg
    end
    local base = cs.free_reg
    cs.free_reg = base + count
    if cs.free_reg > cs.proto.max_stack then
        cs.proto.max_stack = cs.free_reg
    end
    return base
end

local function reset_temps(cs)
    cs.free_reg = scope_top_reg(cs)
end

local function push_scope(cs, explicit_base)
    local top = explicit_base or scope_top_reg(cs)
    if top > cs.proto.max_stack then
        cs.proto.max_stack = top
    end
    local scope = {
        base_reg = top,
        top_reg = top,
        locals = {},
        list = {},
        has_captured = false,
    }
    cs.scopes[#cs.scopes + 1] = scope
    cs.free_reg = top
    return scope
end

local function register_local(cs, name, reg, is_hidden)
    local scope = cs.scopes[#cs.scopes]
    local info = {
        name = name,
        reg = reg,
        is_captured = false,
    }
    scope.list[#scope.list + 1] = info
    if not is_hidden then
        scope.locals[name] = info
    end
    if reg + 1 > scope.top_reg then
        scope.top_reg = reg + 1
    end
    if scope.top_reg > cs.free_reg then
        cs.free_reg = scope.top_reg
    end
    if cs.free_reg > cs.proto.max_stack then
        cs.proto.max_stack = cs.free_reg
    end
    return info
end

local function pop_scope(cs)
    cs.scopes[#cs.scopes] = nil
    reset_temps(cs)
end

local function emit(cs, op, fields)
    return IR.emit(cs.proto, cs.cur_block, op, fields)
end

local function switch_block(cs, block)
    cs.cur_block = block
end

local function emit_pending_close(cs, scopes_list)
    if #scopes_list == 0 then
        return
    end
    local copy = {}
    for i = 1, #scopes_list do
        copy[i] = scopes_list[i]
    end
    local insn = emit(cs, "CLOSE", { a = 0 })
    cs.pending_closes[#cs.pending_closes + 1] = {
        insn = insn,
        scopes = copy,
        block = cs.cur_block,
    }
end

local function resolve_var(cs, name)
    for i = #cs.scopes, 1, -1 do
        local scope = cs.scopes[i]
        local info = scope.locals[name]
        if info then
            return { kind = "local", reg = info.reg, info = info, scope = scope }
        end
    end
    if cs.upval_map[name] ~= nil then
        return { kind = "upval", idx = cs.upval_map[name] }
    end
    if cs.parent then
        local p = resolve_var(cs.parent, name)
        if p.kind == "local" then
            p.info.is_captured = true
            p.scope.has_captured = true
            cs.parent.proto.has_captured_locals = true
            cs.proto.upvals[#cs.proto.upvals + 1] = {
                in_stack = true,
                idx = p.reg,
                name = name,
            }
            local uv_idx = #cs.proto.upvals - 1
            cs.upval_map[name] = uv_idx
            return { kind = "upval", idx = uv_idx }
        elseif p.kind == "upval" then
            cs.proto.upvals[#cs.proto.upvals + 1] = {
                in_stack = false,
                idx = p.idx,
                name = name,
            }
            local uv_idx = #cs.proto.upvals - 1
            cs.upval_map[name] = uv_idx
            return { kind = "upval", idx = uv_idx }
        end
    end
    return { kind = "global", name = name }
end

local function is_multiret(expr)
    if not expr then
        return false
    end
    local t = expr.type
    return t == "Call" or t == "MethodCall" or t == "Vararg"
end

local function expr_const_args(expr)
    local t = expr.type
    if t == "Nil" then
        return "nil", nil, nil
    elseif t == "Bool" then
        return "bool", expr.val, nil
    elseif t == "Number" then
        local v = expr.val
        local nz = (expr.is_neg_zero == true) or (v == 0 and (1 / v) == -math.huge)
        return "num", v, nz
    elseif t == "String" then
        return "str", expr.val, nil
    end
    return nil
end

local function add_expr_constant(proto, expr)
    local kind, val, nz = expr_const_args(expr)
    return IR.add_constant(proto, kind, val, nz)
end

local function expr_has_calls_or_funcs(expr)
    if not expr or type(expr) ~= "table" then
        return false
    end
    local t = expr.type
    if t == "Call" or t == "MethodCall" or t == "Function" then
        return true
    elseif t == "Paren" then
        return expr_has_calls_or_funcs(expr.expr)
    elseif t == "UnOp" then
        return expr_has_calls_or_funcs(expr.operand)
    elseif t == "BinOp" then
        return expr_has_calls_or_funcs(expr.left) or expr_has_calls_or_funcs(expr.right)
    elseif t == "Index" then
        return expr_has_calls_or_funcs(expr.obj) or expr_has_calls_or_funcs(expr.key)
    elseif t == "Field" then
        return expr_has_calls_or_funcs(expr.obj)
    elseif t == "Table" then
        for i = 1, #expr.fields do
            local f = expr.fields[i]
            if expr_has_calls_or_funcs(f.key) or expr_has_calls_or_funcs(f.val) then
                return true
            end
        end
    end
    return false
end

local lower_expr
local compile_cond
local lower_stmt
local lower_block
local lower_function_body

local function compile_rk(cs, expr)
    local kind = expr_const_args(expr)
    if kind ~= nil then
        local k_idx = add_expr_constant(cs.proto, expr)
        if k_idx <= 255 then
            return { is_const = true, idx = k_idx }
        end
        local r = alloc_reg(cs)
        emit(cs, "LOADK", { a = r, bx = k_idx })
        return { is_const = false, idx = r, is_temp = true }
    end
    if expr.type == "Name" then
        local res = resolve_var(cs, expr.name)
        if res.kind == "local" then
            return { is_const = false, idx = res.reg, is_temp = false }
        end
    end
    local r = alloc_reg(cs)
    lower_expr(cs, expr, r, 1)
    return { is_const = false, idx = r, is_temp = true }
end

local function compile_const_rk(cs, kind, val, nz)
    local k_idx = IR.add_constant(cs.proto, kind, val, nz)
    if k_idx <= 255 then
        return { is_const = true, idx = k_idx }
    end
    local r = alloc_reg(cs)
    emit(cs, "LOADK", { a = r, bx = k_idx })
    return { is_const = false, idx = r, is_temp = true }
end

local function compile_to_reg_readonly(cs, expr)
    if expr.type == "Name" then
        local res = resolve_var(cs, expr.name)
        if res.kind == "local" then
            return res.reg
        end
    end
    local r = alloc_reg(cs)
    lower_expr(cs, expr, r, 1)
    return r
end

local function emit_load_nil_range(cs, from_reg, to_reg)
    if to_reg >= from_reg then
        emit(cs, "LOADNIL", { a = from_reg, b = to_reg })
    end
end

-- Evaluate an expression list into contiguous registers base .. base + n_want - 1
-- (or open-ended when n_want == -1).
local function eval_expr_list(cs, exprs, base, n_want)
    local ne = #exprs
    if n_want == -1 then
        if ne == 0 then
            return
        end
        for i = 1, ne - 1 do
            if cs.free_reg < base + i then
                cs.free_reg = base + i
                if cs.free_reg > cs.proto.max_stack then
                    cs.proto.max_stack = cs.free_reg
                end
            end
            lower_expr(cs, exprs[i], base + i - 1, 1)
        end
        if cs.free_reg < base + ne then
            cs.free_reg = base + ne
            if cs.free_reg > cs.proto.max_stack then
                cs.proto.max_stack = cs.free_reg
            end
        end
        if is_multiret(exprs[ne]) then
            lower_expr(cs, exprs[ne], base + ne - 1, -1)
        else
            lower_expr(cs, exprs[ne], base + ne - 1, 1)
        end
        return
    end

    if n_want == 0 then
        for i = 1, ne do
            local tmp = alloc_reg(cs)
            lower_expr(cs, exprs[i], tmp, 0)
        end
        return
    end

    if ne == 0 then
        emit_load_nil_range(cs, base, base + n_want - 1)
        return
    end

    if ne < n_want then
        if is_multiret(exprs[ne]) then
            for i = 1, ne - 1 do
                lower_expr(cs, exprs[i], base + i - 1, 1)
            end
            lower_expr(cs, exprs[ne], base + ne - 1, n_want - ne + 1)
        else
            for i = 1, ne do
                lower_expr(cs, exprs[i], base + i - 1, 1)
            end
            emit_load_nil_range(cs, base + ne, base + n_want - 1)
        end
    else
        for i = 1, n_want do
            lower_expr(cs, exprs[i], base + i - 1, 1)
        end
        for i = n_want + 1, ne do
            local tmp = alloc_reg(cs)
            lower_expr(cs, exprs[i], tmp, 0)
        end
    end
end

local REL_OP_MAP = {
    ["=="] = { op = "EQ", neg = 0, swap = false },
    ["~="] = { op = "EQ", neg = 1, swap = false },
    ["<"]  = { op = "LT", neg = 0, swap = false },
    ["<="] = { op = "LE", neg = 0, swap = false },
    [">"]  = { op = "LT", neg = 0, swap = true },
    [">="] = { op = "LE", neg = 0, swap = true },
}

local ARITH_OP_MAP = {
    ["+"] = "ADD",
    ["-"] = "SUB",
    ["*"] = "MUL",
    ["/"] = "DIV",
    ["%"] = "MOD",
    ["^"] = "POW",
}

compile_cond = function(cs, expr, true_block, false_block)
    local t = expr.type
    if t == "Paren" then
        compile_cond(cs, expr.expr, true_block, false_block)
        return
    elseif t == "UnOp" and expr.op == "not" then
        compile_cond(cs, expr.operand, false_block, true_block)
        return
    elseif t == "BinOp" then
        if expr.op == "and" then
            local rhs_block = IR.new_block(cs.proto, "and_rhs")
            compile_cond(cs, expr.left, rhs_block, false_block)
            switch_block(cs, rhs_block)
            compile_cond(cs, expr.right, true_block, false_block)
            return
        elseif expr.op == "or" then
            local rhs_block = IR.new_block(cs.proto, "or_rhs")
            compile_cond(cs, expr.left, true_block, rhs_block)
            switch_block(cs, rhs_block)
            compile_cond(cs, expr.right, true_block, false_block)
            return
        elseif REL_OP_MAP[expr.op] then
            local spec = REL_OP_MAP[expr.op]
            local saved_free = cs.free_reg
            -- Evaluate left-to-right regardless of operand swap
            local lhs_rk = compile_rk(cs, expr.left)
            local rhs_rk = compile_rk(cs, expr.right)
            if spec.swap then
                lhs_rk, rhs_rk = rhs_rk, lhs_rk
            end
            emit(cs, spec.op, {
                a = spec.neg,
                b = lhs_rk.idx,
                c = rhs_rk.idx,
                kb = lhs_rk.is_const or nil,
                kc = rhs_rk.is_const or nil,
            })
            emit(cs, "JMP", { target_block = false_block })
            cs.cur_block.fallthrough = true_block.id
            cs.free_reg = saved_free
            return
        end
    end

    local saved_free = cs.free_reg
    local r_cond = compile_to_reg_readonly(cs, expr)
    emit(cs, "TEST", { a = r_cond, c = 0 })
    emit(cs, "JMP", { target_block = false_block })
    cs.cur_block.fallthrough = true_block.id
    cs.free_reg = saved_free
end

local function flatten_concat(expr, out)
    if expr.type == "BinOp" and expr.op == ".." then
        flatten_concat(expr.left, out)
        if expr.right.type == "BinOp" and expr.right.op == ".." then
            flatten_concat(expr.right, out)
        else
            out[#out + 1] = expr.right
        end
    else
        out[#out + 1] = expr
    end
end

local function lower_call_args(cs, call_base, arg_start, args, is_tailcall, expected_n)
    local na = #args
    if na == 0 then
        local b = (arg_start - call_base)
        if is_tailcall then
            emit_pending_close(cs, cs.scopes)
            emit(cs, "TAILCALL", { a = call_base, b = b, c = 0 })
        else
            local c = (expected_n == -1) and 0 or (expected_n + 1)
            emit(cs, "CALL", { a = call_base, b = b, c = c })
        end
        return
    end

    local last_multi = is_multiret(args[na])
    for i = 1, na - 1 do
        local r_arg = arg_start + i - 1
        if r_arg + 1 > cs.free_reg then
            cs.free_reg = r_arg + 1
            if cs.free_reg > cs.proto.max_stack then
                cs.proto.max_stack = cs.free_reg
            end
        end
        lower_expr(cs, args[i], r_arg, 1)
    end

    local r_last = arg_start + na - 1
    if r_last + 1 > cs.free_reg then
        cs.free_reg = r_last + 1
        if cs.free_reg > cs.proto.max_stack then
            cs.proto.max_stack = cs.free_reg
        end
    end

    if last_multi then
        lower_expr(cs, args[na], r_last, -1)
        if is_tailcall then
            emit_pending_close(cs, cs.scopes)
            emit(cs, "TAILCALL", { a = call_base, b = 0, c = 0 })
        else
            local c = (expected_n == -1) and 0 or (expected_n + 1)
            emit(cs, "CALL", { a = call_base, b = 0, c = c })
        end
    else
        lower_expr(cs, args[na], r_last, 1)
        local b = (arg_start - call_base) + na
        if is_tailcall then
            emit_pending_close(cs, cs.scopes)
            emit(cs, "TAILCALL", { a = call_base, b = b, c = 0 })
        else
            local c = (expected_n == -1) and 0 or (expected_n + 1)
            emit(cs, "CALL", { a = call_base, b = b, c = c })
        end
    end
end

lower_expr = function(cs, expr, dest_reg, expected_n)
    if expected_n == nil then
        expected_n = 1
    end
    local t = expr.type

    if t == "Paren" then
        local inner_exp = (expected_n == -1) and 1 or expected_n
        lower_expr(cs, expr.expr, dest_reg, inner_exp)
        return
    end

    if expected_n == 0 then
        -- Only evaluate for side effects if not pure literal/name
        if t == "Nil" or t == "Bool" or t == "Number" or t == "String" or t == "Name" or t == "Vararg" then
            return
        end
    end

    if t == "Nil" then
        emit(cs, "LOADNIL", { a = dest_reg, b = dest_reg })
    elseif t == "Bool" then
        emit(cs, "LOADBOOL", { a = dest_reg, b = expr.val and 1 or 0, c = 0 })
    elseif t == "Number" or t == "String" then
        local k_idx = add_expr_constant(cs.proto, expr)
        emit(cs, "LOADK", { a = dest_reg, bx = k_idx })
    elseif t == "Vararg" then
        local b = (expected_n == -1) and 0 or (expected_n + 1)
        emit(cs, "VARARG", { a = dest_reg, b = b })
    elseif t == "Name" then
        local res = resolve_var(cs, expr.name)
        if res.kind == "local" then
            if res.reg ~= dest_reg then
                emit(cs, "MOVE", { a = dest_reg, b = res.reg })
            end
        elseif res.kind == "upval" then
            emit(cs, "GETUPVAL", { a = dest_reg, b = res.idx })
        elseif expr.name == "HYDRO_LINE" or expr.name == "LPH_LINE" then
            local k_idx = IR.add_constant(cs.proto, "num", expr.line or 1)
            emit(cs, "LOADK", { a = dest_reg, bx = k_idx })
        else
            local k_idx = IR.add_constant(cs.proto, "str", res.name)
            emit(cs, "GETGLOBAL", { a = dest_reg, bx = k_idx })
        end
    elseif t == "Field" then
        local saved_free = cs.free_reg
        local r_obj = compile_to_reg_readonly(cs, expr.obj)
        local key_rk = compile_const_rk(cs, "str", expr.field)
        emit(cs, "GETTABLE", {
            a = dest_reg,
            b = r_obj,
            c = key_rk.idx,
            kc = key_rk.is_const or nil,
        })
        cs.free_reg = saved_free
    elseif t == "Index" then
        local saved_free = cs.free_reg
        local r_obj = compile_to_reg_readonly(cs, expr.obj)
        local key_rk = compile_rk(cs, expr.key)
        emit(cs, "GETTABLE", {
            a = dest_reg,
            b = r_obj,
            c = key_rk.idx,
            kc = key_rk.is_const or nil,
        })
        cs.free_reg = saved_free
    elseif t == "Call" then
        if expr.func.type == "Name" then
            local mname = expr.func.name
            local mres = resolve_var(cs, mname)
            if mres.kind == "global" then
                if mname == "HYDRO_ENCSTR" or mname == "LPH_ENCSTR" then
                    local arg = expr.args and expr.args[1]
                    if arg and arg.type == "String" then
                        if arg.val == "" then error("HYDRO_ENCSTR: empty string is not allowed", 0) end
                        local k_idx = add_expr_constant(cs.proto, arg)
                        emit(cs, "LOADK", { a = dest_reg, bx = k_idx, _force_split = true })
                        return
                    end
                elseif mname == "HYDRO_NUMENC" or mname == "LPH_NUMENC" then
                    local arg = expr.args and expr.args[1]
                    if arg and arg.type == "Number" then
                        if arg.val ~= arg.val or arg.val == math.huge or arg.val == -math.huge then
                            error("HYDRO_NUMENC: NaN or Infinity is not allowed", 0)
                        end
                        local k_idx = add_expr_constant(cs.proto, arg)
                        emit(cs, "LOADK", { a = dest_reg, bx = k_idx })
                        return
                    end
                elseif mname == "HYDRO_OPAQUE" or mname == "LPH_OPAQUE" or mname == "HYDRO_NO_VIRTUALIZE" or mname == "LPH_NO_VIRTUALIZE" then
                    if expr.args and expr.args[1] then
                        lower_expr(cs, expr.args[1], dest_reg, expected_n)
                        return
                    end
                elseif mname == "HYDRO_ENCFUNC" or mname == "LPH_ENCFUNC" then
                    local fn_arg = expr.args and expr.args[1]
                    local key_arg = expr.args and expr.args[2]
                    if fn_arg and fn_arg.type == "Function" and key_arg and (key_arg.type == "String" or key_arg.type == "Number") then
                        local child_proto = lower_function_body(cs.module, cs, fn_arg.params, fn_arg.is_vararg, fn_arg.body)
                        local ks = tostring(key_arg.val)
                        local kh = 5381
                        for ki = 1, #ks do
                            kh = (kh * 33 + ks:byte(ki)) % 4294967296
                        end
                        child_proto.enc_key_hash = kh
                        local child_idx = IR.add_child(cs.proto, child_proto.id)
                        local saved_free = cs.free_reg
                        local r_key = alloc_reg(cs)
                        lower_expr(cs, key_arg, r_key, 1)
                        emit(cs, "CLOSURE", { a = dest_reg, bx = child_idx, c = r_key, kb = true })
                        cs.free_reg = saved_free
                        return
                    elseif fn_arg then
                        lower_expr(cs, fn_arg, dest_reg, expected_n)
                        return
                    end
                end
            end
        end
        local saved_free = cs.free_reg
        local call_base = dest_reg
        local need_move = false
        if (expected_n == 1 or expected_n == 0) and dest_reg < cs.free_reg - 1 then
            call_base = alloc_reg(cs)
            need_move = (expected_n == 1)
        else
            if call_base + 1 > cs.free_reg then
                cs.free_reg = call_base + 1
                if cs.free_reg > cs.proto.max_stack then
                    cs.proto.max_stack = cs.free_reg
                end
            end
        end
        lower_expr(cs, expr.func, call_base, 1)
        lower_call_args(cs, call_base, call_base + 1, expr.args, false, expected_n)
        if need_move then
            emit(cs, "MOVE", { a = dest_reg, b = call_base })
        end
        cs.free_reg = saved_free
    elseif t == "MethodCall" then
        local saved_free = cs.free_reg
        local call_base = dest_reg
        local need_move = false
        if (expected_n == 1 or expected_n == 0) and dest_reg < cs.free_reg - 1 then
            call_base = alloc_reg(cs)
            need_move = (expected_n == 1)
        else
            if call_base + 2 > cs.free_reg then
                cs.free_reg = call_base + 2
                if cs.free_reg > cs.proto.max_stack then
                    cs.proto.max_stack = cs.free_reg
                end
            end
        end
        -- Note: compile obj first; if obj is a live local below call_base, SELF reads it directly!
        local r_obj
        if expr.obj.type == "Name" then
            local res = resolve_var(cs, expr.obj.name)
            if res.kind == "local" then
                r_obj = res.reg
            end
        end
        if r_obj == nil then
            r_obj = call_base
            lower_expr(cs, expr.obj, r_obj, 1)
        end
        if call_base + 2 > cs.free_reg then
            cs.free_reg = call_base + 2
            if cs.free_reg > cs.proto.max_stack then
                cs.proto.max_stack = cs.free_reg
            end
        end
        local meth_rk = compile_const_rk(cs, "str", expr.method)
        emit(cs, "SELF", {
            a = call_base,
            b = r_obj,
            c = meth_rk.idx,
            kc = meth_rk.is_const or nil,
        })
        lower_call_args(cs, call_base, call_base + 2, expr.args, false, expected_n)
        if need_move then
            emit(cs, "MOVE", { a = dest_reg, b = call_base })
        end
        cs.free_reg = saved_free
    elseif t == "Table" then
        local saved_free = cs.free_reg
        local list_count, hash_count = 0, 0
        for i = 1, #expr.fields do
            if expr.fields[i].kind == "list" then
                list_count = list_count + 1
            else
                hash_count = hash_count + 1
            end
        end
        emit(cs, "NEWTABLE", { a = dest_reg, b = list_count, c = hash_count })
        local pending_list = 0
        local batch = 1
        local LFIELDS_PER_FLUSH = 50
        local fields = expr.fields
        local nf = #fields
        for i = 1, nf do
            local f = fields[i]
            if f.kind == "list" then
                if pending_list == LFIELDS_PER_FLUSH then
                    emit(cs, "SETLIST", { a = dest_reg, b = pending_list, c = batch })
                    batch = batch + 1
                    pending_list = 0
                end
                if i == nf and is_multiret(f.val) then
                    local slot = dest_reg + pending_list + 1
                    cs.free_reg = slot + 1
                    if cs.free_reg > cs.proto.max_stack then
                        cs.proto.max_stack = cs.free_reg
                    end
                    lower_expr(cs, f.val, slot, -1)
                    emit(cs, "SETLIST", { a = dest_reg, b = 0, c = batch })
                    pending_list = 0
                    cs.free_reg = dest_reg + 1
                else
                    pending_list = pending_list + 1
                    local slot = dest_reg + pending_list
                    cs.free_reg = slot + 1
                    if cs.free_reg > cs.proto.max_stack then
                        cs.proto.max_stack = cs.free_reg
                    end
                    lower_expr(cs, f.val, slot, 1)
                    cs.free_reg = slot + 1
                end
            else
                -- Keep dest_reg + 1 .. dest_reg + pending_list protected
                cs.free_reg = dest_reg + 1 + pending_list
                if cs.free_reg > cs.proto.max_stack then
                    cs.proto.max_stack = cs.free_reg
                end
                local key_rk
                if f.kind == "rec" then
                    if type(f.key) == "string" then
                        key_rk = compile_const_rk(cs, "str", f.key)
                    elseif f.key.type == "String" then
                        key_rk = compile_const_rk(cs, "str", f.key.val)
                    elseif f.key.type == "Name" then
                        key_rk = compile_const_rk(cs, "str", f.key.name)
                    else
                        key_rk = compile_rk(cs, f.key)
                    end
                else
                    key_rk = compile_rk(cs, f.key)
                end
                local val_rk = compile_rk(cs, f.val)
                emit(cs, "SETTABLE", {
                    a = dest_reg,
                    b = key_rk.idx,
                    c = val_rk.idx,
                    kb = key_rk.is_const or nil,
                    kc = val_rk.is_const or nil,
                })
                cs.free_reg = dest_reg + 1 + pending_list
            end
        end
        if pending_list > 0 then
            emit(cs, "SETLIST", { a = dest_reg, b = pending_list, c = batch })
        end
        cs.free_reg = saved_free
    elseif t == "Function" then
        local child_proto = lower_function_body(cs.module, cs, expr.params, expr.is_vararg, expr.body)
        local child_idx = IR.add_child(cs.proto, child_proto.id)
        emit(cs, "CLOSURE", { a = dest_reg, bx = child_idx })
    elseif t == "UnOp" then
        local saved_free = cs.free_reg
        local r_op = compile_to_reg_readonly(cs, expr.operand)
        if expr.op == "-" then
            emit(cs, "UNM", { a = dest_reg, b = r_op })
        elseif expr.op == "not" then
            emit(cs, "NOT", { a = dest_reg, b = r_op })
        elseif expr.op == "#" then
            emit(cs, "LEN", { a = dest_reg, b = r_op })
        else
            error("AstToIR: unknown UnOp " .. tostring(expr.op))
        end
        cs.free_reg = saved_free
    elseif t == "BinOp" then
        local op = expr.op
        if ARITH_OP_MAP[op] then
            local saved_free = cs.free_reg
            local lhs_rk = compile_rk(cs, expr.left)
            local rhs_rk = compile_rk(cs, expr.right)
            emit(cs, ARITH_OP_MAP[op], {
                a = dest_reg,
                b = lhs_rk.idx,
                c = rhs_rk.idx,
                kb = lhs_rk.is_const or nil,
                kc = rhs_rk.is_const or nil,
            })
            cs.free_reg = saved_free
        elseif op == ".." then
            local saved_free = cs.free_reg
            local parts = {}
            flatten_concat(expr, parts)
            local base = alloc_regs(cs, #parts)
            for i = 1, #parts do
                lower_expr(cs, parts[i], base + i - 1, 1)
            end
            emit(cs, "CONCAT", { a = dest_reg, b = base, c = base + #parts - 1 })
            cs.free_reg = saved_free
        elseif op == "and" or op == "or" then
            local saved_free = cs.free_reg
            local r_left = alloc_reg(cs)
            lower_expr(cs, expr.left, r_left, 1)
            local rhs_block = IR.new_block(cs.proto, "short_rhs")
            local join_block = IR.new_block(cs.proto, "short_join")
            emit(cs, "TESTSET", {
                a = dest_reg,
                b = r_left,
                c = (op == "or") and 1 or 0,
            })
            emit(cs, "JMP", { target_block = join_block.id })
            cs.cur_block.fallthrough = rhs_block.id
            switch_block(cs, rhs_block)
            cs.free_reg = saved_free
            lower_expr(cs, expr.right, dest_reg, 1)
            emit(cs, "JMP", { target_block = join_block.id })
            switch_block(cs, join_block)
            cs.free_reg = saved_free
        elseif REL_OP_MAP[op] then
            local saved_free = cs.free_reg
            local b_true = IR.new_block(cs.proto, "rel_true")
            local b_false = IR.new_block(cs.proto, "rel_false")
            local b_join = IR.new_block(cs.proto, "rel_join")
            compile_cond(cs, expr, b_true, b_false)
            switch_block(cs, b_true)
            emit(cs, "LOADBOOL", { a = dest_reg, b = 1, c = 0 })
            emit(cs, "JMP", { target_block = b_join.id })
            switch_block(cs, b_false)
            emit(cs, "LOADBOOL", { a = dest_reg, b = 0, c = 0 })
            emit(cs, "JMP", { target_block = b_join.id })
            switch_block(cs, b_join)
            cs.free_reg = saved_free
        else
            error("AstToIR: unknown BinOp " .. tostring(op))
        end
    else
        error("AstToIR: unknown Expr type " .. tostring(t))
    end

    -- Pad extra expected returns for single-value expressions
    if expected_n > 1 and t ~= "Call" and t ~= "MethodCall" and t ~= "Vararg" then
        emit_load_nil_range(cs, dest_reg + 1, dest_reg + expected_n - 1)
    end
end

local function lower_block_statements(cs, block)
    local stats = block.stats or {}
    for i = 1, #stats do
        if cs.cur_block.terminated then
            break
        end
        lower_stmt(cs, stats[i])
        reset_temps(cs)
    end
    if not cs.cur_block.terminated and block.laststat then
        lower_stmt(cs, block.laststat)
        reset_temps(cs)
    end
end

lower_block = function(cs, block, no_scope)
    if no_scope then
        lower_block_statements(cs, block)
        return
    end
    local scope = push_scope(cs)
    lower_block_statements(cs, block)
    if not cs.cur_block.terminated then
        emit_pending_close(cs, { scope })
    end
    pop_scope(cs)
end

local function store_to_resolved(cs, target, src_reg)
    if target.kind == "var" then
        local res = target.res
        if res.kind == "local" then
            if res.reg ~= src_reg then
                emit(cs, "MOVE", { a = res.reg, b = src_reg })
            end
        elseif res.kind == "upval" then
            emit(cs, "SETUPVAL", { a = src_reg, b = res.idx })
        else
            local k_idx = IR.add_constant(cs.proto, "str", res.name)
            emit(cs, "SETGLOBAL", { a = src_reg, bx = k_idx })
        end
    elseif target.kind == "table" then
        emit(cs, "SETTABLE", {
            a = target.obj_reg,
            b = target.key_rk.idx,
            c = src_reg,
            kb = target.key_rk.is_const or nil,
            kc = false,
        })
    end
end

lower_stmt = function(cs, stmt)
    local t = stmt.type
    if t == "Local" then
        local names = stmt.names
        local exprs = stmt.exprs or {}
        local n = #names
        local base = scope_top_reg(cs)
        alloc_regs(cs, n)
        eval_expr_list(cs, exprs, base, n)
        for i = 1, n do
            register_local(cs, names[i], base + i - 1, false)
        end
    elseif t == "Assign" then
        local vars = stmt.vars
        local exprs = stmt.exprs or {}
        local nv = #vars
        local single_pure = (nv == 1 and #exprs == 1 and not expr_has_calls_or_funcs(exprs[1]))
        local targets = {}
        for i = 1, nv do
            local v = vars[i]
            if v.type == "Name" then
                targets[i] = { kind = "var", res = resolve_var(cs, v.name) }
            elseif v.type == "Field" then
                local r_obj
                if single_pure and v.obj.type == "Name" then
                    local res = resolve_var(cs, v.obj.name)
                    if res.kind == "local" then
                        r_obj = res.reg
                    end
                end
                if r_obj == nil then
                    r_obj = alloc_reg(cs)
                    lower_expr(cs, v.obj, r_obj, 1)
                end
                local key_rk = compile_const_rk(cs, "str", v.field)
                targets[i] = { kind = "table", obj_reg = r_obj, key_rk = key_rk }
            elseif v.type == "Index" then
                local r_obj
                if single_pure and v.obj.type == "Name" then
                    local res = resolve_var(cs, v.obj.name)
                    if res.kind == "local" then
                        r_obj = res.reg
                    end
                end
                if r_obj == nil then
                    r_obj = alloc_reg(cs)
                    lower_expr(cs, v.obj, r_obj, 1)
                end
                local key_rk
                if single_pure then
                    key_rk = compile_rk(cs, v.key)
                else
                    local kc = expr_const_args(v.key)
                    if kc ~= nil then
                        key_rk = compile_rk(cs, v.key)
                    else
                        local r_key = alloc_reg(cs)
                        lower_expr(cs, v.key, r_key, 1)
                        key_rk = { is_const = false, idx = r_key }
                    end
                end
                targets[i] = { kind = "table", obj_reg = r_obj, key_rk = key_rk }
            else
                error("AstToIR: invalid Assign target " .. tostring(v.type))
            end
        end

        local rhs_base = alloc_regs(cs, nv)
        eval_expr_list(cs, exprs, rhs_base, nv)
        for i = nv, 1, -1 do
            store_to_resolved(cs, targets[i], rhs_base + i - 1)
        end
    elseif t == "Do" then
        lower_block(cs, stmt.block, false)
    elseif t == "While" then
        local cond_block = IR.new_block(cs.proto, "while_cond")
        local body_block = IR.new_block(cs.proto, "while_body")
        local exit_block = IR.new_block(cs.proto, "while_exit")
        emit(cs, "JMP", { target_block = cond_block.id })
        switch_block(cs, cond_block)
        compile_cond(cs, stmt.cond, body_block, exit_block)
        cs.loop_stack[#cs.loop_stack + 1] = {
            break_block = exit_block.id,
            outer_scope_depth = #cs.scopes,
        }
        switch_block(cs, body_block)
        lower_block(cs, stmt.block, false)
        if not cs.cur_block.terminated then
            emit(cs, "JMP", { target_block = cond_block.id })
        end
        cs.loop_stack[#cs.loop_stack] = nil
        switch_block(cs, exit_block)
    elseif t == "Repeat" then
        local body_block = IR.new_block(cs.proto, "repeat_body")
        local cond_true_block = IR.new_block(cs.proto, "repeat_true")
        local cond_false_block = IR.new_block(cs.proto, "repeat_false")
        local exit_block = IR.new_block(cs.proto, "repeat_exit")
        emit(cs, "JMP", { target_block = body_block.id })
        switch_block(cs, body_block)
        cs.loop_stack[#cs.loop_stack + 1] = {
            break_block = exit_block.id,
            outer_scope_depth = #cs.scopes,
        }
        local repeat_scope = push_scope(cs)
        lower_block_statements(cs, stmt.block)
        if not cs.cur_block.terminated then
            -- Evaluate until condition INSIDE repeat_scope!
            compile_cond(cs, stmt.cond, cond_true_block, cond_false_block)
            switch_block(cs, cond_true_block)
            emit_pending_close(cs, { repeat_scope })
            emit(cs, "JMP", { target_block = exit_block.id })
            switch_block(cs, cond_false_block)
            emit_pending_close(cs, { repeat_scope })
            emit(cs, "JMP", { target_block = body_block.id })
        end
        pop_scope(cs)
        cs.loop_stack[#cs.loop_stack] = nil
        switch_block(cs, exit_block)
    elseif t == "If" then
        local clauses = stmt.clauses
        local exit_block = IR.new_block(cs.proto, "if_exit")
        for i = 1, #clauses do
            local cl = clauses[i]
            if cl.cond ~= nil then
                local then_block = IR.new_block(cs.proto, "if_then")
                local next_block = (i < #clauses) and IR.new_block(cs.proto, "if_next") or exit_block
                compile_cond(cs, cl.cond, then_block, next_block)
                switch_block(cs, then_block)
                lower_block(cs, cl.block, false)
                if not cs.cur_block.terminated then
                    emit(cs, "JMP", { target_block = exit_block.id })
                end
                if i < #clauses then
                    switch_block(cs, next_block)
                end
            else
                lower_block(cs, cl.block, false)
                if not cs.cur_block.terminated then
                    emit(cs, "JMP", { target_block = exit_block.id })
                end
            end
        end
        switch_block(cs, exit_block)
    elseif t == "ForNum" then
        local for_scope = push_scope(cs)
        local base = alloc_regs(cs, 3)
        register_local(cs, "(for_idx)", base, true)
        register_local(cs, "(for_limit)", base + 1, true)
        register_local(cs, "(for_step)", base + 2, true)

        lower_expr(cs, stmt.start, base, 1)
        lower_expr(cs, stmt.stop, base + 1, 1)
        if stmt.step then
            lower_expr(cs, stmt.step, base + 2, 1)
        else
            local k_one = IR.add_constant(cs.proto, "num", 1)
            emit(cs, "LOADK", { a = base + 2, bx = k_one })
        end

        local body_block = IR.new_block(cs.proto, "fornum_body")
        local cond_block = IR.new_block(cs.proto, "fornum_cond")
        local exit_block = IR.new_block(cs.proto, "fornum_exit")

        emit(cs, "FORPREP", { a = base, target_block = cond_block.id })

        cs.loop_stack[#cs.loop_stack + 1] = {
            break_block = exit_block.id,
            outer_scope_depth = #cs.scopes,
        }

        switch_block(cs, body_block)
        local var_scope = push_scope(cs)
        local r_var = alloc_reg(cs)
        register_local(cs, stmt.var, r_var, false)
        lower_block(cs, stmt.block, false)
        if not cs.cur_block.terminated then
            emit_pending_close(cs, { var_scope })
            emit(cs, "JMP", { target_block = cond_block.id })
        end
        pop_scope(cs)
        cs.loop_stack[#cs.loop_stack] = nil

        switch_block(cs, cond_block)
        emit(cs, "FORLOOP", { a = base, target_block = body_block.id })
        cond_block.fallthrough = exit_block.id

        pop_scope(cs)
        switch_block(cs, exit_block)
    elseif t == "ForIn" then
        local for_scope = push_scope(cs)
        local base = alloc_regs(cs, 3)
        register_local(cs, "(for_gen)", base, true)
        register_local(cs, "(for_state)", base + 1, true)
        register_local(cs, "(for_ctrl)", base + 2, true)

        eval_expr_list(cs, stmt.exprs, base, 3)

        local body_block = IR.new_block(cs.proto, "forin_body")
        local cond_block = IR.new_block(cs.proto, "forin_cond")
        local exit_block = IR.new_block(cs.proto, "forin_exit")

        emit(cs, "JMP", { target_block = cond_block.id })

        cs.loop_stack[#cs.loop_stack + 1] = {
            break_block = exit_block.id,
            outer_scope_depth = #cs.scopes,
        }

        switch_block(cs, body_block)
        local var_scope = push_scope(cs)
        local nvars = #stmt.vars
        local vbase = alloc_regs(cs, nvars)
        for i = 1, nvars do
            register_local(cs, stmt.vars[i], vbase + i - 1, false)
        end
        lower_block(cs, stmt.block, false)
        if not cs.cur_block.terminated then
            emit_pending_close(cs, { var_scope })
            emit(cs, "JMP", { target_block = cond_block.id })
        end
        pop_scope(cs)
        cs.loop_stack[#cs.loop_stack] = nil

        switch_block(cs, cond_block)
        emit(cs, "TFORLOOP", { a = base, c = nvars })
        emit(cs, "JMP", { target_block = body_block.id })
        cond_block.fallthrough = exit_block.id

        pop_scope(cs)
        switch_block(cs, exit_block)
    elseif t == "LocalFunc" then
        local r_fn = alloc_reg(cs)
        register_local(cs, stmt.name, r_fn, false)
        local child_proto = lower_function_body(cs.module, cs, stmt.params, stmt.is_vararg, stmt.body)
        local child_idx = IR.add_child(cs.proto, child_proto.id)
        emit(cs, "CLOSURE", { a = r_fn, bx = child_idx })
    elseif t == "FuncDecl" then
        local params = {}
        if stmt.is_method then
            params[1] = "self"
            for i = 1, #stmt.params do
                params[i + 1] = stmt.params[i]
            end
        else
            for i = 1, #stmt.params do
                params[i] = stmt.params[i]
            end
        end
        local child_proto = lower_function_body(cs.module, cs, params, stmt.is_vararg, stmt.body)
        local child_idx = IR.add_child(cs.proto, child_proto.id)
        local name_node = stmt.name
        if name_node.type == "Name" then
            local target = { kind = "var", res = resolve_var(cs, name_node.name) }
            local r_fn = alloc_reg(cs)
            emit(cs, "CLOSURE", { a = r_fn, bx = child_idx })
            store_to_resolved(cs, target, r_fn)
        elseif name_node.type == "Field" then
            local r_obj = alloc_reg(cs)
            lower_expr(cs, name_node.obj, r_obj, 1)
            local key_rk = compile_const_rk(cs, "str", name_node.field)
            local r_fn = alloc_reg(cs)
            emit(cs, "CLOSURE", { a = r_fn, bx = child_idx })
            emit(cs, "SETTABLE", {
                a = r_obj,
                b = key_rk.idx,
                c = r_fn,
                kb = key_rk.is_const or nil,
                kc = false,
            })
        elseif name_node.type == "Index" then
            local r_obj = alloc_reg(cs)
            lower_expr(cs, name_node.obj, r_obj, 1)
            local key_rk = compile_rk(cs, name_node.key)
            local r_fn = alloc_reg(cs)
            emit(cs, "CLOSURE", { a = r_fn, bx = child_idx })
            emit(cs, "SETTABLE", {
                a = r_obj,
                b = key_rk.idx,
                c = r_fn,
                kb = key_rk.is_const or nil,
                kc = false,
            })
        else
            error("AstToIR: invalid FuncDecl name type " .. tostring(name_node.type))
        end
    elseif t == "CallStmt" then
        local r = alloc_reg(cs)
        lower_expr(cs, stmt.call, r, 0)
    elseif t == "Return" then
        local exprs = stmt.exprs or {}
        local ne = #exprs
        if ne == 0 then
            emit_pending_close(cs, cs.scopes)
            emit(cs, "RETURN", { a = 0, b = 1 })
        elseif ne == 1 and (exprs[1].type == "Call" or exprs[1].type == "MethodCall") then
            local call_expr = exprs[1]
            local call_base = cs.free_reg
            if call_expr.type == "Call" then
                if call_base + 1 > cs.free_reg then
                    cs.free_reg = call_base + 1
                    if cs.free_reg > cs.proto.max_stack then
                        cs.proto.max_stack = cs.free_reg
                    end
                end
                lower_expr(cs, call_expr.func, call_base, 1)
                lower_call_args(cs, call_base, call_base + 1, call_expr.args, true, 0)
            else
                local r_obj
                if call_expr.obj.type == "Name" then
                    local res = resolve_var(cs, call_expr.obj.name)
                    if res.kind == "local" then
                        r_obj = res.reg
                    end
                end
                if r_obj == nil then
                    r_obj = call_base
                    lower_expr(cs, call_expr.obj, r_obj, 1)
                end
                if call_base + 2 > cs.free_reg then
                    cs.free_reg = call_base + 2
                    if cs.free_reg > cs.proto.max_stack then
                        cs.proto.max_stack = cs.free_reg
                    end
                end
                local meth_rk = compile_const_rk(cs, "str", call_expr.method)
                emit(cs, "SELF", {
                    a = call_base,
                    b = r_obj,
                    c = meth_rk.idx,
                    kc = meth_rk.is_const or nil,
                })
                lower_call_args(cs, call_base, call_base + 2, call_expr.args, true, 0)
            end
        else
            local base = cs.free_reg
            if is_multiret(exprs[ne]) then
                eval_expr_list(cs, exprs, base, -1)
                emit_pending_close(cs, cs.scopes)
                emit(cs, "RETURN", { a = base, b = 0 })
            else
                alloc_regs(cs, ne)
                eval_expr_list(cs, exprs, base, ne)
                emit_pending_close(cs, cs.scopes)
                emit(cs, "RETURN", { a = base, b = ne + 1 })
            end
        end
    elseif t == "Break" then
        if #cs.loop_stack == 0 then
            error("AstToIR: 'break' outside loop")
        end
        local loop = cs.loop_stack[#cs.loop_stack]
        local close_scopes = {}
        for i = loop.outer_scope_depth + 1, #cs.scopes do
            close_scopes[#close_scopes + 1] = cs.scopes[i]
        end
        emit_pending_close(cs, close_scopes)
        emit(cs, "JMP", { target_block = loop.break_block })
    else
        error("AstToIR: unknown Stmt type " .. tostring(t))
    end
end

local function finalize_closes(cs)
    local remove_set = {}
    for i = 1, #cs.pending_closes do
        local rec = cs.pending_closes[i]
        local min_reg = nil
        for s_i = 1, #rec.scopes do
            local sc = rec.scopes[s_i]
            if sc.has_captured then
                if min_reg == nil or sc.base_reg < min_reg then
                    min_reg = sc.base_reg
                end
            end
        end
        if min_reg ~= nil then
            rec.insn.a = min_reg
        else
            remove_set[rec.insn] = true
        end
    end

    for b_i = 1, #cs.proto.block_order do
        local b = cs.proto.blocks[cs.proto.block_order[b_i]]
        if b and #b.insns > 0 then
            local kept = {}
            for j = 1, #b.insns do
                local insn = b.insns[j]
                if not remove_set[insn] then
                    kept[#kept + 1] = insn
                end
            end
            b.insns = kept
        end
    end
end

lower_function_body = function(module, parent_cs, params, is_vararg, body_block)
    local p_list = params or {}
    local cs = new_cs(module, parent_cs, #p_list, is_vararg)
    local root_scope = push_scope(cs, 0)
    for i = 1, #p_list do
        register_local(cs, p_list[i], i - 1, false)
    end
    lower_block_statements(cs, body_block)
    if not cs.cur_block.terminated then
        emit_pending_close(cs, { root_scope })
        emit(cs, "RETURN", { a = 0, b = 1 })
    end
    pop_scope(cs)
    finalize_closes(cs)
    IR.linearize(cs.proto)
    return cs.proto
end

function AstToIR.compile(ast, seed)
    if type(ast) ~= "table" or ast.type ~= "Chunk" or type(ast.body) ~= "table" then
        error("AstToIR.compile: expected canonical Chunk AST")
    end
    local module = IR.new_module(seed)
    lower_function_body(module, nil, {}, true, ast.body)
    return module
end

return AstToIR
