-- Canonical AST node constructors for AzureVM Frontend
-- Matches PROJECT.md § Interface Contracts #1 (Pure Lua 5.1 / LuaJIT)

local AST = {}

AST.Types = {
    -- Root & Blocks
    Chunk      = "Chunk",
    Block      = "Block",
    -- Statements (13)
    Assign     = "Assign",
    Local      = "Local",
    Do         = "Do",
    While      = "While",
    Repeat     = "Repeat",
    If         = "If",
    ForNum     = "ForNum",
    ForIn      = "ForIn",
    FuncDecl   = "FuncDecl",
    LocalFunc  = "LocalFunc",
    CallStmt   = "CallStmt",
    Return     = "Return",
    Break      = "Break",
    -- Expressions (15)
    Nil        = "Nil",
    Bool       = "Bool",
    Number     = "Number",
    String     = "String",
    Vararg     = "Vararg",
    Name       = "Name",
    Index      = "Index",
    Field      = "Field",
    MethodCall = "MethodCall",
    Call       = "Call",
    Table      = "Table",
    Function   = "Function",
    BinOp      = "BinOp",
    UnOp       = "UnOp",
    Paren      = "Paren",
}

function AST.Chunk(body, shebang, is_luau)
    return {
        type = "Chunk",
        body = body,
        shebang = shebang,
        is_luau = (is_luau == true),
    }
end

function AST.Block(stats, laststat)
    return {
        type = "Block",
        stats = stats or {},
        laststat = laststat,
    }
end

-- Statements

function AST.Assign(vars, exprs)
    return { type = "Assign", vars = vars, exprs = exprs }
end

function AST.Local(names, exprs)
    return { type = "Local", names = names, exprs = exprs or {} }
end

function AST.Do(block)
    return { type = "Do", block = block }
end

function AST.While(cond, block)
    return { type = "While", cond = cond, block = block }
end

function AST.Repeat(block, cond)
    return { type = "Repeat", block = block, cond = cond }
end

function AST.If(clauses)
    return { type = "If", clauses = clauses }
end

function AST.ForNum(var, start, stop, step, block)
    return { type = "ForNum", var = var, start = start, stop = stop, step = step, block = block }
end

function AST.ForIn(vars, exprs, block)
    return { type = "ForIn", vars = vars, exprs = exprs, block = block }
end

function AST.FuncDecl(name, is_method, params, is_vararg, body)
    return {
        type = "FuncDecl",
        name = name,
        is_method = (is_method == true),
        params = params or {},
        is_vararg = (is_vararg == true),
        body = body,
    }
end

function AST.LocalFunc(name, params, is_vararg, body)
    return {
        type = "LocalFunc",
        name = name,
        params = params or {},
        is_vararg = (is_vararg == true),
        body = body,
    }
end

function AST.CallStmt(call)
    return { type = "CallStmt", call = call }
end

function AST.Return(exprs)
    return { type = "Return", exprs = exprs or {} }
end

function AST.Break()
    return { type = "Break" }
end

-- Expressions

function AST.Nil()
    return { type = "Nil" }
end

function AST.Bool(val)
    return { type = "Bool", val = (val == true) }
end

function AST.Number(val)
    local is_neg_zero = (val == 0 and (1 / val) < 0) or false
    return { type = "Number", val = val, is_neg_zero = is_neg_zero }
end

function AST.String(val)
    return { type = "String", val = val }
end

function AST.Vararg()
    return { type = "Vararg" }
end

function AST.Name(name)
    return { type = "Name", name = name }
end

function AST.Index(obj, key)
    return { type = "Index", obj = obj, key = key }
end

function AST.Field(obj, field)
    return { type = "Field", obj = obj, field = field }
end

function AST.MethodCall(obj, method, args)
    return { type = "MethodCall", obj = obj, method = method, args = args or {} }
end

function AST.Call(func, args)
    return { type = "Call", func = func, args = args or {} }
end

function AST.Table(fields)
    return { type = "Table", fields = fields or {} }
end

function AST.Function(params, is_vararg, body)
    return {
        type = "Function",
        params = params or {},
        is_vararg = (is_vararg == true),
        body = body,
    }
end

function AST.BinOp(op, left, right)
    return { type = "BinOp", op = op, left = left, right = right }
end

function AST.UnOp(op, operand)
    return { type = "UnOp", op = op, operand = operand }
end

function AST.Paren(expr)
    return { type = "Paren", expr = expr }
end

return AST
