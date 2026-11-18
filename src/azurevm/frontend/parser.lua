-- Clean-room strict Lua 5.1 recursive-descent / Pratt parser for AzureVM
-- Pure Lua 5.1 / LuaJIT compatible

local AST = require("azurevm.frontend.ast")
local Lexer = require("azurevm.frontend.lexer")

local Parser = {}

local MAX_PARSE_DEPTH = 200

local BINOP_PREC = {
    ["or"]  = { left = 1, right = 1 },
    ["and"] = { left = 2, right = 2 },
    ["<"]   = { left = 3, right = 3 },
    [">"]   = { left = 3, right = 3 },
    ["<="]  = { left = 3, right = 3 },
    [">="]  = { left = 3, right = 3 },
    ["~="]  = { left = 3, right = 3 },
    ["=="]  = { left = 3, right = 3 },
    [".."]  = { left = 5, right = 4 },
    ["+"]   = { left = 6, right = 6 },
    ["-"]   = { left = 6, right = 6 },
    ["*"]   = { left = 7, right = 7 },
    ["/"]   = { left = 7, right = 7 },
    ["%"]   = { left = 7, right = 7 },
    ["^"]   = { left = 10, right = 9 },
}

local UNOP_PREC = 8
local IS_UNOP = {
    ["not"] = true,
    ["#"]   = true,
    ["-"]   = true,
}

local BLOCK_TERMINATORS = {
    ["end"]    = true,
    ["else"]   = true,
    ["elseif"] = true,
    ["until"]  = true,
    ["<eof>"]  = true,
}

local CHUNK_TERM = { ["<eof>"] = true }
local END_TERM   = { ["end"] = true }
local UNTIL_TERM = { ["until"] = true }
local IF_TERM    = { ["elseif"] = true, ["else"] = true, ["end"] = true }

local function tokenDesc(tok)
    if not tok then return "<eof>" end
    if tok.kind == "String" then
        return "<string>"
    elseif tok.kind == "Number" then
        return tok.raw or tostring(tok.value)
    end
    return tok.value or tok.kind
end

local function isLValue(node)
    local t = node.type
    return t == "Name" or t == "Field" or t == "Index"
end

function Parser.parse(source_or_lexed, opts)
    local lexed
    if type(source_or_lexed) == "string" then
        lexed = Lexer.tokenize(source_or_lexed)
    elseif type(source_or_lexed) == "table" and type(source_or_lexed.tokens) == "table" then
        lexed = source_or_lexed
    else
        error("Parser.parse expects source string or tokenized table", 0)
    end

    local tokens = lexed.tokens
    local pos = 1
    local depth = 0
    local loop_depth = 0
    local vararg_stack = { true } -- top-level chunk is vararg in Lua 5.1
    local last_end_line = 1

    local function curr()
        return tokens[pos]
    end

    local function peek(offset)
        return tokens[pos + (offset or 0)]
    end

    local function advance()
        local t = tokens[pos]
        if t and t.end_line then
            last_end_line = t.end_line
        end
        if pos < #tokens then
            pos = pos + 1
        end
        return t
    end

    local function syntaxError(tok, msg)
        tok = tok or curr()
        error("Syntax error at line " .. tok.line .. ":" .. tok.col .. ": " .. msg .. " near '" .. tokenDesc(tok) .. "'", 0)
    end

    local function expect(kind, msg)
        local t = curr()
        if t.kind ~= kind then
            syntaxError(t, msg or ("'" .. kind .. "' expected"))
        end
        return advance()
    end

    local function enterDepth()
        depth = depth + 1
        if depth > MAX_PARSE_DEPTH then
            syntaxError(curr(), "syntax nesting too deep")
        end
    end

    local function leaveDepth()
        depth = depth - 1
    end

    local parseBlock, parseStat, parseExpr, parseExprList, parseSubExpr, parseSimpleExpr, parseSuffixedExp, parsePrimaryExp, parseFuncArgs, parseTable, parseFuncBody

    function parseFuncArgs()
        local t = curr()
        if t.kind == "(" then
            if t.line ~= last_end_line then
                syntaxError(t, "ambiguous syntax (function call x new statement)")
            end
            advance()
            local args = {}
            if curr().kind ~= ")" then
                args = parseExprList()
            end
            expect(")")
            return args
        elseif t.kind == "{" then
            return { parseTable() }
        elseif t.kind == "String" then
            local s = AST.String(t.value)
            s.line = t.line
            s.col = t.col
            advance()
            return { s }
        else
            syntaxError(t, "function arguments expected")
        end
    end

    function parseTable()
        local open_tok = expect("{")
        enterDepth()
        local fields = {}
        local nfields = 0

        while curr().kind ~= "}" do
            local t = curr()
            if t.kind == "[" then
                advance()
                local k = parseExpr()
                expect("]")
                expect("=")
                local v = parseExpr()
                nfields = nfields + 1
                fields[nfields] = { kind = "key", key = k, val = v }
            elseif t.kind == "Name" and peek(1).kind == "=" then
                local name_tok = advance()
                advance() -- '='
                local k = AST.String(name_tok.value)
                k.line = name_tok.line
                k.col = name_tok.col
                local v = parseExpr()
                nfields = nfields + 1
                fields[nfields] = { kind = "rec", key = k, val = v }
            else
                local v = parseExpr()
                nfields = nfields + 1
                fields[nfields] = { kind = "list", key = nil, val = v }
            end

            local sep = curr().kind
            if sep == "," or sep == ";" then
                advance()
            else
                break
            end
        end

        expect("}")
        leaveDepth()
        local node = AST.Table(fields)
        node.line = open_tok.line
        node.col = open_tok.col
        return node
    end

    function parseFuncBody()
        expect("(")
        local params = {}
        local nparams = 0
        local is_vararg = false

        if curr().kind ~= ")" then
            while true do
                local t = curr()
                if t.kind == "Name" then
                    nparams = nparams + 1
                    params[nparams] = t.value
                    advance()
                elseif t.kind == "..." then
                    is_vararg = true
                    advance()
                    break
                else
                    syntaxError(t, "<name> or '...' expected")
                end
                if curr().kind == "," then
                    advance()
                else
                    break
                end
            end
        end
        expect(")")

        local saved_loop_depth = loop_depth
        loop_depth = 0
        vararg_stack[#vararg_stack + 1] = is_vararg

        local body = parseBlock(END_TERM)
        expect("end")

        vararg_stack[#vararg_stack] = nil
        loop_depth = saved_loop_depth
        return params, is_vararg, body
    end

    function parsePrimaryExp()
        local t = curr()
        if t.kind == "Name" then
            advance()
            local node = AST.Name(t.value)
            node.line = t.line
            node.col = t.col
            return node
        elseif t.kind == "(" then
            advance()
            local inner = parseExpr()
            expect(")")
            local node = AST.Paren(inner)
            node.line = t.line
            node.col = t.col
            return node
        else
            syntaxError(t, "unexpected symbol")
        end
    end

    function parseSuffixedExp()
        local expr = parsePrimaryExp()
        while true do
            local t = curr()
            if t.kind == "." then
                advance()
                local f = expect("Name")
                local node = AST.Field(expr, f.value)
                node.line = t.line
                node.col = t.col
                expr = node
            elseif t.kind == "[" then
                advance()
                local k = parseExpr()
                expect("]")
                local node = AST.Index(expr, k)
                node.line = t.line
                node.col = t.col
                expr = node
            elseif t.kind == ":" then
                advance()
                local m = expect("Name")
                local args = parseFuncArgs()
                local node = AST.MethodCall(expr, m.value, args)
                node.line = t.line
                node.col = t.col
                expr = node
            elseif t.kind == "(" or t.kind == "{" or t.kind == "String" then
                local args = parseFuncArgs()
                local node = AST.Call(expr, args)
                node.line = t.line
                node.col = t.col
                expr = node
            else
                break
            end
        end
        return expr
    end

    function parseSimpleExpr()
        local t = curr()
        local k = t.kind
        local node
        if k == "Number" then
            advance()
            node = AST.Number(t.value)
        elseif k == "String" then
            advance()
            node = AST.String(t.value)
        elseif k == "nil" then
            advance()
            node = AST.Nil()
        elseif k == "true" then
            advance()
            node = AST.Bool(true)
        elseif k == "false" then
            advance()
            node = AST.Bool(false)
        elseif k == "..." then
            if not vararg_stack[#vararg_stack] then
                syntaxError(t, "cannot use '...' outside a vararg function")
            end
            advance()
            node = AST.Vararg()
        elseif k == "{" then
            return parseTable()
        elseif k == "function" then
            advance()
            local params, is_vararg, body = parseFuncBody()
            node = AST.Function(params, is_vararg, body)
        else
            return parseSuffixedExp()
        end
        node.line = t.line
        node.col = t.col
        return node
    end

    function parseSubExpr(min_prec)
        enterDepth()
        local expr
        local t = curr()
        if IS_UNOP[t.kind] then
            local op = t.kind
            advance()
            local operand = parseSubExpr(UNOP_PREC)
            expr = AST.UnOp(op, operand)
            expr.line = t.line
            expr.col = t.col
        else
            expr = parseSimpleExpr()
        end

        while true do
            local op_tok = curr()
            local prec = BINOP_PREC[op_tok.kind]
            if not prec or prec.left < min_prec then
                break
            end
            advance()
            local right = parseSubExpr(prec.right)
            local bin = AST.BinOp(op_tok.kind, expr, right)
            bin.line = op_tok.line
            bin.col = op_tok.col
            expr = bin
        end

        leaveDepth()
        return expr
    end

    function parseExpr()
        return parseSubExpr(0)
    end

    function parseExprList()
        local exprs = { parseExpr() }
        local n = 1
        while curr().kind == "," do
            advance()
            n = n + 1
            exprs[n] = parseExpr()
        end
        return exprs
    end

    local function parseIf()
        local if_tok = expect("if")
        local clauses = {}
        local nclauses = 0

        local cond = parseExpr()
        expect("then")
        local blk = parseBlock(IF_TERM)
        nclauses = nclauses + 1
        clauses[nclauses] = { cond = cond, block = blk }

        while curr().kind == "elseif" do
            advance()
            local c = parseExpr()
            expect("then")
            local b = parseBlock(IF_TERM)
            nclauses = nclauses + 1
            clauses[nclauses] = { cond = c, block = b }
        end

        if curr().kind == "else" then
            advance()
            local b = parseBlock(END_TERM)
            nclauses = nclauses + 1
            clauses[nclauses] = { cond = nil, block = b }
        end

        expect("end")
        local node = AST.If(clauses)
        node.line = if_tok.line
        node.col = if_tok.col
        return node
    end

    local function parseFor()
        local for_tok = expect("for")
        local first_var = expect("Name").value
        local node

        if curr().kind == "=" then
            advance()
            local start_expr = parseExpr()
            expect(",")
            local stop_expr = parseExpr()
            local step_expr = nil
            if curr().kind == "," then
                advance()
                step_expr = parseExpr()
            end
            expect("do")
            loop_depth = loop_depth + 1
            local blk = parseBlock(END_TERM)
            loop_depth = loop_depth - 1
            expect("end")
            node = AST.ForNum(first_var, start_expr, stop_expr, step_expr, blk)
        else
            local vars = { first_var }
            local nvars = 1
            while curr().kind == "," do
                advance()
                nvars = nvars + 1
                vars[nvars] = expect("Name").value
            end
            expect("in")
            local exprs = parseExprList()
            expect("do")
            loop_depth = loop_depth + 1
            local blk = parseBlock(END_TERM)
            loop_depth = loop_depth - 1
            expect("end")
            node = AST.ForIn(vars, exprs, blk)
        end

        node.line = for_tok.line
        node.col = for_tok.col
        return node
    end

    local function parseFuncDecl()
        local fn_tok = expect("function")
        local first_tok = expect("Name")
        local expr = AST.Name(first_tok.value)
        expr.line = first_tok.line
        expr.col = first_tok.col

        while curr().kind == "." do
            local dot_tok = advance()
            local fld = expect("Name")
            local fnode = AST.Field(expr, fld.value)
            fnode.line = dot_tok.line
            fnode.col = dot_tok.col
            expr = fnode
        end

        local is_method = false
        if curr().kind == ":" then
            local col_tok = advance()
            local m = expect("Name")
            local mnode = AST.Field(expr, m.value)
            mnode.line = col_tok.line
            mnode.col = col_tok.col
            expr = mnode
            is_method = true
        end

        local params, is_vararg, body = parseFuncBody()
        local node = AST.FuncDecl(expr, is_method, params, is_vararg, body)
        node.line = fn_tok.line
        node.col = fn_tok.col
        return node
    end

    local function parseLocal()
        local loc_tok = expect("local")
        if curr().kind == "function" then
            advance()
            local name = expect("Name").value
            local params, is_vararg, body = parseFuncBody()
            local node = AST.LocalFunc(name, params, is_vararg, body)
            node.line = loc_tok.line
            node.col = loc_tok.col
            return node
        end

        local names = { expect("Name").value }
        local nnames = 1
        while curr().kind == "," do
            advance()
            nnames = nnames + 1
            names[nnames] = expect("Name").value
        end

        local exprs = {}
        if curr().kind == "=" then
            advance()
            exprs = parseExprList()
        end

        local node = AST.Local(names, exprs)
        node.line = loc_tok.line
        node.col = loc_tok.col
        return node
    end

    function parseStat()
        local t = curr()
        local k = t.kind
        if k == "if" then
            return parseIf()
        elseif k == "while" then
            advance()
            local cond = parseExpr()
            expect("do")
            loop_depth = loop_depth + 1
            local blk = parseBlock(END_TERM)
            loop_depth = loop_depth - 1
            expect("end")
            local node = AST.While(cond, blk)
            node.line = t.line
            node.col = t.col
            return node
        elseif k == "do" then
            advance()
            local blk = parseBlock(END_TERM)
            expect("end")
            local node = AST.Do(blk)
            node.line = t.line
            node.col = t.col
            return node
        elseif k == "for" then
            return parseFor()
        elseif k == "repeat" then
            advance()
            loop_depth = loop_depth + 1
            local blk = parseBlock(UNTIL_TERM)
            expect("until")
            local cond = parseExpr()
            loop_depth = loop_depth - 1
            local node = AST.Repeat(blk, cond)
            node.line = t.line
            node.col = t.col
            return node
        elseif k == "function" then
            return parseFuncDecl()
        elseif k == "local" then
            return parseLocal()
        elseif k == ";" then
            syntaxError(t, "unexpected symbol")
        else
            -- Assignment or Function Call statement
            local first = parseSuffixedExp()
            if curr().kind == "=" or curr().kind == "," then
                if not isLValue(first) then
                    syntaxError(curr(), "syntax error")
                end
                local vars = { first }
                local nvars = 1
                while curr().kind == "," do
                    advance()
                    local v = parseSuffixedExp()
                    if not isLValue(v) then
                        syntaxError(curr(), "syntax error")
                    end
                    nvars = nvars + 1
                    vars[nvars] = v
                end
                expect("=")
                local exprs = parseExprList()
                local node = AST.Assign(vars, exprs)
                node.line = t.line
                node.col = t.col
                return node
            else
                if first.type ~= "Call" and first.type ~= "MethodCall" then
                    syntaxError(curr(), "syntax error")
                end
                local node = AST.CallStmt(first)
                node.line = t.line
                node.col = t.col
                return node
            end
        end
    end

    function parseBlock(terminators)
        enterDepth()
        local stats = {}
        local nstats = 0
        local laststat = nil

        while not terminators[curr().kind] do
            local t = curr()
            if t.kind == "return" then
                advance()
                local exprs = {}
                if not BLOCK_TERMINATORS[curr().kind] and curr().kind ~= ";" then
                    exprs = parseExprList()
                end
                laststat = AST.Return(exprs)
                laststat.line = t.line
                laststat.col = t.col
                if curr().kind == ";" then
                    advance()
                end
                if not terminators[curr().kind] then
                    syntaxError(curr(), "'<eof>' or block terminator expected")
                end
                break
            elseif t.kind == "break" then
                advance()
                if loop_depth <= 0 then
                    syntaxError(t, "no loop to break")
                end
                laststat = AST.Break()
                laststat.line = t.line
                laststat.col = t.col
                if curr().kind == ";" then
                    advance()
                end
                if not terminators[curr().kind] then
                    syntaxError(curr(), "'<eof>' or block terminator expected")
                end
                break
            else
                nstats = nstats + 1
                stats[nstats] = parseStat()
                if curr().kind == ";" then
                    advance()
                end
            end
        end

        leaveDepth()
        return AST.Block(stats, laststat)
    end

    local body = parseBlock(CHUNK_TERM)
    expect("<eof>")
    return AST.Chunk(body, lexed.shebang, opts and opts.is_luau == true)
end

return Parser
