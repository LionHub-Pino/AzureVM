-- Frontend entrypoint for AzureVM: input validation, binary guard, shebang capture,
-- strict Lua 5.1 parse-first with clean-room Luau fallback.
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus code, zero loadstring/string.dump)

local AST            = require("azurevm.frontend.ast")
local Lexer          = require("azurevm.frontend.lexer")
local Parser         = require("azurevm.frontend.parser")
local LuauTranspiler = require("azurevm.frontend.luau_transpiler")
local Seed           = require("azurevm.frontend.seed")
local Logger         = require("azurevm.frontend.logger")

local Frontend = {
    AST            = AST,
    Lexer          = Lexer,
    Parser         = Parser,
    LuauTranspiler = LuauTranspiler,
    Seed           = Seed,
    Logger         = Logger,
}

local function tryStrictLua51(source)
    local ok_lex, lexed_or_err = pcall(Lexer.tokenize, source)
    if not ok_lex then
        return false, tostring(lexed_or_err)
    end
    local ok_parse, ast_or_err = pcall(Parser.parse, lexed_or_err, { is_luau = false })
    if not ok_parse then
        return false, tostring(ast_or_err)
    end
    return true, ast_or_err
end

local function formatSyntaxError(err)
    local msg = tostring(err or "unknown error")
    if msg:find("Syntax error", 1, true) then
        return msg
    end
    return "Syntax error: " .. msg
end

function Frontend.parse(source, opts)
    if type(source) ~= "string" then
        return false, "Source must be a string"
    end
    if opts ~= nil and type(opts) ~= "table" then
        return false, "Options must be a table"
    end
    opts = opts or {}

    -- Reject Lua binary chunks BEFORE lexing or Luau transpiling
    if source:byte(1) == 27 or source:sub(1, 4) == "\27Lua" then
        return false, "Binary chunks are not supported; provide Lua source text"
    end

    -- Capture and strip line-1 #! shebang while preserving trailing newline for line numbers
    local shebang = nil
    local work = source
    if work:sub(1, 2) == "#!" then
        shebang = work:match("^(#![^\r\n]*)")
        if shebang then
            work = work:sub(#shebang + 1)
        end
    end

    -- Attempt strict Lua 5.1 lex + parse FIRST unless Luau mode is explicitly forced
    if opts.LuaU ~= true then
        local ok51, ast51 = tryStrictLua51(work)
        if ok51 then
            ast51.shebang = shebang
            ast51.is_luau = false
            return true, ast51
        end
    end

    -- Fallback to clean-room Luau transpiler, then re-lex/re-parse strictly as Lua 5.1
    local ok_tr, transpiled_or_err = LuauTranspiler.transpile(work)
    if not ok_tr then
        return false, formatSyntaxError(transpiled_or_err)
    end

    local ok_reparse, ast_or_err = tryStrictLua51(transpiled_or_err)
    if not ok_reparse then
        return false, formatSyntaxError(ast_or_err)
    end

    ast_or_err.shebang = shebang
    ast_or_err.is_luau = true
    return true, ast_or_err
end

return Frontend
