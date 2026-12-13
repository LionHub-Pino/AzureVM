-- Clean-room strict Lua 5.1 tokenizer for AzureVM
-- Pure Lua 5.1 / LuaJIT compatible (enforces strict Lua 5.1 lexical rules on both runtimes)

local Lexer = {}

local sbyte = string.byte
local ssub = string.sub
local schar = string.char
local sfind = string.find
local tconcat = table.concat

-- 21 Lua 5.1 reserved keywords
local KEYWORDS = {
    ["and"]      = true,
    ["break"]    = true,
    ["do"]       = true,
    ["else"]     = true,
    ["elseif"]   = true,
    ["end"]      = true,
    ["false"]    = true,
    ["for"]      = true,
    ["function"] = true,
    ["if"]       = true,
    ["in"]       = true,
    ["local"]    = true,
    ["nil"]      = true,
    ["not"]      = true,
    ["or"]       = true,
    ["repeat"]   = true,
    ["return"]   = true,
    ["then"]     = true,
    ["true"]     = true,
    ["until"]    = true,
    ["while"]    = true,
}

-- Byte classification tables
local IS_ALPHA = {}
local IS_DIGIT = {}
local IS_ALNUM = {}
local IS_SPACE = {}

for i = 0, 255 do
    local is_d = (i >= 48 and i <= 57) -- '0'..'9'
    local is_a = (i >= 65 and i <= 90) or (i >= 97 and i <= 122) or (i == 95) -- A-Z, a-z, _
    IS_DIGIT[i] = is_d
    IS_ALPHA[i] = is_a
    IS_ALNUM[i] = is_d or is_a
end

IS_SPACE[32] = true -- ' '
IS_SPACE[9]  = true -- '\t'
IS_SPACE[11] = true -- '\v'
IS_SPACE[12] = true -- '\f'

local SHORT_ESCAPES = {
    [97]  = "\a", -- \a
    [98]  = "\b", -- \b
    [102] = "\f", -- \f
    [110] = "\n", -- \n
    [114] = "\r", -- \r
    [116] = "\t", -- \t
    [118] = "\v", -- \v
    [92]  = "\\", -- \\
    [34]  = "\"", -- \"
    [39]  = "'",  -- \'
}

local SINGLE_PUNCT = {
    [43]  = "+",  -- +
    [45]  = "-",  -- -
    [42]  = "*",  -- *
    [47]  = "/",  -- /
    [37]  = "%",  -- %
    [94]  = "^",  -- ^
    [35]  = "#",  -- #
    [60]  = "<",  -- <
    [62]  = ">",  -- >
    [61]  = "=",  -- =
    [40]  = "(",  -- (
    [41]  = ")",  -- )
    [123] = "{",  -- {
    [125] = "}",  -- }
    [91]  = "[",  -- [
    [93]  = "]",  -- ]
    [59]  = ";",  -- ;
    [58]  = ":",  -- :
    [44]  = ",",  -- ,
    [46]  = ".",  -- .
}

local function lexError(line, col, msg)
    error("Syntax error at line " .. line .. ":" .. col .. ": " .. msg, 0)
end

local function parseHexNumber(raw)
    local n = 0
    for i = 3, #raw do
        local b = sbyte(raw, i)
        local d
        if b >= 48 and b <= 57 then
            d = b - 48
        elseif b >= 97 and b <= 102 then
            d = b - 87
        else
            d = b - 55
        end
        n = n * 16 + d
    end
    return n
end

function Lexer.tokenize(source)
    if type(source) ~= "string" then
        error("Source must be a string", 0)
    end
    if sbyte(source, 1) == 27 then
        error("Binary chunks are not supported; provide Lua source text", 0)
    end

    local len = #source
    local pos = 1
    local line = 1
    local col = 1
    local tokens = {}
    local ntok = 0
    local shebang = nil

    local function skipNewline()
        local b1 = sbyte(source, pos)
        local b2 = sbyte(source, pos + 1)
        if (b1 == 13 and b2 == 10) or (b1 == 10 and b2 == 13) then
            pos = pos + 2
        else
            pos = pos + 1
        end
        line = line + 1
        col = 1
    end

    local function checkLongBracketOpen(p)
        -- Returns eq_count (>= 0) and new_pos after opening '[=*[', or nil if not a long bracket
        if sbyte(source, p) ~= 91 then
            return nil
        end
        local q = p + 1
        while sbyte(source, q) == 61 do -- '='
            q = q + 1
        end
        if sbyte(source, q) == 91 then -- '['
            return q - p - 1, q + 1
        end
        return nil
    end

    local function scanLongBracket(eq_count, open_end_pos, start_line, start_col, is_comment)
        local advance_len = open_end_pos - pos
        pos = open_end_pos
        col = col + advance_len

        local close_delim = "]" .. string.rep("=", eq_count) .. "]"
        local close_len = #close_delim

        -- Immediately strip a single leading newline after opening bracket
        local first_b = sbyte(source, pos)
        if first_b == 10 or first_b == 13 then
            skipNewline()
        end

        local buf = is_comment and nil or {}
        local nbuf = 0

        while pos <= len do
            local next_pos = sfind(source, "[\r\n%]]", pos)
            if not next_pos then
                if not is_comment then
                    nbuf = nbuf + 1
                    buf[nbuf] = ssub(source, pos, len)
                end
                pos = len + 1
                break
            end

            if next_pos > pos then
                local span = next_pos - pos
                if not is_comment then
                    nbuf = nbuf + 1
                    buf[nbuf] = ssub(source, pos, next_pos - 1)
                end
                pos = next_pos
                col = col + span
            end

            local b = sbyte(source, pos)
            if b == 10 or b == 13 then
                skipNewline()
                if not is_comment then
                    nbuf = nbuf + 1
                    buf[nbuf] = "\n"
                end
            else
                -- b == 93 (']')
                if ssub(source, pos, pos + close_len - 1) == close_delim then
                    pos = pos + close_len
                    col = col + close_len
                    if is_comment then
                        return nil
                    else
                        return tconcat(buf)
                    end
                else
                    if not is_comment then
                        nbuf = nbuf + 1
                        buf[nbuf] = "]"
                    end
                    pos = pos + 1
                    col = col + 1
                end
            end
        end

        if is_comment then
            lexError(start_line, start_col, "unfinished long comment")
        else
            lexError(start_line, start_col, "unfinished long string")
        end
    end

    local function scanShortString(quote_byte, start_line, start_col)
        pos = pos + 1
        col = col + 1
        local pattern = (quote_byte == 34) and '["\r\n\\]' or "['\r\n\\]"
        local buf = {}
        local nbuf = 0

        while pos <= len do
            local next_pos = sfind(source, pattern, pos)
            if not next_pos then
                lexError(start_line, start_col, "unfinished string")
            end
            if next_pos > pos then
                nbuf = nbuf + 1
                buf[nbuf] = ssub(source, pos, next_pos - 1)
                col = col + (next_pos - pos)
                pos = next_pos
            end

            local b = sbyte(source, pos)
            if b == quote_byte then
                pos = pos + 1
                col = col + 1
                return tconcat(buf)
            elseif b == 10 or b == 13 then
                lexError(start_line, start_col, "unfinished string")
            else
                -- Backslash escape
                pos = pos + 1
                col = col + 1
                if pos > len then
                    lexError(start_line, start_col, "unfinished string")
                end
                local esc = sbyte(source, pos)
                if esc == 10 or esc == 13 then
                    skipNewline()
                    nbuf = nbuf + 1
                    buf[nbuf] = "\n"
                elseif SHORT_ESCAPES[esc] then
                    nbuf = nbuf + 1
                    buf[nbuf] = SHORT_ESCAPES[esc]
                    pos = pos + 1
                    col = col + 1
                elseif esc >= 48 and esc <= 57 then
                    local val = esc - 48
                    pos = pos + 1
                    col = col + 1
                    for _ = 1, 2 do
                        local d = sbyte(source, pos)
                        if d and d >= 48 and d <= 57 then
                            val = val * 10 + (d - 48)
                            pos = pos + 1
                            col = col + 1
                        else
                            break
                        end
                    end
                    if val > 255 then
                        lexError(start_line, start_col, "escape sequence too large")
                    end
                    nbuf = nbuf + 1
                    buf[nbuf] = schar(val)
                else
                    -- Strict Lua 5.1: unknown \c evaluates to c
                    nbuf = nbuf + 1
                    buf[nbuf] = schar(esc)
                    pos = pos + 1
                    col = col + 1
                end
            end
        end

        lexError(start_line, start_col, "unfinished string")
    end

    local function scanNumber(start_line, start_col)
        local start_pos = pos
        local b1 = sbyte(source, pos)
        local b2 = sbyte(source, pos + 1)
        local is_hex = (b1 == 48) and (b2 == 120 or b2 == 88) -- 0x or 0X

        if is_hex then
            pos = pos + 2
            col = col + 2
        end

        while pos <= len do
            local c = sbyte(source, pos)
            if c == 46 and sbyte(source, pos + 1) == 46 then
                -- stop before '..' concatenation operator
                break
            elseif (not is_hex) and (c == 101 or c == 69) then -- 'e' or 'E'
                pos = pos + 1
                col = col + 1
                local nxt = sbyte(source, pos)
                if nxt == 43 or nxt == 45 then -- '+' or '-'
                    pos = pos + 1
                    col = col + 1
                end
            elseif IS_ALNUM[c] or c == 46 then -- alnum or '.'
                pos = pos + 1
                col = col + 1
            else
                break
            end
        end

        local raw = ssub(source, start_pos, pos - 1)
        local val
        if is_hex then
            if not sfind(raw, "^0[xX][0-9a-fA-F]+$") then
                lexError(start_line, start_col, "malformed number near '" .. raw .. "'")
            end
            val = parseHexNumber(raw)
        else
            if not (sfind(raw, "^[0-9]+%.?[0-9]*$") or sfind(raw, "^[0-9]+%.?[0-9]*[eE][+-]?[0-9]+$")
                 or sfind(raw, "^%.[0-9]+$") or sfind(raw, "^%.[0-9]+[eE][+-]?[0-9]+$")) then
                lexError(start_line, start_col, "malformed number near '" .. raw .. "'")
            end
            val = tonumber(raw)
            if val == nil then
                lexError(start_line, start_col, "malformed number near '" .. raw .. "'")
            end
        end

        ntok = ntok + 1
        tokens[ntok] = {
            kind = "Number",
            value = val,
            raw = raw,
            line = start_line,
            col = start_col,
            end_line = line,
            end_col = col - 1,
        }
    end

    -- Handle line-1 shebang (#!)
    if pos == 1 and ssub(source, 1, 2) == "#!" then
        local eol = sfind(source, "[\r\n]", 1)
        if eol then
            shebang = ssub(source, 1, eol - 1)
            pos = eol
            col = eol
        else
            shebang = source
            pos = len + 1
            col = len + 1
        end
    end

    while pos <= len do
        local b = sbyte(source, pos)

        if IS_SPACE[b] then
            pos = pos + 1
            col = col + 1
        elseif b == 10 or b == 13 then
            skipNewline()
        elseif b == 45 and sbyte(source, pos + 1) == 45 then
            -- Comment: '--'
            local start_line, start_col = line, col
            local eq_count, open_end = checkLongBracketOpen(pos + 2)
            if eq_count then
                scanLongBracket(eq_count, open_end, start_line, start_col, true)
            else
                pos = pos + 2
                col = col + 2
                local eol = sfind(source, "[\r\n]", pos)
                if eol then
                    col = col + (eol - pos)
                    pos = eol
                else
                    pos = len + 1
                end
            end
        elseif b == 91 then
            -- '[' or long string '[[...]]' / '[=[...]=]'
            local start_line, start_col = line, col
            local eq_count, open_end = checkLongBracketOpen(pos)
            if eq_count then
                local val = scanLongBracket(eq_count, open_end, start_line, start_col, false)
                ntok = ntok + 1
                tokens[ntok] = {
                    kind = "String",
                    value = val,
                    line = start_line,
                    col = start_col,
                    end_line = line,
                    end_col = col - 1,
                }
            else
                ntok = ntok + 1
                tokens[ntok] = {
                    kind = "[",
                    value = "[",
                    line = start_line,
                    col = start_col,
                    end_line = start_line,
                    end_col = start_col,
                }
                pos = pos + 1
                col = col + 1
            end
        elseif b == 34 or b == 39 then
            -- '"' or "'" short string
            local start_line, start_col = line, col
            local val = scanShortString(b, start_line, start_col)
            ntok = ntok + 1
            tokens[ntok] = {
                kind = "String",
                value = val,
                line = start_line,
                col = start_col,
                end_line = line,
                end_col = col - 1,
            }
        elseif IS_DIGIT[b] or (b == 46 and IS_DIGIT[sbyte(source, pos + 1) or -1]) then
            scanNumber(line, col)
        elseif IS_ALPHA[b] then
            local start_pos = pos
            local start_line, start_col = line, col
            pos = pos + 1
            while pos <= len and IS_ALNUM[sbyte(source, pos)] do
                pos = pos + 1
            end
            local ident = ssub(source, start_pos, pos - 1)
            local span = pos - start_pos
            col = col + span
            local kind = KEYWORDS[ident] and ident or "Name"
            ntok = ntok + 1
            tokens[ntok] = {
                kind = kind,
                value = ident,
                line = start_line,
                col = start_col,
                end_line = start_line,
                end_col = col - 1,
            }
        else
            local start_line, start_col = line, col
            local b2 = sbyte(source, pos + 1)
            if b == 46 and b2 == 46 then
                if sbyte(source, pos + 2) == 46 then
                    ntok = ntok + 1
                    tokens[ntok] = { kind = "...", value = "...", line = start_line, col = start_col, end_line = start_line, end_col = start_col + 2 }
                    pos = pos + 3
                    col = col + 3
                else
                    ntok = ntok + 1
                    tokens[ntok] = { kind = "..", value = "..", line = start_line, col = start_col, end_line = start_line, end_col = start_col + 1 }
                    pos = pos + 2
                    col = col + 2
                end
            elseif b2 == 61 and (b == 61 or b == 126 or b == 60 or b == 62) then
                -- '==', '~=', '<=', '>='
                local op = ssub(source, pos, pos + 1)
                ntok = ntok + 1
                tokens[ntok] = { kind = op, value = op, line = start_line, col = start_col, end_line = start_line, end_col = start_col + 1 }
                pos = pos + 2
                col = col + 2
            elseif SINGLE_PUNCT[b] then
                local sym = SINGLE_PUNCT[b]
                ntok = ntok + 1
                tokens[ntok] = { kind = sym, value = sym, line = start_line, col = start_col, end_line = start_line, end_col = start_col }
                pos = pos + 1
                col = col + 1
            else
                local ch_desc = (b >= 32 and b < 127) and schar(b) or ("<" .. b .. ">")
                lexError(start_line, start_col, "unexpected symbol near '" .. ch_desc .. "'")
            end
        end
    end

    ntok = ntok + 1
    tokens[ntok] = {
        kind = "<eof>",
        value = "<eof>",
        line = line,
        col = col,
        end_line = line,
        end_col = col,
    }

    return {
        tokens = tokens,
        shebang = shebang,
    }
end

return Lexer
