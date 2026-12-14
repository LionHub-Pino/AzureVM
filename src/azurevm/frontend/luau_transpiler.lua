-- Clean-room scanner-driven Luau-to-Lua 5.1 transpiler for AzureVM
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus code, zero loadstring)

local LuauTranspiler = {}

local sbyte = string.byte
local ssub = string.sub
local schar = string.char
local sfind = string.find
local sformat = string.format
local tconcat = table.concat
local floor = math.floor

local IS_ALPHA = {}
local IS_DIGIT = {}
local IS_ALNUM = {}
local IS_HEX = {}
local IS_SPACE = {}

for i = 0, 255 do
    local is_d = (i >= 48 and i <= 57)
    local is_a = (i >= 65 and i <= 90) or (i >= 97 and i <= 122) or (i == 95)
    local is_h = is_d or (i >= 65 and i <= 70) or (i >= 97 and i <= 102)
    IS_DIGIT[i] = is_d
    IS_ALPHA[i] = is_a
    IS_ALNUM[i] = is_d or is_a
    IS_HEX[i] = is_h
end

IS_SPACE[32] = true
IS_SPACE[9]  = true
IS_SPACE[11] = true
IS_SPACE[12] = true
IS_SPACE[10] = true
IS_SPACE[13] = true

local COMPOUND_OPS = {
    ["+="]  = "+",
    ["-="]  = "-",
    ["*="]  = "*",
    ["/="]  = "/",
    ["%="]  = "%",
    ["^="]  = "^",
    ["..="] = "..",
}

local BINOPS = {
    ["or"] = true, ["and"] = true,
    ["<"] = true, [">"] = true, ["<="] = true, [">="] = true, ["~="] = true, ["=="] = true,
    [".."] = true,
    ["+"] = true, ["-"] = true, ["*"] = true, ["/"] = true, ["%"] = true, ["^"] = true,
}

local UNOPS = { ["not"] = true, ["#"] = true, ["-"] = true }

local EXPR_BEFORE_IF = {
    ["="] = true, ["return"] = true, ["("] = true, [","] = true, ["{"] = true, ["["] = true,
    ["not"] = true, ["#"] = true,
    ["or"] = true, ["and"] = true,
    ["<"] = true, [">"] = true, ["<="] = true, [">="] = true, ["~="] = true, ["=="] = true,
    [".."] = true, ["+"] = true, ["-"] = true, ["*"] = true, ["/"] = true, ["%"] = true, ["^"] = true,
    ["+="] = true, ["-="] = true, ["*="] = true, ["/="] = true, ["%="] = true, ["^="] = true, ["..="] = true,
}

local BLOCK_OPENERS = {
    ["function"] = true, ["if"] = true, ["do"] = true, ["while"] = true, ["for"] = true,
}

local STMT_TERMINATORS = {
    ["end"] = true, ["else"] = true, ["elseif"] = true, ["until"] = true,
    ["do"] = true, ["then"] = true, ["<eof>"] = true,
}

local function encodeUtf8Bytes(cp)
    if cp < 0 or cp > 0x10FFFF then
        return nil
    end
    if cp <= 0x7F then
        return schar(cp)
    elseif cp <= 0x7FF then
        local b1 = 192 + floor(cp / 64)
        local b2 = 128 + (cp % 64)
        return schar(b1, b2)
    elseif cp <= 0xFFFF then
        local b1 = 224 + floor(cp / 4096)
        local b2 = 128 + (floor(cp / 64) % 64)
        local b3 = 128 + (cp % 64)
        return schar(b1, b2, b3)
    else
        local b1 = 240 + floor(cp / 262144)
        local b2 = 128 + (floor(cp / 4096) % 64)
        local b3 = 128 + (floor(cp / 64) % 64)
        local b4 = 128 + (cp % 64)
        return schar(b1, b2, b3, b4)
    end
end

local function encodeUtf8Escapes(cp)
    local raw = encodeUtf8Bytes(cp)
    if not raw then return nil end
    local out = {}
    for i = 1, #raw do
        out[i] = sformat("\\%03d", sbyte(raw, i))
    end
    return tconcat(out)
end

local function quoteLuaString(raw)
    local buf = { '"' }
    local n = 1
    for i = 1, #raw do
        local b = sbyte(raw, i)
        if b == 34 then
            n = n + 1; buf[n] = '\\"'
        elseif b == 92 then
            n = n + 1; buf[n] = "\\\\"
        elseif b == 10 then
            n = n + 1; buf[n] = "\\n"
        elseif b == 13 then
            n = n + 1; buf[n] = "\\r"
        elseif b == 9 then
            n = n + 1; buf[n] = "\\t"
        elseif b < 32 or b >= 127 then
            n = n + 1; buf[n] = sformat("\\%03d", b)
        else
            n = n + 1; buf[n] = schar(b)
        end
    end
    n = n + 1; buf[n] = '"'
    return tconcat(buf)
end

local function rewriteQuotedString(raw_literal)
    -- raw_literal includes opening and closing quote
    local len = #raw_literal
    local out = { ssub(raw_literal, 1, 1) }
    local n = 1
    local i = 2
    while i <= len - 1 do
        local b = sbyte(raw_literal, i)
        if b == 92 then -- '\'
            local nxt = sbyte(raw_literal, i + 1)
            if nxt == 117 and sbyte(raw_literal, i + 2) == 123 then -- \u{
                local close_brace = sfind(raw_literal, "}", i + 3, true)
                if close_brace and close_brace < len then
                    local hex = ssub(raw_literal, i + 3, close_brace - 1)
                    if #hex >= 1 and sfind(hex, "^[0-9a-fA-F]+$") then
                        local cp = tonumber(hex, 16)
                        local esc = cp and encodeUtf8Escapes(cp)
                        if not esc then
                            return nil, "invalid Unicode escape '\\u{" .. hex .. "}'"
                        end
                        n = n + 1; out[n] = esc
                        i = close_brace + 1
                    else
                        n = n + 1; out[n] = ssub(raw_literal, i, i + 1)
                        i = i + 2
                    end
                else
                    n = n + 1; out[n] = ssub(raw_literal, i, i + 1)
                    i = i + 2
                end
            elseif i + 1 <= len - 1 then
                -- Preserve any other 2-char escape (including \\, \', \", \<newline>)
                if (nxt == 13 and sbyte(raw_literal, i + 2) == 10) or (nxt == 10 and sbyte(raw_literal, i + 2) == 13) then
                    n = n + 1; out[n] = ssub(raw_literal, i, i + 2)
                    i = i + 3
                else
                    n = n + 1; out[n] = ssub(raw_literal, i, i + 1)
                    i = i + 2
                end
            else
                n = n + 1; out[n] = ssub(raw_literal, i, i)
                i = i + 1
            end
        else
            local next_bs = sfind(raw_literal, "\\", i, true)
            local stop_at = (next_bs and next_bs < len) and (next_bs - 1) or (len - 1)
            n = n + 1; out[n] = ssub(raw_literal, i, stop_at)
            i = stop_at + 1
        end
    end
    n = n + 1; out[n] = ssub(raw_literal, len, len)
    return tconcat(out)
end

local function parseBinaryLiteral(digits)
    local n = 0
    for i = 1, #digits do
        local b = sbyte(digits, i)
        if b == 48 then
            n = n * 2
        elseif b == 49 then
            n = n * 2 + 1
        end
    end
    return sformat("%.0f", n)
end

local transpileInternal -- forward declaration for recursive backtick / inner exprs

local function scanLuauTokens(source)
    local len = #source
    local pos = 1
    local line = 1
    local tokens = {}
    local ntok = 0

    local function pushTok(kind, text, tok_line)
        ntok = ntok + 1
        tokens[ntok] = { kind = kind, text = text, line = tok_line or line }
    end

    local function checkLongBracket(p)
        if sbyte(source, p) ~= 91 then return nil end
        local q = p + 1
        while sbyte(source, q) == 61 do
            q = q + 1
        end
        if sbyte(source, q) == 91 then
            return q - p - 1, q + 1
        end
        return nil
    end

    local function scanLongBracketSpan(p_start, eq_count, body_start)
        local close_delim = "]" .. string.rep("=", eq_count) .. "]"
        local close_start, close_end = sfind(source, close_delim, body_start, true)
        if not close_start then
            return nil
        end
        local span = ssub(source, p_start, close_end)
        -- Accurate line counting
        local i = p_start
        while i <= close_end do
            local nl = sfind(source, "[\r\n]", i)
            if not nl or nl > close_end then break end
            line = line + 1
            local b1, b2 = sbyte(source, nl), sbyte(source, nl + 1)
            if (b1 == 13 and b2 == 10) or (b1 == 10 and b2 == 13) then
                i = nl + 2
            else
                i = nl + 1
            end
        end
        return span, close_end + 1
    end

    local function scanQuotedSpan(quote_byte, start_line)
        local p_start = pos
        pos = pos + 1
        local pattern = (quote_byte == 34) and '["\r\n\\]' or "['\r\n\\]"
        while pos <= len do
            local next_p = sfind(source, pattern, pos)
            if not next_p then
                return nil, "Syntax error at line " .. start_line .. ": unfinished string"
            end
            pos = next_p
            local b = sbyte(source, pos)
            if b == quote_byte then
                pos = pos + 1
                return ssub(source, p_start, pos - 1)
            elseif b == 10 or b == 13 then
                return nil, "Syntax error at line " .. start_line .. ": unfinished string"
            else
                -- backslash
                pos = pos + 1
                if pos > len then
                    return nil, "Syntax error at line " .. start_line .. ": unfinished string"
                end
                local esc = sbyte(source, pos)
                if esc == 10 or esc == 13 then
                    local nxt = sbyte(source, pos + 1)
                    if (esc == 13 and nxt == 10) or (esc == 10 and nxt == 13) then
                        pos = pos + 2
                    else
                        pos = pos + 1
                    end
                    line = line + 1
                else
                    pos = pos + 1
                end
            end
        end
        return nil, "Syntax error at line " .. start_line .. ": unfinished string"
    end

    local function scanBalancedExprInBacktick(start_line)
        -- pos is right after '{'
        local expr_start = pos
        local brace_depth = 1
        while pos <= len do
            local b = sbyte(source, pos)
            if b == 125 then -- '}'
                brace_depth = brace_depth - 1
                if brace_depth == 0 then
                    local expr_src = ssub(source, expr_start, pos - 1)
                    pos = pos + 1
                    return expr_src
                end
                pos = pos + 1
            elseif b == 123 then -- '{'
                brace_depth = brace_depth + 1
                pos = pos + 1
            elseif b == 10 or b == 13 then
                local b2 = sbyte(source, pos + 1)
                if (b == 13 and b2 == 10) or (b == 10 and b2 == 13) then
                    pos = pos + 2
                else
                    pos = pos + 1
                end
                line = line + 1
            elseif b == 34 or b == 39 then
                local _, err = scanQuotedSpan(b, line)
                if err then return nil, err end
            elseif b == 96 then -- nested backtick
                -- scan nested backtick balanced
                pos = pos + 1
                while pos <= len do
                    local nb = sbyte(source, pos)
                    if nb == 96 then
                        pos = pos + 1
                        break
                    elseif nb == 92 then
                        pos = pos + 2
                    elseif nb == 123 then
                        pos = pos + 1
                        local inner, err = scanBalancedExprInBacktick(line)
                        if not inner then return nil, err end
                    else
                        if nb == 10 or nb == 13 then line = line + 1 end
                        pos = pos + 1
                    end
                end
            elseif b == 45 and sbyte(source, pos + 1) == 45 then
                local eq_c, open_end = checkLongBracket(pos + 2)
                if eq_c then
                    local span, next_p = scanLongBracketSpan(pos, eq_c, open_end)
                    if not span then return nil, "Syntax error at line " .. line .. ": unfinished long comment" end
                    pos = next_p
                else
                    local eol = sfind(source, "[\r\n]", pos + 2)
                    pos = eol or (len + 1)
                end
            elseif b == 91 then
                local eq_c, open_end = checkLongBracket(pos)
                if eq_c then
                    local span, next_p = scanLongBracketSpan(pos, eq_c, open_end)
                    if not span then return nil, "Syntax error at line " .. line .. ": unfinished long string" end
                    pos = next_p
                else
                    pos = pos + 1
                end
            else
                pos = pos + 1
            end
        end
        return nil, "Syntax error at line " .. start_line .. ": unfinished backtick interpolation"
    end

    local function scanBacktickString(start_line)
        pos = pos + 1 -- consume opening '`'
        local parts = {}
        local nparts = 0
        local lit_buf = {}
        local nlit = 0

        local function flushLit()
            if nlit > 0 then
                nparts = nparts + 1
                parts[nparts] = { kind = "lit", val = tconcat(lit_buf) }
                lit_buf = {}
                nlit = 0
            end
        end

        while pos <= len do
            local b = sbyte(source, pos)
            if b == 96 then -- closing '`'
                pos = pos + 1
                flushLit()
                if nparts == 0 then
                    return '""'
                elseif nparts == 1 and parts[1].kind == "lit" then
                    return quoteLuaString(parts[1].val)
                elseif nparts == 1 and parts[1].kind == "expr" then
                    return parts[1].code
                else
                    local joined = {}
                    for i = 1, nparts do
                        if parts[i].kind == "lit" then
                            joined[i] = quoteLuaString(parts[i].val)
                        else
                            joined[i] = parts[i].code
                        end
                    end
                    return "(" .. tconcat(joined, " .. ") .. ")"
                end
            elseif b == 123 then -- '{' interpolation
                flushLit()
                pos = pos + 1
                local expr_src, err = scanBalancedExprInBacktick(line)
                if not expr_src then
                    return nil, err
                end
                if sfind(expr_src, "^[%s]*$") then
                    return nil, "Syntax error at line " .. line .. ": empty backtick interpolation"
                end
                local ok, transpiled_expr = transpileInternal(expr_src)
                if not ok then
                    return nil, transpiled_expr
                end
                nparts = nparts + 1
                parts[nparts] = { kind = "expr", code = "tostring((" .. transpiled_expr .. "))" }
            elseif b == 92 then -- '\' escape inside backtick
                pos = pos + 1
                if pos > len then
                    return nil, "Syntax error at line " .. start_line .. ": unfinished backtick string"
                end
                local esc = sbyte(source, pos)
                if esc == 96 then -- \`
                    nlit = nlit + 1; lit_buf[nlit] = "`"; pos = pos + 1
                elseif esc == 123 then -- \{
                    nlit = nlit + 1; lit_buf[nlit] = "{"; pos = pos + 1
                elseif esc == 92 then -- \\
                    nlit = nlit + 1; lit_buf[nlit] = "\\"; pos = pos + 1
                elseif esc == 110 then -- \n
                    nlit = nlit + 1; lit_buf[nlit] = "\n"; pos = pos + 1
                elseif esc == 114 then -- \r
                    nlit = nlit + 1; lit_buf[nlit] = "\r"; pos = pos + 1
                elseif esc == 116 then -- \t
                    nlit = nlit + 1; lit_buf[nlit] = "\t"; pos = pos + 1
                elseif esc == 97 then -- \a
                    nlit = nlit + 1; lit_buf[nlit] = "\a"; pos = pos + 1
                elseif esc == 98 then -- \b
                    nlit = nlit + 1; lit_buf[nlit] = "\b"; pos = pos + 1
                elseif esc == 102 then -- \f
                    nlit = nlit + 1; lit_buf[nlit] = "\f"; pos = pos + 1
                elseif esc == 118 then -- \v
                    nlit = nlit + 1; lit_buf[nlit] = "\v"; pos = pos + 1
                elseif esc == 34 then -- \"
                    nlit = nlit + 1; lit_buf[nlit] = '"'; pos = pos + 1
                elseif esc == 39 then -- \'
                    nlit = nlit + 1; lit_buf[nlit] = "'"; pos = pos + 1
                elseif esc == 10 or esc == 13 then
                    local nxt = sbyte(source, pos + 1)
                    if (esc == 13 and nxt == 10) or (esc == 10 and nxt == 13) then
                        pos = pos + 2
                    else
                        pos = pos + 1
                    end
                    line = line + 1
                    nlit = nlit + 1; lit_buf[nlit] = "\n"
                elseif esc == 117 and sbyte(source, pos + 1) == 123 then -- \u{...}
                    local close_brace = sfind(source, "}", pos + 2, true)
                    if close_brace then
                        local hex = ssub(source, pos + 2, close_brace - 1)
                        if #hex >= 1 and sfind(hex, "^[0-9a-fA-F]+$") then
                            local cp = tonumber(hex, 16)
                            local utf8_raw = cp and encodeUtf8Bytes(cp)
                            if not utf8_raw then
                                return nil, "Syntax error at line " .. line .. ": invalid Unicode escape"
                            end
                            nlit = nlit + 1; lit_buf[nlit] = utf8_raw
                            pos = close_brace + 1
                        else
                            nlit = nlit + 1; lit_buf[nlit] = "u"; pos = pos + 1
                        end
                    else
                        nlit = nlit + 1; lit_buf[nlit] = "u"; pos = pos + 1
                    end
                elseif esc >= 48 and esc <= 57 then
                    local val = esc - 48
                    pos = pos + 1
                    for _ = 1, 2 do
                        local d = sbyte(source, pos)
                        if d and d >= 48 and d <= 57 then
                            val = val * 10 + (d - 48)
                            pos = pos + 1
                        else
                            break
                        end
                    end
                    if val > 255 then
                        return nil, "Syntax error at line " .. line .. ": escape sequence too large"
                    end
                    nlit = nlit + 1; lit_buf[nlit] = schar(val)
                else
                    nlit = nlit + 1; lit_buf[nlit] = schar(esc); pos = pos + 1
                end
            elseif b == 10 or b == 13 then
                local b2 = sbyte(source, pos + 1)
                if (b == 13 and b2 == 10) or (b == 10 and b2 == 13) then
                    pos = pos + 2
                else
                    pos = pos + 1
                end
                line = line + 1
                nlit = nlit + 1; lit_buf[nlit] = "\n"
            else
                nlit = nlit + 1; lit_buf[nlit] = schar(b)
                pos = pos + 1
            end
        end

        return nil, "Syntax error at line " .. start_line .. ": unfinished backtick string"
    end

    while pos <= len do
        local b = sbyte(source, pos)

        if IS_SPACE[b] then
            local ws_start = pos
            local ws_line = line
            while pos <= len and IS_SPACE[sbyte(source, pos)] do
                local wb = sbyte(source, pos)
                if wb == 10 or wb == 13 then
                    line = line + 1
                    local wb2 = sbyte(source, pos + 1)
                    if (wb == 13 and wb2 == 10) or (wb == 10 and wb2 == 13) then
                        pos = pos + 2
                    else
                        pos = pos + 1
                    end
                else
                    pos = pos + 1
                end
            end
            pushTok("ws", ssub(source, ws_start, pos - 1), ws_line)
        elseif b == 45 and sbyte(source, pos + 1) == 45 then
            local start_line = line
            local eq_c, open_end = checkLongBracket(pos + 2)
            if eq_c then
                local span, next_p = scanLongBracketSpan(pos, eq_c, open_end)
                if not span then
                    return nil, "Syntax error at line " .. start_line .. ": unfinished long comment"
                end
                pos = next_p
                pushTok("comment", span, start_line)
            else
                local eol = sfind(source, "[\r\n]", pos + 2)
                local stop_p = eol and (eol - 1) or len
                pushTok("comment", ssub(source, pos, stop_p), start_line)
                pos = stop_p + 1
            end
        elseif b == 91 then
            local start_line = line
            local eq_c, open_end = checkLongBracket(pos)
            if eq_c then
                local span, next_p = scanLongBracketSpan(pos, eq_c, open_end)
                if not span then
                    return nil, "Syntax error at line " .. start_line .. ": unfinished long string"
                end
                pos = next_p
                pushTok("long_string", span, start_line)
            else
                pushTok("punct", "[", start_line)
                pos = pos + 1
            end
        elseif b == 34 or b == 39 then
            local start_line = line
            local raw_lit, err = scanQuotedSpan(b, start_line)
            if not raw_lit then return nil, err end
            local rewritten, rerr = rewriteQuotedString(raw_lit)
            if not rewritten then
                return nil, "Syntax error at line " .. start_line .. ": " .. rerr
            end
            pushTok("string", rewritten, start_line)
        elseif b == 96 then -- '`' backtick interpolation
            local start_line = line
            local lowered, err = scanBacktickString(start_line)
            if not lowered then return nil, err end
            pushTok("backtick", lowered, start_line)
        elseif IS_DIGIT[b] or (b == 46 and IS_DIGIT[sbyte(source, pos + 1) or -1]) then
            local start_pos = pos
            local start_line = line
            local b2 = sbyte(source, pos + 1)
            local is_hex = (b == 48) and (b2 == 120 or b2 == 88)
            local is_bin = (b == 48) and (b2 == 98 or b2 == 66)
            if is_hex or is_bin then
                pos = pos + 2
                while pos <= len do
                    local c = sbyte(source, pos)
                    if c == 46 and sbyte(source, pos + 1) == 46 then
                        break
                    elseif IS_ALNUM[c] or c == 46 then
                        pos = pos + 1
                    else
                        break
                    end
                end
            else
                while pos <= len do
                    local c = sbyte(source, pos)
                    if c == 101 or c == 69 then
                        pos = pos + 1
                        local nxt = sbyte(source, pos)
                        if nxt == 43 or nxt == 45 then
                            pos = pos + 1
                        end
                    elseif c == 46 and sbyte(source, pos + 1) == 46 then
                        -- stop before '..' operator
                        break
                    elseif IS_ALNUM[c] or c == 46 then
                        pos = pos + 1
                    else
                        break
                    end
                end
            end
            local raw = ssub(source, start_pos, pos - 1)
            local normalized = raw
            if is_bin then
                local clean = raw:gsub("_", "")
                local bin_digits = clean:match("^0[bB]([01]+)$")
                if bin_digits then
                    normalized = parseBinaryLiteral(bin_digits)
                end
            elseif is_hex then
                local clean = raw:gsub("_", "")
                if clean:match("^0[xX][0-9a-fA-F]+$") then
                    normalized = clean
                end
            else
                local clean = raw:gsub("_", "")
                if clean:match("^[0-9]+%.?[0-9]*$") or clean:match("^[0-9]+%.?[0-9]*[eE][+-]?[0-9]+$")
                   or clean:match("^%.[0-9]+$") or clean:match("^%.[0-9]+[eE][+-]?[0-9]+$") then
                    normalized = clean
                end
            end
            pushTok("number", normalized, start_line)
        elseif IS_ALPHA[b] then
            local start_pos = pos
            local start_line = line
            pos = pos + 1
            while pos <= len and IS_ALNUM[sbyte(source, pos)] do
                pos = pos + 1
            end
            pushTok("ident", ssub(source, start_pos, pos - 1), start_line)
        else
            local start_line = line
            local two = ssub(source, pos, pos + 1)
            local three = ssub(source, pos, pos + 2)
            if three == "..." or three == "..=" then
                pushTok("punct", three, start_line)
                pos = pos + 3
            elseif two == ".." or two == "==" or two == "~=" or two == "<=" or two == ">="
                or two == "+=" or two == "-=" or two == "*=" or two == "/="
                or two == "%=" or two == "^=" or two == "::" or two == "->" then
                pushTok("punct", two, start_line)
                pos = pos + 2
            else
                pushTok("punct", ssub(source, pos, pos), start_line)
                pos = pos + 1
            end
        end
    end

    pushTok("<eof>", "<eof>", line)
    return tokens
end

-- Build index map of non-trivia tokens (excluding ws and comment)
local function buildCodeIndex(tokens)
    local code = {}
    local n = 0
    for i = 1, #tokens do
        local k = tokens[i].kind
        if k ~= "ws" and k ~= "comment" then
            n = n + 1
            code[n] = i
        end
    end
    return code
end

local function tokAt(tokens, code, ci)
    local ti = code[ci]
    return ti and tokens[ti] or nil
end

local function clearTokenRange(tokens, code, ci_start, ci_end)
    for ci = ci_start, ci_end do
        local t = tokens[code[ci]]
        if t and t.kind ~= "<eof>" then
            t.kind = "ws"
            t.text = ""
        end
    end
end

local function skipBalanced(tokens, code, ci, open_ch, close_ch)
    local depth = 0
    local n = #code
    while ci <= n do
        local t = tokens[code[ci]]
        if t.kind == "<eof>" then return ci end
        if t.text == open_ch then
            depth = depth + 1
        elseif t.text == close_ch then
            depth = depth - 1
            if depth == 0 then
                return ci + 1
            end
        end
        ci = ci + 1
    end
    return ci
end

local ANGLE_ABORT = {
    ["then"] = true, ["do"] = true, ["end"] = true, ["else"] = true, ["elseif"] = true,
    ["until"] = true, ["local"] = true, ["return"] = true, ["if"] = true, ["while"] = true,
    ["for"] = true, ["repeat"] = true, [";"] = true, ["<eof>"] = true,
}

local function trySkipAngleGenerics(tokens, code, ci)
    local t = tokAt(tokens, code, ci)
    if not t or t.text ~= "<" then return ci, false end
    local scan = ci + 1
    local angle_depth = 1
    local paren_depth = 0
    local brace_depth = 0
    local bracket_depth = 0
    local n = #code
    while scan <= n do
        local st = tokens[code[scan]]
        if st.kind == "<eof>" then return ci, false end
        local txt = st.text
        if txt == "(" then paren_depth = paren_depth + 1
        elseif txt == ")" then
            if paren_depth == 0 then return ci, false end
            paren_depth = paren_depth - 1
        elseif txt == "{" then brace_depth = brace_depth + 1
        elseif txt == "}" then
            if brace_depth == 0 then return ci, false end
            brace_depth = brace_depth - 1
        elseif txt == "[" then bracket_depth = bracket_depth + 1
        elseif txt == "]" then
            if bracket_depth == 0 then return ci, false end
            bracket_depth = bracket_depth - 1
        elseif paren_depth == 0 and brace_depth == 0 and bracket_depth == 0 then
            if txt == "<" then
                angle_depth = angle_depth + 1
            elseif txt == ">" then
                angle_depth = angle_depth - 1
                if angle_depth == 0 then
                    return scan + 1, true
                end
            elseif ANGLE_ABORT[txt] or txt == "=" then
                return ci, false
            end
        end
        scan = scan + 1
    end
    return ci, false
end

local skipTypeExpr

local function skipTypeAtom(tokens, code, ci)
    local t = tokAt(tokens, code, ci)
    if not t or t.kind == "<eof>" then return ci end

    if t.text == "<" then
        local next_ci, ok = trySkipAngleGenerics(tokens, code, ci)
        if not ok then return ci end
        ci = next_ci
        t = tokAt(tokens, code, ci)
        if not t then return ci end
    end

    if t.kind == "ident" and t.text == "typeof" and tokAt(tokens, code, ci + 1) and tokAt(tokens, code, ci + 1).text == "(" then
        ci = skipBalanced(tokens, code, ci + 1, "(", ")")
    elseif t.text == "{" then
        ci = skipBalanced(tokens, code, ci, "{", "}")
    elseif t.text == "(" then
        ci = skipBalanced(tokens, code, ci, "(", ")")
        local nt = tokAt(tokens, code, ci)
        if nt and nt.text == "->" then
            ci = skipTypeExpr(tokens, code, ci + 1)
        end
    elseif t.kind == "ident" then
        ci = ci + 1
        while tokAt(tokens, code, ci) and tokAt(tokens, code, ci).text == "."
              and tokAt(tokens, code, ci + 1) and tokAt(tokens, code, ci + 1).kind == "ident" do
            ci = ci + 2
        end
        if tokAt(tokens, code, ci) and tokAt(tokens, code, ci).text == "<" then
            local next_ci, ok = trySkipAngleGenerics(tokens, code, ci)
            if ok then ci = next_ci end
        end
    elseif t.kind == "string" or t.kind == "long_string" then
        ci = ci + 1
    else
        return ci
    end

    while tokAt(tokens, code, ci) and tokAt(tokens, code, ci).text == "?" do
        ci = ci + 1
    end
    return ci
end

skipTypeExpr = function(tokens, code, ci)
    local t = tokAt(tokens, code, ci)
    if not t then return ci end
    if t.text == "|" or t.text == "&" then
        ci = ci + 1
    end
    local after = skipTypeAtom(tokens, code, ci)
    if after == ci then return ci end
    ci = after
    while tokAt(tokens, code, ci) and (tokAt(tokens, code, ci).text == "|" or tokAt(tokens, code, ci).text == "&") do
        ci = ci + 1
        local nxt = skipTypeAtom(tokens, code, ci)
        if nxt == ci then break end
        ci = nxt
    end
    return ci
end

local TYPE_DECL_INVALID_PREV = {
    ["."] = true, [":"] = true, ["="] = true, [","] = true,
    ["("] = true, ["{"] = true, ["["] = true,
    ["local"] = true, ["function"] = true, ["return"] = true,
}

local function stripLuauTypes(tokens)
    local code = buildCodeIndex(tokens)
    local n = #code
    local ci = 1

    while ci <= n do
        local t = tokens[code[ci]]
        if t.kind == "<eof>" then break end

        local prev_t = (ci > 1) and tokens[code[ci - 1]] or nil
        local prev_txt = prev_t and prev_t.text or nil

        -- 1. [export] type Name[<...>] = TypeExpr [;]
        local is_export_type = (t.kind == "ident" and t.text == "export"
            and tokAt(tokens, code, ci + 1) and tokAt(tokens, code, ci + 1).kind == "ident"
            and tokAt(tokens, code, ci + 1).text == "type")
        local is_plain_type = (t.kind == "ident" and t.text == "type")

        if (is_export_type or is_plain_type) and not (prev_txt and TYPE_DECL_INVALID_PREV[prev_txt]) then
            local name_ci = is_export_type and (ci + 2) or (ci + 1)
            local name_t = tokAt(tokens, code, name_ci)
            if name_t and name_t.kind == "ident" then
                local after_name = name_ci + 1
                if tokAt(tokens, code, after_name) and tokAt(tokens, code, after_name).text == "<" then
                    local g_end, ok = trySkipAngleGenerics(tokens, code, after_name)
                    if ok then after_name = g_end end
                end
                local eq_t = tokAt(tokens, code, after_name)
                if eq_t and eq_t.text == "=" then
                    local type_end = skipTypeExpr(tokens, code, after_name + 1)
                    if tokAt(tokens, code, type_end) and tokAt(tokens, code, type_end).text == ";" then
                        type_end = type_end + 1
                    end
                    clearTokenRange(tokens, code, ci, type_end - 1)
                    ci = type_end
                else
                    ci = ci + 1
                end
            else
                ci = ci + 1
            end

        -- 2. Type cast :: TypeExpr
        elseif t.text == "::" then
            local type_end = skipTypeExpr(tokens, code, ci + 1)
            clearTokenRange(tokens, code, ci, type_end - 1)
            ci = type_end

        -- 3. Function signature annotations: function [name] [<...>](params): ReturnType
        elseif t.kind == "ident" and t.text == "function" then
            local scan = ci + 1
            if tokAt(tokens, code, scan) and tokAt(tokens, code, scan).kind == "ident" then
                scan = scan + 1
                while tokAt(tokens, code, scan) and tokAt(tokens, code, scan).text == "."
                      and tokAt(tokens, code, scan + 1) and tokAt(tokens, code, scan + 1).kind == "ident" do
                    scan = scan + 2
                end
                if tokAt(tokens, code, scan) and tokAt(tokens, code, scan).text == ":"
                   and tokAt(tokens, code, scan + 1) and tokAt(tokens, code, scan + 1).kind == "ident" then
                    scan = scan + 2
                end
            end
            if tokAt(tokens, code, scan) and tokAt(tokens, code, scan).text == "<" then
                local g_end, ok = trySkipAngleGenerics(tokens, code, scan)
                if ok then
                    clearTokenRange(tokens, code, scan, g_end - 1)
                    scan = g_end
                end
            end
            if tokAt(tokens, code, scan) and tokAt(tokens, code, scan).text == "(" then
                scan = scan + 1
                while scan <= n do
                    local pt = tokAt(tokens, code, scan)
                    if not pt or pt.kind == "<eof>" then break end
                    if pt.text == ")" then
                        scan = scan + 1
                        break
                    end
                    if pt.kind == "ident" or pt.text == "..." then
                        scan = scan + 1
                        if tokAt(tokens, code, scan) and tokAt(tokens, code, scan).text == ":" then
                            local type_end = skipTypeExpr(tokens, code, scan + 1)
                            clearTokenRange(tokens, code, scan, type_end - 1)
                            scan = type_end
                        end
                    else
                        scan = scan + 1
                    end
                    if tokAt(tokens, code, scan) and tokAt(tokens, code, scan).text == "," then
                        scan = scan + 1
                    end
                end
                if tokAt(tokens, code, scan) and tokAt(tokens, code, scan).text == ":" then
                    local ret_end = skipTypeExpr(tokens, code, scan + 1)
                    clearTokenRange(tokens, code, scan, ret_end - 1)
                    scan = ret_end
                end
            end
            ci = scan

        -- 4. local name[: Type] (, name[: Type])*
        elseif t.kind == "ident" and t.text == "local" then
            local nxt = tokAt(tokens, code, ci + 1)
            if nxt and nxt.text == "function" then
                ci = ci + 1 -- handled on next iteration by branch 3
            else
                local scan = ci + 1
                while scan <= n and tokAt(tokens, code, scan) and tokAt(tokens, code, scan).kind == "ident" do
                    scan = scan + 1
                    if tokAt(tokens, code, scan) and tokAt(tokens, code, scan).text == ":" then
                        local type_end = skipTypeExpr(tokens, code, scan + 1)
                        clearTokenRange(tokens, code, scan, type_end - 1)
                        scan = type_end
                    end
                    if tokAt(tokens, code, scan) and tokAt(tokens, code, scan).text == "," then
                        scan = scan + 1
                    else
                        break
                    end
                end
                ci = scan
            end

        -- 5. for name[: Type] (, name[: Type])* (= | in)
        elseif t.kind == "ident" and t.text == "for" then
            local scan = ci + 1
            while scan <= n and tokAt(tokens, code, scan) and tokAt(tokens, code, scan).kind == "ident" do
                scan = scan + 1
                if tokAt(tokens, code, scan) and tokAt(tokens, code, scan).text == ":" then
                    local type_end = skipTypeExpr(tokens, code, scan + 1)
                    clearTokenRange(tokens, code, scan, type_end - 1)
                    scan = type_end
                end
                if tokAt(tokens, code, scan) and tokAt(tokens, code, scan).text == "," then
                    scan = scan + 1
                else
                    break
                end
            end
            ci = scan

        else
            ci = ci + 1
        end
    end
end

-- Helper to serialize a range of original tokens [ti_start, ti_end]
local function joinTokens(tokens, ti_start, ti_end)
    local buf = {}
    local nb = 0
    for ti = ti_start, ti_end do
        local txt = tokens[ti].text
        if txt ~= "" then
            nb = nb + 1
            buf[nb] = txt
        end
    end
    return tconcat(buf)
end

-- Scan a single Lua/Luau expression in code-token space starting at ci, returning ci_after_expr
local scanExprEnd

local LUA_KEYWORDS = {
    ["and"]=true, ["break"]=true, ["do"]=true, ["else"]=true, ["elseif"]=true,
    ["end"]=true, ["false"]=true, ["for"]=true, ["function"]=true, ["if"]=true,
    ["in"]=true, ["local"]=true, ["nil"]=true, ["not"]=true, ["or"]=true,
    ["repeat"]=true, ["return"]=true, ["then"]=true, ["true"]=true, ["until"]=true, ["while"]=true,
}

local function skipStatementBlock(tokens, code, ci)
    -- Called right after 'function' (after params or before '('), 'do', 'then', or 'repeat'
    local depth = 1
    local n = #code
    while ci <= n do
        local t = tokens[code[ci]]
        if t.kind == "<eof>" then return ci end
        local txt = t.text
        if txt == "function" or txt == "if" or txt == "do" or txt == "repeat" then
            -- Note: inside statement blocks, 'if' could only be an expr if preceded by EXPR_BEFORE_IF
            local pt = (ci > 1) and tokens[code[ci - 1]] or nil
            if txt == "if" and pt and EXPR_BEFORE_IF[pt.text] then
                -- expression if inside block: skip via scanExprEnd
                ci = scanExprEnd(tokens, code, ci)
            else
                depth = depth + 1
                ci = ci + 1
            end
        elseif txt == "end" or txt == "until" then
            depth = depth - 1
            ci = ci + 1
            if depth == 0 then
                if txt == "until" then
                    ci = scanExprEnd(tokens, code, ci)
                end
                return ci
            end
        else
            ci = ci + 1
        end
    end
    return ci
end

local function scanAtomAndSuffixes(tokens, code, ci)
    local t = tokAt(tokens, code, ci)
    if not t or t.kind == "<eof>" then return ci end

    while t and UNOPS[t.text] do
        ci = ci + 1
        t = tokAt(tokens, code, ci)
    end
    if not t or t.kind == "<eof>" then return ci end

    local is_prefix_exp = false
    if t.text == "(" then
        ci = skipBalanced(tokens, code, ci, "(", ")")
        is_prefix_exp = true
    elseif t.text == "{" then
        ci = skipBalanced(tokens, code, ci, "{", "}")
    elseif t.kind == "ident" and not LUA_KEYWORDS[t.text] then
        ci = ci + 1
        is_prefix_exp = true
    elseif t.kind == "number" or t.kind == "string" or t.kind == "long_string" or t.kind == "backtick"
        or t.text == "nil" or t.text == "true" or t.text == "false" or t.text == "..." then
        ci = ci + 1
    elseif t.text == "function" then
        ci = ci + 1
        if tokAt(tokens, code, ci) and tokAt(tokens, code, ci).text == "(" then
            ci = skipBalanced(tokens, code, ci, "(", ")")
        end
        ci = skipStatementBlock(tokens, code, ci)
    elseif t.text == "if" then
        -- if cond then e1 [elseif cond2 then e2]* else e3
        ci = scanExprEnd(tokens, code, ci + 1) -- cond
        if tokAt(tokens, code, ci) and tokAt(tokens, code, ci).text == "then" then
            ci = scanExprEnd(tokens, code, ci + 1) -- e1
        end
        while tokAt(tokens, code, ci) and tokAt(tokens, code, ci).text == "elseif" do
            ci = scanExprEnd(tokens, code, ci + 1)
            if tokAt(tokens, code, ci) and tokAt(tokens, code, ci).text == "then" then
                ci = scanExprEnd(tokens, code, ci + 1)
            end
        end
        if tokAt(tokens, code, ci) and tokAt(tokens, code, ci).text == "else" then
            ci = scanExprEnd(tokens, code, ci + 1)
        end
        return ci
    else
        return ci
    end

    if is_prefix_exp then
        while true do
            local st = tokAt(tokens, code, ci)
            if not st or st.kind == "<eof>" then break end
            if st.text == "." and tokAt(tokens, code, ci + 1) and tokAt(tokens, code, ci + 1).kind == "ident" then
                ci = ci + 2
            elseif st.text == "[" then
                ci = skipBalanced(tokens, code, ci, "[", "]")
            elseif st.text == ":" and tokAt(tokens, code, ci + 1) and tokAt(tokens, code, ci + 1).kind == "ident" then
                ci = ci + 2
                local argt = tokAt(tokens, code, ci)
                if argt and argt.text == "(" then
                    ci = skipBalanced(tokens, code, ci, "(", ")")
                elseif argt and argt.text == "{" then
                    ci = skipBalanced(tokens, code, ci, "{", "}")
                elseif argt and (argt.kind == "string" or argt.kind == "long_string" or argt.kind == "backtick") then
                    ci = ci + 1
                end
            elseif st.text == "(" then
                -- Do not consume '(' on a new line if it looks like a new statement (e.g. x = f\n(a)())
                local prev_tok = tokAt(tokens, code, ci - 1)
                if prev_tok and st.line ~= prev_tok.line then
                    break
                end
                ci = skipBalanced(tokens, code, ci, "(", ")")
            elseif st.text == "{" then
                ci = skipBalanced(tokens, code, ci, "{", "}")
            elseif st.kind == "string" or st.kind == "long_string" or st.kind == "backtick" then
                ci = ci + 1
            else
                break
            end
        end
    end

    return ci
end

scanExprEnd = function(tokens, code, ci)
    local nxt = scanAtomAndSuffixes(tokens, code, ci)
    if nxt == ci then return ci end
    ci = nxt
    while true do
        local op_t = tokAt(tokens, code, ci)
        if not op_t or not BINOPS[op_t.text] then
            break
        end
        local rhs_start = ci + 1
        local rhs_end = scanAtomAndSuffixes(tokens, code, rhs_start)
        if rhs_end == rhs_start then
            break
        end
        ci = rhs_end
    end
    return ci
end

local function lowerIfExpressions(tokens)
    -- Iteratively rewrite the innermost/first 'if' expression until none remain
    local changed = true
    while changed do
        changed = false
        local code = buildCodeIndex(tokens)
        local n = #code
        for ci = 1, n do
            local t = tokens[code[ci]]
            if t.kind == "<eof>" then break end
            if t.text == "if" then
                local prev_t = (ci > 1) and tokens[code[ci - 1]] or nil
                if prev_t and EXPR_BEFORE_IF[prev_t.text] then
                    -- Parse condition, then-branch, elseif-branches, else-branch
                    local cur = ci + 1
                    local cond1_end = scanExprEnd(tokens, code, cur)
                    local then_t = tokAt(tokens, code, cond1_end)
                    if then_t and then_t.text == "then" then
                        -- Check if a nested if-expr exists inside cond or branches; if we build from sub-ranges,
                        -- we lower outer structure only if inner sub-ranges have no unlowered if-exprs, OR
                        -- simply parse all branches and recursively lower inner if-exprs via transpileTokens!
                        local branches = {}
                        local cond1_src = joinTokens(tokens, code[cur], code[cond1_end - 1])
                        cur = cond1_end + 1
                        local e1_end = scanExprEnd(tokens, code, cur)
                        local e1_src = joinTokens(tokens, code[cur], code[e1_end - 1])
                        branches[#branches + 1] = { cond = cond1_src, val = e1_src }
                        cur = e1_end

                        while tokAt(tokens, code, cur) and tokAt(tokens, code, cur).text == "elseif" do
                            cur = cur + 1
                            local c_end = scanExprEnd(tokens, code, cur)
                            local c_src = joinTokens(tokens, code[cur], code[c_end - 1])
                            if tokAt(tokens, code, c_end) and tokAt(tokens, code, c_end).text == "then" then
                                cur = c_end + 1
                                local v_end = scanExprEnd(tokens, code, cur)
                                local v_src = joinTokens(tokens, code[cur], code[v_end - 1])
                                branches[#branches + 1] = { cond = c_src, val = v_src }
                                cur = v_end
                            else
                                break
                            end
                        end

                        if tokAt(tokens, code, cur) and tokAt(tokens, code, cur).text == "else" then
                            cur = cur + 1
                            local else_end = scanExprEnd(tokens, code, cur)
                            if else_end > cur then
                                local else_src = joinTokens(tokens, code[cur], code[else_end - 1])
                                local ok_e, else_t = transpileInternal(else_src)
                                local acc = ok_e and else_t or else_src
                                for bi = #branches, 1, -1 do
                                    local ok_c, lc = transpileInternal(branches[bi].cond)
                                    local ok_v, lv = transpileInternal(branches[bi].val)
                                    local c_str = ok_c and lc or branches[bi].cond
                                    local v_str = ok_v and lv or branches[bi].val
                                    acc = "((" .. c_str .. ") and {(" .. v_str .. ")} or {(" .. acc .. ")})[1]"
                                end
                                clearTokenRange(tokens, code, ci, else_end - 1)
                                tokens[code[ci]].kind = "punct"
                                tokens[code[ci]].text = acc
                                changed = true
                                break
                            end
                        end
                    end
                end
            end
        end
    end
end

local function lowerCompoundAssignments(tokens)
    local changed = true
    while changed do
        changed = false
        local code = buildCodeIndex(tokens)
        local n = #code
        for ci = 1, n do
            local t = tokens[code[ci]]
            if t.kind == "<eof>" then break end
            local bin_op = COMPOUND_OPS[t.text]
            if bin_op and ci >= 2 then
                -- Walk backwards from ci - 1 to find LHS lvalue start
                local l_end = ci - 1
                local l_start = l_end
                local p = l_end
                local valid_lhs = true
                local has_call_in_lhs = false
                local last_access_kind = "var" -- "var", "field", "index"
                local last_base_end = nil
                local last_key_start, last_key_end = nil, nil

                while p >= 1 do
                    local pt = tokens[code[p]]
                    if pt.kind == "ident" then
                        local prev = (p > 1) and tokens[code[p - 1]] or nil
                        if prev and (prev.text == "." or prev.text == ":") then
                            if not last_base_end then
                                last_access_kind = "field"
                                last_base_end = p - 2
                                last_key_start = p
                                last_key_end = p
                            end
                            p = p - 2
                        else
                            l_start = p
                            break
                        end
                    elseif pt.text == "]" then
                        -- Find matching '[' backwards
                        local depth = 1
                        local k = p - 1
                        while k >= 1 and depth > 0 do
                            local kt = tokens[code[k]]
                            if kt.text == "]" then depth = depth + 1
                            elseif kt.text == "[" then depth = depth - 1
                            elseif kt.text == "(" then has_call_in_lhs = true
                            end
                            k = k - 1
                        end
                        if depth ~= 0 then valid_lhs = false; break end
                        local open_ci = k + 1
                        if not last_base_end then
                            last_access_kind = "index"
                            last_base_end = open_ci - 1
                            last_key_start = open_ci + 1
                            last_key_end = p - 1
                        end
                        p = open_ci - 1
                    elseif pt.text == ")" then
                        -- e.g. (t).x += 1 or getObj().x += 1
                        has_call_in_lhs = true
                        local depth = 1
                        local k = p - 1
                        while k >= 1 and depth > 0 do
                            local kt = tokens[code[k]]
                            if kt.text == ")" then depth = depth + 1
                            elseif kt.text == "(" then depth = depth - 1
                            end
                            k = k - 1
                        end
                        if depth ~= 0 then valid_lhs = false; break end
                        local open_ci = k + 1
                        if open_ci == 1 then
                            l_start = 1
                            break
                        end
                        local before_paren = tokens[code[open_ci - 1]]
                        if before_paren.kind == "ident" and not LUA_KEYWORDS[before_paren.text] then
                            p = open_ci - 1
                        else
                            l_start = open_ci
                            break
                        end
                    else
                        valid_lhs = false
                        break
                    end
                end

                if valid_lhs and l_start <= l_end and ci + 1 <= n then
                    local rhs_start = ci + 1
                    local rhs_end = scanExprEnd(tokens, code, rhs_start)
                    if rhs_end > rhs_start then
                        local lhs_src = joinTokens(tokens, code[l_start], code[l_end])
                        local rhs_src = joinTokens(tokens, code[rhs_start], code[rhs_end - 1])
                        local replacement
                        if has_call_in_lhs and last_base_end and last_base_end >= l_start then
                            local base_src = joinTokens(tokens, code[l_start], code[last_base_end])
                            if last_access_kind == "field" then
                                local fld_src = joinTokens(tokens, code[last_key_start], code[last_key_end])
                                replacement = "do local _az_t = " .. base_src .. "; _az_t." .. fld_src
                                    .. " = _az_t." .. fld_src .. " " .. bin_op .. " (" .. rhs_src .. ") end"
                            elseif last_access_kind == "index" then
                                local key_src = joinTokens(tokens, code[last_key_start], code[last_key_end])
                                replacement = "do local _az_t, _az_k = " .. base_src .. ", (" .. key_src
                                    .. "); _az_t[_az_k] = _az_t[_az_k] " .. bin_op .. " (" .. rhs_src .. ") end"
                            end
                        end
                        if not replacement then
                            replacement = lhs_src .. " = " .. lhs_src .. " " .. bin_op .. " (" .. rhs_src .. ")"
                        end
                        clearTokenRange(tokens, code, l_start, rhs_end - 1)
                        tokens[code[l_start]].kind = "punct"
                        tokens[code[l_start]].text = replacement
                        changed = true
                        break
                    end
                end
            end
        end
    end
end

local function lowerLocalConditions(tokens)
    local changed = true
    while changed do
        changed = false
        local code = buildCodeIndex(tokens)
        local n = #code
        for ci = 1, n do
            local t = tokens[code[ci]]
            if t.kind == "<eof>" then break end
            if (t.text == "while" or t.text == "if") and ci + 3 <= n then
                local t1 = tokens[code[ci + 1]]
                local t2 = tokens[code[ci + 2]]
                local t3 = tokens[code[ci + 3]]
                if t1.text == "local" and t2.kind == "ident" and t3.text == "=" then
                    local target_kw = (t.text == "while") and "do" or "then"
                    local rhs_start = ci + 4
                    local rhs_end = scanExprEnd(tokens, code, rhs_start)
                    local end_kw = tokAt(tokens, code, rhs_end)
                    if end_kw and end_kw.text == target_kw then
                        local vname = t2.text
                        local expr_src = joinTokens(tokens, code[rhs_start], code[rhs_end - 1])
                        if t.text == "while" then
                            clearTokenRange(tokens, code, ci, rhs_end)
                            tokens[code[ci]].kind = "punct"
                            tokens[code[ci]].text = "while true do local " .. vname .. " = (" .. expr_src .. "); if not " .. vname .. " then break end "
                            changed = true
                            break
                        else
                            -- Find matching 'end' for this 'if'
                            local blk_end = skipStatementBlock(tokens, code, ci + 1)
                            local end_tok = tokAt(tokens, code, blk_end - 1)
                            if end_tok and end_tok.text == "end" then
                                clearTokenRange(tokens, code, ci, rhs_end)
                                tokens[code[ci]].kind = "punct"
                                tokens[code[ci]].text = "do local " .. vname .. " = (" .. expr_src .. "); if " .. vname .. " then "
                                end_tok.text = "end end"
                                changed = true
                                break
                            end
                        end
                    end
                end
            end
        end
    end
end

transpileInternal = function(source)
    -- Strip line-1 shebang if present while preserving trailing newline
    if ssub(source, 1, 2) == "#!" then
        source = source:gsub("^#![^\r\n]*", "", 1)
    end

    local tokens, err = scanLuauTokens(source)
    if not tokens then
        return false, err
    end

    stripLuauTypes(tokens)
    lowerLocalConditions(tokens)
    lowerIfExpressions(tokens)
    lowerCompoundAssignments(tokens)

    local out = {}
    local n = 0
    for i = 1, #tokens - 1 do -- exclude <eof>
        local txt = tokens[i].text
        if txt ~= "" then
            n = n + 1
            out[n] = txt
        end
    end
    return true, tconcat(out)
end

function LuauTranspiler.transpile(source)
    if type(source) ~= "string" then
        return false, "Source must be a string"
    end
    if sbyte(source, 1) == 27 then
        return false, "Binary chunks are not supported; provide Lua source text"
    end
    return transpileInternal(source)
end

return LuauTranspiler
