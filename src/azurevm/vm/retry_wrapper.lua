-- Clean-room SafeRetryWrapper for AzureVM
-- Replays VM payload on failure without leaking internal branding or marker strings
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)

local RetryWrapper = {}

function RetryWrapper.validate(count)
    if type(count) ~= "number" or count ~= math.floor(count) or count < 0 or count > 100 then
        error("Retry count must be an integer between 0 and 100", 2)
    end
end

local Seed = require("azurevm.frontend.seed")

function RetryWrapper.wrap(source, count, is_compact, seed_val)
    if type(source) ~= "string" then
        error("Source must be a string", 2)
    end
    count = count or 3
    RetryWrapper.validate(count)
    if count == 0 then
        return source
    end

    local attempts = count + 1
    local compact = (is_compact == true) or (not source:find("[\r\n]"))

    local header, body = nil, source
    local l_hdr, _, l_rest = source:match("^(%-%-%[(=*)%[.-%]%2%])%s*(.*)$")
    if l_hdr then
        header = l_hdr
        body = l_rest
    else
        local s_hdr, s_rest = source:match("^(%-%-[^\r\n]*)[\r\n]+(.*)$")
        if s_hdr then
            header = s_hdr
            body = s_rest
        end
    end

    local body_flat = body:gsub("[\r\n]+", " ")
    local prng = Seed.new(type(seed_val) == "number" and seed_val or 918273)
    local alpha_f = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"
    local alpha_r = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
    local used = {}
    local function rvar()
        while true do
            local len = prng:range(5, 8)
            local p = {}
            local c1 = prng:range(1, #alpha_f)
            p[1] = alpha_f:sub(c1, c1)
            for j = 2, len do
                local cj = prng:range(1, #alpha_r)
                p[j] = alpha_r:sub(cj, cj)
            end
            local id = table.concat(p)
            if not used[id] and id ~= "and" and id ~= "end" and id ~= "for" and id ~= "not" and id ~= "nil" and id ~= "local" and id ~= "while" and id ~= "until" and id ~= "break" and id ~= "false" and id ~= "then" and id ~= "else" and id ~= "elseif" and id ~= "return" and id ~= "function" and id ~= "repeat" then
                used[id] = true
                return id
            end
        end
    end
    local _tp, _err, _sel, _sh, _unp, _xc, _pc, _pck, _a, _b, _last, _try, _call, _res, _fn_p =
        rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar()

    local err_msg = "string.char(83,97,102,101,82,101,116,114,121,87,114,97,112,112,101,114,32,114,101,113,117,105,114,101,115,32,112,99,97,108,108,32,111,114,32,120,112,99,97,108,108)"
    local fn_str  = "string.char(102,117,110,99,116,105,111,110)"
    local uq_str  = "string.char(117,110,112,97,99,107,32,114,101,113,117,105,114,101,100)"
    local wrapped = string.format(
        'return(function(...)local %s,%s,%s=type,error,select local %s=string.char(35)local %s=unpack or(table and table.unpack)local %s,%s=xpcall,pcall local _s_fn,_s_uq=%s,%s if %s(%s)~=_s_fn then %s(_s_uq,0)end if %s(%s)~=_s_fn and %s(%s)~=_s_fn then %s(%s,0)end local function %s(...)return{n=%s(%s,...),...}end local %s=%s(...)local function %s(...) %s end local %s for %s=1,%d do local function %s()return %s(%s(%s,1,%s.n))end local %s if %s(%s)==_s_fn then %s=%s(%s(%s,function(%s)return %s end))else %s=%s(%s(%s))end if %s[1]then return %s(%s,2,%s.n)end %s=%s[2] end %s(%s,0)end)(...);',
        _tp, _err, _sel, _sh, _unp, _xc, _pc,
        fn_str, uq_str,
        _tp, _unp, _err,
        _tp, _xc, _tp, _pc, _err, err_msg,
        _pck, _sel, _sh,
        _a, _pck,
        _b, body_flat,
        _last, _try, attempts,
        _call, _b, _unp, _a, _a,
        _res, _tp, _xc,
        _res, _pck, _xc, _call, _fn_p, _fn_p,
        _res, _pck, _pc, _call,
        _res, _unp, _res, _res,
        _last, _res,
        _err, _last
    )
    local sf_v, su_v = rvar(), rvar()
    wrapped = wrapped:gsub("_s_fn", sf_v):gsub("_s_uq", su_v)

    if compact then
        local out = header and (header .. " " .. wrapped) or wrapped
        return out:gsub("[\r\n]+", "")
    else
        if header then
            return header .. "\n\n" .. wrapped
        else
            return wrapped
        end
    end
end

return RetryWrapper
