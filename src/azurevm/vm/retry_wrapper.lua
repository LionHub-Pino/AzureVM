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
    local id_prefixes = { "a", "v", "s" }
    local used = {}
    local function rvar()
        while true do
            local pfx = id_prefixes[prng:range(1, 3)]
            local num = prng:range(10, 999999)
            local id = pfx .. tostring(num)
            if not used[id] then
                used[id] = true
                return id
            end
        end
    end
    local _tp, _err, _sel, _sh, _unp, _xc, _pc, _pck, _a, _b, _last, _try, _call, _res, _fn_p =
        rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar()

    local err_msg_raw = "SafeRetryWrapper requires pcall or xpcall"
    local fn_str_raw  = "function"
    local uq_str_raw  = "unpack required"
    local str_key = prng:range(17, 239)
    local str_step = prng:range(3, 29)
    local function enc_bytes(s, k_off)
        local out = {}
        for i = 1, #s do
            local b = (s:byte(i) + str_key + i * str_step + k_off) % 256
            out[i] = tostring(b)
        end
        return "{" .. table.concat(out, ",") .. "}"
    end
    local _dec, _t_in, _k_in, _o_in, _i_in, _chr = rvar(), rvar(), rvar(), rvar(), rvar(), rvar()
    local dec_fn = string.format(
        'local %s=string.char local function %s(%s,%s)local %s={}for %s=1,#%s do %s[%s]=%s((%s[%s]-%d-%s*%d-%s)%%256)end return table.concat(%s)end',
        _chr, _dec, _t_in, _k_in, _o_in, _i_in, _t_in, _o_in, _i_in, _chr, _t_in, _i_in, str_key, _i_in, str_step, _k_in, _o_in
    )
    local k_fn = prng:range(1, 200)
    local k_uq = prng:range(1, 200)
    local k_er = prng:range(1, 200)
    local fn_str  = string.format('%s(%s,%d)', _dec, enc_bytes(fn_str_raw, k_fn), k_fn)
    local uq_str  = string.format('%s(%s,%d)', _dec, enc_bytes(uq_str_raw, k_uq), k_uq)
    local err_msg = string.format('%s(%s,%d)', _dec, enc_bytes(err_msg_raw, k_er), k_er)
    local wrapped = string.format(
        'return(function(...)local %s,%s,%s=type,error,select %s local %s=%s(35)local %s=unpack or(table and table.unpack)local %s,%s=xpcall,pcall local _s_fn,_s_uq=%s,%s if %s(%s)~=_s_fn then %s(_s_uq,0)end if %s(%s)~=_s_fn and %s(%s)~=_s_fn then %s(%s,0)end local function %s(...)return{n=%s(%s,...),...}end local %s=%s(...)local function %s(...) %s end local %s for %s=1,%d do local function %s()return %s(%s(%s,1,%s.n))end local %s if %s(%s)==_s_fn then %s=%s(%s(%s,function(%s)return %s end))else %s=%s(%s(%s))end if %s[1]then return %s(%s,2,%s.n)end %s=%s[2] end %s(%s,0)end)(...);',
        _tp, _err, _sel, dec_fn, _sh, _chr, _unp, _xc, _pc,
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
