-- Clean-room SafeRetryWrapper for AzureVM
-- Replays VM payload on failure without leaking internal branding or marker strings
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)

local RetryWrapper = {}

function RetryWrapper.validate(count)
    if type(count) ~= "number" or count ~= math.floor(count) or count < 0 or count > 100 then
        error("Retry count must be an integer between 0 and 100", 2)
    end
end

function RetryWrapper.wrap(source, count, is_compact)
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

    local err_msg = "\\083\\097\\102\\101\\082\\101\\116\\114\\121\\087\\114\\097\\112\\112\\101\\114\\032\\114\\101\\113\\117\\105\\114\\101\\115\\032\\112\\099\\097\\108\\108\\032\\111\\114\\032\\120\\112\\099\\097\\108\\108"
    local tmpl
    if compact then
        tmpl = "return(function(...)local _tp,_err,_sel=type,error,select local _unp=unpack or(table and table.unpack)local _xc,_pc=xpcall,pcall if _tp(_unp)~='function'then _err('unpack required',0)end if _tp(_xc)~='function' and _tp(_pc)~='function'then _err('" .. err_msg .. "',0)end local function _pck(...)return{n=_sel('#',...),...}end local _a=_pck(...)local function _b(...) " .. source .. " end local _last for _try=1," .. attempts .. " do local function _call()return _b(_unp(_a,1,_a.n))end local _res if _tp(_xc)=='function'then _res=_pck(_xc(_call,function(p)return p end))else _res=_pck(_pc(_call))end if _res[1]then return _unp(_res,2,_res.n)end _last=_res[2] end _err(_last,0)end)(...);"
    else
        tmpl = "return(function(...)\n" ..
            "local _tp,_err,_sel=type,error,select\n" ..
            "local _unp=unpack or(table and table.unpack)\n" ..
            "local _xc,_pc=xpcall,pcall\n" ..
            "if _tp(_unp)~='function'then _err('unpack required',0)end\n" ..
            "if _tp(_xc)~='function' and _tp(_pc)~='function'then\n" ..
            "    _err('" .. err_msg .. "',0)\n" ..
            "end\n" ..
            "local function _pck(...)return{n=_sel('#',...),...}end\n" ..
            "local _a=_pck(...)\n" ..
            "local function _b(...)\n" ..
            source .. "\n" ..
            "end\n" ..
            "local _last\n" ..
            "for _try=1," .. attempts .. " do\n" ..
            "    local function _call()return _b(_unp(_a,1,_a.n))end\n" ..
            "    local _res\n" ..
            "    if _tp(_xc)=='function'then\n" ..
            "        _res=_pck(_xc(_call,function(p)return p end))\n" ..
            "    else\n" ..
            "        _res=_pck(_pc(_call))\n" ..
            "    end\n" ..
            "    if _res[1]then return _unp(_res,2,_res.n)end\n" ..
            "    _last=_res[2]\n" ..
            "end\n" ..
            "_err(_last,0)\n" ..
            "end)(...);\n"
    end

    return tmpl
end

return RetryWrapper
