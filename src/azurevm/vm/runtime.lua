-- Clean-room Host-Primitive Sealing & Initialization Recovery for AzureVM
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)
-- Never emits plaintext internal branding or error strings in static output.

local Runtime = {}

local function escape_str(s)
    local out = {}
    for i = 1, #s do
        out[i] = string.format("\\%03d", s:byte(i))
    end
    return '"' .. table.concat(out) .. '"'
end

local ERR_PAYLOAD  = escape_str("AzureVM payload integrity check failed")
local ERR_RUNTIME  = escape_str("AzureVM runtime integrity check failed")
local ERR_NO_YIELD = escape_str("AzureVM initializer must not yield")
local ERR_UNAVAIL  = escape_str("AzureVM protected initialization is unavailable")

function Runtime.validate(options)
    local retries = options.InitializationRetries
    if retries == nil then retries = 0 end
    if type(retries) ~= "number" or retries ~= math.floor(retries) or retries < 0 or retries > 2 then
        error("[AzureVM] InitializationRetries must be an integer from 0 to 2", 2)
    end
    if options.RuntimeChecks ~= nil and type(options.RuntimeChecks) ~= "boolean" then
        error("[AzureVM] RuntimeChecks must be a boolean", 2)
    end
    return retries
end

local PRELUDE_TMPL = [=[
local @@T0@@,@@E0@@,@@S0@@=type,error,select
local @@P0@@,@@XP0@@,@@CO0@@=pcall,xpcall,coroutine
local @@SL0@@,@@TL0@@,@@ML0@@=string,table,math
local @@SS0@@=@@T0@@(string)=="table" and string or {}
local @@ST0@@=@@T0@@(table)=="table" and table or {}
local @@SM0@@=@@T0@@(math)=="table" and math or {}
local @@UNP0@@=unpack or @@ST0@@.unpack
local @@BF0@@,@@CF0@@,@@SF0@@,@@GF0@@,@@FF0@@=@@SS0@@.byte,@@SS0@@.char,@@SS0@@.sub,@@SS0@@.gsub,@@SS0@@.find
local @@CAT0@@,@@FLR0@@,@@SMT0@@=@@ST0@@.concat,@@SM0@@.floor,setmetatable
local function @@PK0@@(...)return {n=@@S0@@('#',...),...}end
local function @@CC0@@(@@CB0@@,...)
 if @@T0@@(@@CO0@@)~="table" or @@T0@@(@@CO0@@.create)~="function" or @@T0@@(@@CO0@@.resume)~="function" or @@T0@@(@@CO0@@.status)~="function" then
  return false,@@ERR_UNAVAIL@@
 end
 local @@AG0@@=@@PK0@@(...)
 local @@TH0@@=@@CO0@@.create(function()return @@CB0@@(@@UNP0@@(@@AG0@@,1,@@AG0@@.n))end)
 local @@RS0@@=@@PK0@@(@@CO0@@.resume(@@TH0@@))
 if @@RS0@@[1] and @@CO0@@.status(@@TH0@@)~="dead" then return false,@@ERR_NO_YIELD@@ end
 return @@UNP0@@(@@RS0@@,1,@@RS0@@.n)
end
local pcall=@@T0@@(@@P0@@)=="function" and @@P0@@ or @@CC0@@
local function @@CK0@@()
 if not __CHECKS__ then return end
 local function @@FC0@@()@@E0@@(@@ERR_RUNTIME@@,0)end
 if @@T0@@(@@BF0@@)~="function" or @@T0@@(@@CF0@@)~="function" or @@T0@@(@@SF0@@)~="function" or @@T0@@(@@GF0@@)~="function" or @@T0@@(@@FF0@@)~="function" or @@T0@@(@@CAT0@@)~="function" or @@T0@@(@@FLR0@@)~="function" or @@T0@@(@@SMT0@@)~="function" or @@T0@@(@@UNP0@@)~="function" then @@FC0@@()end
 if @@BF0@@("AZ",1)~=65 or @@CF0@@(65,90)~="AZ" or @@SF0@@("aAZb",2,3)~="AZ" or @@GF0@@("AZ","A","Z")~="ZZ" or @@CAT0@@({"A","Z"})~="AZ" or @@FLR0@@(1.75)~=1 then @@FC0@@()end
 local @@CN0@@=@@SMT0@@({},{__index=function(_,@@K0@@)return @@K0@@ end})
 if @@CN0@@[719]~=719 then @@FC0@@()end
 if type~=@@T0@@ or error~=@@E0@@ or select~=@@S0@@ or @@T0@@(string)~="table" or @@T0@@(table)~="table" or @@T0@@(math)~="table" or string.byte~=@@BF0@@ or string.char~=@@CF0@@ or string.sub~=@@SF0@@ or string.gsub~=@@GF0@@ or string.find~=@@FF0@@ or table.concat~=@@CAT0@@ or math.floor~=@@FLR0@@ or setmetatable~=@@SMT0@@ then @@FC0@@()end
end
local function @@TE0@@(@@V0@@)
 if @@T0@@(@@V0@@)~="string" then return false end
 return @@V0@@:find(@@ERR_PAYLOAD@@,1,true)~=nil or @@V0@@:find(@@ERR_RUNTIME@@,1,true)~=nil or @@V0@@:find(@@ERR_NO_YIELD@@,1,true)~=nil or @@V0@@:find(@@ERR_UNAVAIL@@,1,true)~=nil
end
local function @@RI0@@(@@CB0@@,@@RT0@@)
 local @@LF0@@
 for @@AT0@@=1,@@RT0@@+1 do
  local @@OK0@@,@@VL0@@
  if @@T0@@(@@XP0@@)=="function" then
   @@OK0@@,@@VL0@@=@@XP0@@(@@CB0@@,function(@@PR0@@)return @@PR0@@ end)
  else @@OK0@@,@@VL0@@=pcall(@@CB0@@) end
  if @@OK0@@ then return @@VL0@@ end
  if @@TE0@@(@@VL0@@) then @@E0@@(@@VL0@@,0)end
  @@LF0@@=@@VL0@@
 end
 @@E0@@(@@LF0@@,0)
end
]=]

local KEYS = {
    "T0","E0","S0","P0","XP0","CO0","SL0","TL0","ML0","SS0","ST0","SM0","UNP0",
    "BF0","CF0","SF0","GF0","FF0","CAT0","FLR0","SMT0","PK0","CC0","CB0","AG0",
    "TH0","RS0","CK0","FC0","CN0","K0","TE0","V0","RI0","RT0","LF0","AT0","OK0",
    "VL0","PR0","IR0"
}

function Runtime.wrap(decoder, exports, options, ng, capscheck_export)
    local retries = Runtime.validate(options)
    local map = {
        ERR_PAYLOAD = ERR_PAYLOAD,
        ERR_RUNTIME = ERR_RUNTIME,
        ERR_NO_YIELD = ERR_NO_YIELD,
        ERR_UNAVAIL = ERR_UNAVAIL,
    }
    for i = 1, #KEYS do
        local k = KEYS[i]
        map[k] = ng and ng() or ("_r_" .. k:lower())
    end
    if capscheck_export then
        map.CK0 = capscheck_export
    end
    local prelude = PRELUDE_TMPL:gsub("__CHECKS__", options.RuntimeChecks and "true" or "false")
    prelude = prelude:gsub("@@([A-Z0-9_]+)@@", function(k) return map[k] or ("@@" .. k .. "@@") end)
    local ir0 = map.IR0
    return prelude .. "\nlocal " .. ir0 .. "=" .. map.RI0 .. "(function()\n" .. map.CK0 .. "()\n" .. decoder ..
        "\n" .. map.CK0 .. "()\nreturn {" .. table.concat(exports, ",") .. "}\nend," .. retries .. ")\nlocal " ..
        table.concat(exports, ",") .. "=" .. map.UNP0 .. "(" .. ir0 .. ",1," .. #exports .. ")\n" .. ir0 .. "=nil\n"
end

return Runtime
