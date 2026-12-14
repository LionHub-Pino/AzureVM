-- Clean-room Host-Primitive Sealing & Initialization Recovery for AzureVM
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)
-- Never emits plaintext internal branding or error strings in static output.

local Seed = require("azurevm.frontend.seed")

local Runtime = {}

local RAW_STRS = {
    ERR_PAYLOAD  = "AzureVM payload integrity check failed",
    ERR_RUNTIME  = "AzureVM runtime integrity check failed",
    ERR_NO_YIELD = "AzureVM initializer must not yield",
    ERR_UNAVAIL  = "AzureVM protected initialization is unavailable",
}

local RAW_NEEDLES = {
    "hook", "spy", "dump", "deobf", "extractor",
    "disassembler", "tracer", "profiler", "unluac", "luadec",
}

local RAW_KS = {
    "table", "function", "dead", "AZ", "A", "Z", "aAZb",
    "ZZ", "string", "S", "Lua", "main", "", "suspended",
}

local function encode_str_expr(s, dec_fn, prng, base_k, step_k)
    if s == "" then return '""' end
    local k_off = prng:range(1, 220)
    local out = {}
    for i = 1, #s do
        local b = (s:byte(i) + base_k + i * step_k + k_off) % 256
        out[i] = tostring(b)
    end
    return string.format("%s({%s},%d)", dec_fn, table.concat(out, ","), k_off)
end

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
local @@T0@@,@@E0@@,@@S0@@,@@TS0@@=type,error,select,tostring
local @@P0@@,@@XP0@@,@@CO0@@=pcall,xpcall,coroutine
local @@SL0@@,@@TL0@@,@@ML0@@=string,table,math
local function @@DEC0@@(@@DT0@@,@@DK0@@)local @@DO0@@={}for @@DI1@@=1,#@@DT0@@ do @@DO0@@[@@DI1@@]=@@SL0@@.char((@@DT0@@[@@DI1@@]-__BK__-@@DI1@@*__SK__-@@DK0@@)%256)end return @@TL0@@.concat(@@DO0@@)end
local @@KS0@@=@@KS_INIT@@
local @@SS0@@=@@T0@@(string)==@@KS0@@[1] and string or {}
local @@ST0@@=@@T0@@(table)==@@KS0@@[1] and table or {}
local @@SM0@@=@@T0@@(math)==@@KS0@@[1] and math or {}
local @@UNP0@@=unpack or @@ST0@@.unpack
local @@BF0@@,@@CF0@@,@@SF0@@,@@GF0@@,@@FF0@@=@@SS0@@.byte,@@SS0@@.char,@@SS0@@.sub,@@SS0@@.gsub,@@SS0@@.find
local @@LW0@@,@@DM0@@=@@SS0@@.lower,@@SS0@@.dump
local @@CAT0@@,@@FLR0@@,@@SMT0@@,@@GMT0@@=@@ST0@@.concat,@@SM0@@.floor,setmetatable,getmetatable
local @@DBG0@@=@@T0@@(debug)==@@KS0@@[1] and debug or nil
local @@RE0@@=rawequal
local @@PS0@@=0
local @@SH0@@=@@CF0@@(35)
local function @@PK0@@(...)return {n=@@S0@@(@@SH0@@,...),...}end
local function @@CC0@@(@@CB0@@,...)
 if @@T0@@(@@CO0@@)~=@@KS0@@[1] or @@T0@@(@@CO0@@.create)~=@@KS0@@[2] or @@T0@@(@@CO0@@.resume)~=@@KS0@@[2] or @@T0@@(@@CO0@@.status)~=@@KS0@@[2] then
  return false,@@ERR_UNAVAIL@@
 end
 local @@AG0@@=@@PK0@@(...)
 local @@TH0@@=@@CO0@@.create(function()return @@CB0@@(@@UNP0@@(@@AG0@@,1,@@AG0@@.n))end)
 local @@RS0@@=@@PK0@@(@@CO0@@.resume(@@TH0@@))
 if @@RS0@@[1] and @@CO0@@.status(@@TH0@@)~=@@KS0@@[3] then return false,@@ERR_NO_YIELD@@ end
 return @@UNP0@@(@@RS0@@,1,@@RS0@@.n)
end
local pcall=@@T0@@(@@P0@@)==@@KS0@@[2] and @@P0@@ or @@CC0@@
local function @@CK0@@()
 __CK_BODY__
end
local function @@TE0@@(@@V0@@)
 if @@T0@@(@@V0@@)~=@@KS0@@[9] then return false end
 return @@FF0@@(@@V0@@,@@ERR_PAYLOAD@@,1,true)~=nil or @@FF0@@(@@V0@@,@@ERR_RUNTIME@@,1,true)~=nil or @@FF0@@(@@V0@@,@@ERR_NO_YIELD@@,1,true)~=nil or @@FF0@@(@@V0@@,@@ERR_UNAVAIL@@,1,true)~=nil
end
local function @@RI0@@(@@CB0@@,@@RT0@@)
 local @@LF0@@
 for @@AT0@@=1,@@RT0@@+1 do
  local @@OK0@@,@@VL0@@
  if @@T0@@(@@XP0@@)==@@KS0@@[2] then
   @@OK0@@,@@VL0@@=@@XP0@@(@@CB0@@,function(@@PR0@@)return @@PR0@@ end)
  else @@OK0@@,@@VL0@@=pcall(@@CB0@@) end
  if @@OK0@@ then return @@VL0@@ end
  if @@TE0@@(@@VL0@@) then @@E0@@(@@VL0@@,0)end
  @@LF0@@=@@VL0@@
 end
 @@E0@@(@@LF0@@,0)
end
]=]

local CK_BODY_TMPL = [=[
 local function @@FC0@@(@@DL0@@)
  __FC_BODY__
 end
 if @@T0@@(@@BF0@@)~=@@KS0@@[2] or @@T0@@(@@CF0@@)~=@@KS0@@[2] or @@T0@@(@@SF0@@)~=@@KS0@@[2] or @@T0@@(@@GF0@@)~=@@KS0@@[2] or @@T0@@(@@FF0@@)~=@@KS0@@[2] or @@T0@@(@@CAT0@@)~=@@KS0@@[2] or @@T0@@(@@FLR0@@)~=@@KS0@@[2] or @@T0@@(@@SMT0@@)~=@@KS0@@[2] or @@T0@@(@@UNP0@@)~=@@KS0@@[2] then @@FC0@@(11)end
 if @@BF0@@(@@KS0@@[4],1)~=65 or @@CF0@@(65,90)~=@@KS0@@[4] or @@SF0@@(@@KS0@@[7],2,3)~=@@KS0@@[4] or @@GF0@@(@@KS0@@[4],@@KS0@@[5],@@KS0@@[6])~=@@KS0@@[8] or @@CAT0@@({@@KS0@@[5],@@KS0@@[6]})~=@@KS0@@[4] or @@FLR0@@(1.75)~=1 then @@FC0@@(23)end
 if (@@KS0@@[5]..@@KS0@@[6])~=@@KS0@@[4] or @@BF0@@(@@KS0@@[4],2)~=90 then @@FC0@@(37)end
 if @@T0@@(@@GMT0@@)==@@KS0@@[2] then
  local @@MV0@@=@@GMT0@@(@@KS0@@[13])
  if @@T0@@(@@MV0@@)==@@KS0@@[1] and @@MV0@@.__index~=nil then
   local @@MI0@@=@@MV0@@.__index
   if @@MI0@@~=string and (@@T0@@(@@MI0@@)~=@@KS0@@[1] or @@MI0@@.byte~=@@BF0@@ or @@MI0@@.char~=@@CF0@@ or @@MI0@@.sub~=@@SF0@@ or @@MI0@@.find~=@@FF0@@) then @@FC0@@(43) end
  end
 end
 local @@CN0@@=@@SMT0@@({},{__index=function(_,@@K0@@)return @@K0@@ end})
 if @@CN0@@[719]~=719 then @@FC0@@(59)end
 if @@T0@@(@@RE0@@)==@@KS0@@[2] and (@@RE0@@({},{}) or not @@RE0@@(@@CN0@@,@@CN0@@)) then @@FC0@@(61)end
 local @@MC0@@=@@SMT0@@({},{__call=function(_,@@K0@@)return @@K0@@+1 end})
 if @@MC0@@(41)~=42 then @@FC0@@(63)end
 local @@EP0@@=pcall(@@E0@@,@@KS0@@[13],0)
 if @@EP0@@ then @@FC0@@(67)end
 if @@T0@@(@@CO0@@)==@@KS0@@[1] and @@T0@@(@@CO0@@.create)==@@KS0@@[2] and @@T0@@(@@CO0@@.status)==@@KS0@@[2] then
  local @@CT0@@=@@CO0@@.create(function()end)
  if @@CO0@@.status(@@CT0@@)~=@@KS0@@[14] then @@FC0@@(69)end
 end
 if type~=@@T0@@ or error~=@@E0@@ or select~=@@S0@@ or tostring~=@@TS0@@ or @@T0@@(string)~=@@KS0@@[1] or @@T0@@(table)~=@@KS0@@[1] or @@T0@@(math)~=@@KS0@@[1] or string.byte~=@@BF0@@ or string.char~=@@CF0@@ or string.sub~=@@SF0@@ or string.gsub~=@@GF0@@ or string.find~=@@FF0@@ or table.concat~=@@CAT0@@ or math.floor~=@@FLR0@@ or setmetatable~=@@SMT0@@ then @@FC0@@(71)end
 if @@T0@@(@@DM0@@)==@@KS0@@[2] then
  if pcall(@@DM0@@,@@P0@@) or pcall(@@DM0@@,@@S0@@) or pcall(@@DM0@@,@@TS0@@) or pcall(@@DM0@@,@@T0@@) or pcall(@@DM0@@,@@SMT0@@) or pcall(@@DM0@@,@@CAT0@@) then @@FC0@@(89)end
 end
 local @@SC0@@,@@SS1@@
 if @@DBG0@@ and @@T0@@(@@DBG0@@.getinfo)==@@KS0@@[2] then
  local @@OK0@@,@@DI0@@=pcall(@@DBG0@@.getinfo,@@CK0@@,@@KS0@@[10])
  if @@OK0@@ and @@DI0@@ then
   if @@DI0@@.what and @@DI0@@.what~=@@KS0@@[11] and @@DI0@@.what~=@@KS0@@[12] then @@FC0@@(97)end
   if @@T0@@(@@DI0@@.source)==@@KS0@@[9] and #@@DI0@@.source>0 then @@SC0@@=@@DI0@@.source end
   if @@T0@@(@@DI0@@.short_src)==@@KS0@@[9] and #@@DI0@@.short_src>0 then @@SS1@@=@@DI0@@.short_src end
  end
  pcall(@@DBG0@@.getinfo,2,@@KS0@@[10])
 end
 if @@DBG0@@ and @@T0@@(@@DBG0@@.traceback)==@@KS0@@[2] and @@T0@@(@@LW0@@)==@@KS0@@[2] then
  local @@OK0@@,@@TR0@@=pcall(@@DBG0@@.traceback,@@KS0@@[13],1)
  if @@OK0@@ and @@T0@@(@@TR0@@)==@@KS0@@[9] then
   local @@TL1@@=@@LW0@@(@@TR0@@)
   local function @@SP0@@(@@ST1@@,@@PN0@@)
    if @@T0@@(@@PN0@@)~=@@KS0@@[9] or #@@PN0@@==0 then return @@ST1@@ end
    local @@LP0@@=@@LW0@@(@@PN0@@)
    local @@SL1@@=#@@LP0@@
    local @@PI0@@=@@FF0@@(@@ST1@@,@@LP0@@,1,true)
    while @@PI0@@ do
     @@ST1@@=@@SF0@@(@@ST1@@,1,@@PI0@@-1)..@@SF0@@(@@ST1@@,@@PI0@@+@@SL1@@)
     @@PI0@@=@@FF0@@(@@ST1@@,@@LP0@@,1,true)
    end
    return @@ST1@@
   end
   @@TL1@@=@@SP0@@(@@SP0@@(@@TL1@@,@@SC0@@),@@SS1@@)
   local @@ND0@@=@@TRACE_NEEDLES@@
   for @@NI0@@=1,#@@ND0@@ do
    if @@FF0@@(@@TL1@@,@@ND0@@[@@NI0@@],1,true) then @@FC0@@(107+@@NI0@@) break end
   end
  end
 end
 __ROBLOX_BODY__
]=]

local ROBLOX_BODY_TMPL = [=[
 local @@EG0@@=(getfenv and getfenv()) or _ENV or _G
 if @@T0@@(@@EG0@@)==@@KS0@@[1] then
  local @@ILC@@=@@EG0@@.islclosure
  if @@T0@@(@@ILC@@)==@@KS0@@[2] then
   local @@OK0@@,@@RV0@@=pcall(@@ILC@@,@@P0@@)
   if @@OK0@@ and @@RV0@@==true then @@PS0@@=@@PS0@@+211 end
   local @@OK1@@,@@RV1@@=pcall(@@ILC@@,@@S0@@)
   if @@OK1@@ and @@RV1@@==true then @@PS0@@=@@PS0@@+223 end
  end
  local @@HNS@@={@@EG0@@.hookfunction,@@EG0@@.hookmetamethod,@@EG0@@.replaceclosure,@@EG0@@.setreadonly,@@EG0@@.newcclosure,@@EG0@@.request,@@EG0@@.http_request,@@T0@@(@@EG0@@.syn)==@@KS0@@[1] and @@EG0@@.syn.request or nil,@@T0@@(@@EG0@@.http)==@@KS0@@[1] and @@EG0@@.http.request or nil}
  if @@T0@@(@@DM0@@)==@@KS0@@[2] then
   for @@HI0@@=1,9 do
    local @@HF0@@=@@HNS@@[@@HI0@@]
    if @@T0@@(@@HF0@@)==@@KS0@@[2] and pcall(@@DM0@@,@@HF0@@) then @@PS0@@=@@PS0@@+229+@@HI0@@ end
   end
  end
 end
]=]

local KEYS = {
    "T0","E0","S0","TS0","P0","XP0","CO0","SL0","TL0","ML0","KS0","SS0","ST0","SM0","UNP0",
    "BF0","CF0","SF0","GF0","FF0","LW0","DM0","CAT0","FLR0","SMT0","GMT0","DBG0","PS0","SH0",
    "PK0","CC0","CB0","AG0","TH0","RS0","CK0","FC0","DL0","MV0","MI0","CN0","K0","SC0","SS1","DI0","TR0",
    "TL1","SP0","ST1","PN0","LP0","SL1","PI0","ND0","NI0","EG0","ILC","RV0","OK1","RV1","HNS","HI0","HF0","TE0","V0","RI0",
    "RT0","LF0","AT0","OK0","VL0","PR0","IR0","RE0","MC0","EP0","CT0",
    "DEC0","DT0","DK0","DO0","DI1"
}

function Runtime.wrap(decoder, exports, options, ng, capscheck_export, poison_export)
    local retries = Runtime.validate(options)
    local use_checks = (options.RuntimeChecks == true)
    local use_roblox = (options.RobloxAntiTamper == true) or (options.SilentPoisoning == true)
    local use_poison = (options.SilentPoisoning == true)
    local prng = Seed.new(type(options.Seed) == "number" and options.Seed or 314159)
    local base_k = prng:range(19, 231)
    local step_k = prng:range(3, 27)
    local map = {}
    for i = 1, #KEYS do
        local k = KEYS[i]
        map[k] = ng and ng() or ("_r_" .. k:lower())
    end
    if capscheck_export then
        map.CK0 = capscheck_export
    end
    if poison_export then
        map.PS0 = poison_export
    end
    local dec_name = map.DEC0
    map.ERR_PAYLOAD  = encode_str_expr(RAW_STRS.ERR_PAYLOAD,  dec_name, prng, base_k, step_k)
    map.ERR_RUNTIME  = encode_str_expr(RAW_STRS.ERR_RUNTIME,  dec_name, prng, base_k, step_k)
    map.ERR_NO_YIELD = encode_str_expr(RAW_STRS.ERR_NO_YIELD, dec_name, prng, base_k, step_k)
    map.ERR_UNAVAIL  = encode_str_expr(RAW_STRS.ERR_UNAVAIL,  dec_name, prng, base_k, step_k)
    local needles_enc = {}
    for i = 1, #RAW_NEEDLES do
        needles_enc[i] = encode_str_expr(RAW_NEEDLES[i], dec_name, prng, base_k, step_k)
    end
    map.TRACE_NEEDLES = "{" .. table.concat(needles_enc, ",") .. "}"
    local ks_enc = {}
    for i = 1, #RAW_KS do
        ks_enc[i] = encode_str_expr(RAW_KS[i], dec_name, prng, base_k, step_k)
    end
    map.KS_INIT = "{" .. table.concat(ks_enc, ",") .. "}"

    local ck_body = ""
    if use_checks then
        ck_body = CK_BODY_TMPL
        local fc_body = use_poison and "@@PS0@@=@@PS0@@+(@@DL0@@ or 137)" or "@@E0@@(@@ERR_RUNTIME@@,0)"
        ck_body = ck_body:gsub("__FC_BODY__", fc_body)
        ck_body = ck_body:gsub("__ROBLOX_BODY__", use_roblox and ROBLOX_BODY_TMPL or "")
    end

    local prelude = PRELUDE_TMPL
    prelude = prelude:gsub("__CK_BODY__", ck_body)
    prelude = prelude:gsub("__BK__", tostring(base_k))
    prelude = prelude:gsub("__SK__", tostring(step_k))
    prelude = prelude:gsub("@@([A-Z0-9_]+)@@", function(k) return map[k] or ("@@" .. k .. "@@") end)
    prelude = prelude:gsub("@@CF0@@", map.CF0)
    local ir0 = map.IR0
    decoder = decoder:gsub("@@ERR_PAYLOAD@@", map.ERR_PAYLOAD)
    return prelude .. "\nlocal " .. ir0 .. "=" .. map.RI0 .. "(function()\n" .. map.CK0 .. "()\n" .. decoder ..
        "\n" .. map.CK0 .. "()\nreturn {" .. table.concat(exports, ",") .. "}\nend," .. retries .. ")\nlocal " ..
        table.concat(exports, ",") .. "=" .. map.UNP0 .. "(" .. ir0 .. ",1," .. #exports .. ")\n" .. ir0 .. "=nil\n",
        map.ERR_PAYLOAD
end

return Runtime
