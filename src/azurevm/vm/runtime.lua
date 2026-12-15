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
    "f", "s", "[C]", "a", "C", "u",
    "c", "l", "r",
}

local RAW_RBX = {
    "islclosure", "hookfunction", "hookmetamethod", "replaceclosure",
    "setreadonly", "newcclosure", "request", "http_request",
    "syn", "http", "getgenv", "getrawmetatable",
    "pcall", "xpcall", "error", "type", "setmetatable", "getmetatable", "rawequal",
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
local @@LW0@@,@@DM0@@,@@RP0@@=@@SS0@@.lower,@@SS0@@.dump,@@SS0@@.rep
local @@CAT0@@,@@FLR0@@,@@SMT0@@,@@GMT0@@=@@ST0@@.concat,@@SM0@@.floor,setmetatable,getmetatable
local @@INS0@@,@@TUP0@@=@@ST0@@.insert,@@ST0@@.unpack
local @@RG0@@,@@RS1@@,@@SFE0@@,@@LS0@@=rawget,rawset,setfenv,loadstring
local @@CC1@@,@@CR1@@,@@CW1@@=@@T0@@(@@CO0@@)==@@KS0@@[1] and @@CO0@@.create or nil,@@T0@@(@@CO0@@)==@@KS0@@[1] and @@CO0@@.resume or nil,@@T0@@(@@CO0@@)==@@KS0@@[1] and @@CO0@@.wrap or nil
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
 local @@PF0@@=0
 local function @@FC0@@(@@DL0@@)
  __FC_BODY__
 end
 if @@T0@@(@@BF0@@)~=@@KS0@@[2] or @@T0@@(@@CF0@@)~=@@KS0@@[2] or @@T0@@(@@SF0@@)~=@@KS0@@[2] or @@T0@@(@@GF0@@)~=@@KS0@@[2] or @@T0@@(@@FF0@@)~=@@KS0@@[2] or @@T0@@(@@CAT0@@)~=@@KS0@@[2] or @@T0@@(@@FLR0@@)~=@@KS0@@[2] or @@T0@@(@@SMT0@@)~=@@KS0@@[2] or @@T0@@(@@GMT0@@)~=@@KS0@@[2] or @@T0@@(@@UNP0@@)~=@@KS0@@[2] then @@FC0@@(11)end
 if @@BF0@@(@@KS0@@[4],1)~=65 or @@CF0@@(65,90)~=@@KS0@@[4] or @@SF0@@(@@KS0@@[7],2,3)~=@@KS0@@[4] or @@GF0@@(@@KS0@@[4],@@KS0@@[5],@@KS0@@[6])~=@@KS0@@[8] or @@CAT0@@({@@KS0@@[5],@@KS0@@[6]})~=@@KS0@@[4] or @@FLR0@@(1.75)~=1 then @@FC0@@(23)end
 if (@@KS0@@[5]..@@KS0@@[6])~=@@KS0@@[4] or @@BF0@@(@@KS0@@[4],2)~=90 then @@FC0@@(37)end
 if type~=@@T0@@ or error~=@@E0@@ or select~=@@S0@@ or tostring~=@@TS0@@ or (@@T0@@(@@P0@@)==@@KS0@@[2] and pcall~=@@P0@@) or (@@T0@@(@@XP0@@)==@@KS0@@[2] and xpcall~=@@XP0@@) or (@@T0@@(@@RG0@@)==@@KS0@@[2] and rawget~=@@RG0@@) or (@@T0@@(@@RS1@@)==@@KS0@@[2] and rawset~=@@RS1@@) or (@@T0@@(@@SFE0@@)==@@KS0@@[2] and setfenv~=@@SFE0@@) or (@@T0@@(@@LS0@@)==@@KS0@@[2] and loadstring~=@@LS0@@) or @@T0@@(string)~=@@KS0@@[1] or @@T0@@(table)~=@@KS0@@[1] or @@T0@@(math)~=@@KS0@@[1] or string.byte~=@@BF0@@ or string.char~=@@CF0@@ or string.sub~=@@SF0@@ or string.gsub~=@@GF0@@ or string.find~=@@FF0@@ or (@@T0@@(@@RP0@@)==@@KS0@@[2] and string.rep~=@@RP0@@) or table.concat~=@@CAT0@@ or (@@T0@@(@@INS0@@)==@@KS0@@[2] and table.insert~=@@INS0@@) or (@@T0@@(@@TUP0@@)==@@KS0@@[2] and table.unpack~=@@TUP0@@) or math.floor~=@@FLR0@@ or setmetatable~=@@SMT0@@ or getmetatable~=@@GMT0@@ then @@FC0@@(71)end
 if @@T0@@(@@CO0@@)==@@KS0@@[1] and ((@@T0@@(@@CC1@@)==@@KS0@@[2] and @@CO0@@.create~=@@CC1@@) or (@@T0@@(@@CR1@@)==@@KS0@@[2] and @@CO0@@.resume~=@@CR1@@) or (@@T0@@(@@CW1@@)==@@KS0@@[2] and @@CO0@@.wrap~=@@CW1@@)) then @@FC0@@(72)end
 if @@GMT0@@(string)~=nil or @@GMT0@@(table)~=nil or @@GMT0@@(math)~=nil or (@@T0@@(_G)==@@KS0@@[1] and @@GMT0@@(_G)~=nil) then @@FC0@@(205)end
 local @@EG0@@=(getfenv and getfenv()) or _ENV or _G
 if @@T0@@(@@EG0@@)==@@KS0@@[1] then
  local @@EMT0@@=@@GMT0@@(@@EG0@@)
  if @@T0@@(@@EMT0@@)==@@KS0@@[1] and (@@T0@@(@@EMT0@@.__index)==@@KS0@@[2] or @@EMT0@@.__newindex~=nil) then @@FC0@@(209)end
 end
 __DRAIN_1__
 if @@T0@@(@@GMT0@@)==@@KS0@@[2] then
  local @@MV0@@=@@GMT0@@(@@KS0@@[13])
  if @@T0@@(@@MV0@@)==@@KS0@@[1] then
   if @@MV0@@.__concat~=nil then @@FC0@@(44)end
   if @@MV0@@.__index~=nil then
    local @@MI0@@=@@MV0@@.__index
    if @@MI0@@~=string and (@@T0@@(@@MI0@@)~=@@KS0@@[1] or @@MI0@@.byte~=@@BF0@@ or @@MI0@@.char~=@@CF0@@ or @@MI0@@.sub~=@@SF0@@ or @@MI0@@.find~=@@FF0@@) then @@FC0@@(43) end
   end
  end
 end
 local _,@@ER1@@=pcall(function()return ({})+1 end);local _,@@ER2@@=pcall(function()@@E0@@(@@KS0@@[4],1)end)
 if @@T0@@(@@ER1@@)~=@@KS0@@[9] or @@T0@@(@@ER2@@)~=@@KS0@@[9] or #@@ER2@@<=#@@KS0@@[4] then @@FC0@@(47)end
 local @@PFX@@=@@SF0@@(@@ER2@@,1,#@@ER2@@-#@@KS0@@[4])
 if @@SF0@@(@@ER2@@,#@@PFX@@+1)~=@@KS0@@[4] or @@SF0@@(@@ER1@@,1,#@@PFX@@)~=@@PFX@@ then @@FC0@@(49)end
 local _,@@ER3@@=pcall(@@E0@@,@@KS0@@[4],1)
 if @@T0@@(@@P0@@)==@@KS0@@[2] and @@ER3@@~=nil and @@ER3@@~=@@KS0@@[4] then @@FC0@@(51)end
 local function @@CFN0@@(_,@@K0@@)
  if @@DBG0@@ and @@T0@@(@@DBG0@@.getinfo)==@@KS0@@[2] then
   local @@CI2@@=@@DBG0@@.getinfo(2,@@KS0@@[15])
   if not @@CI2@@ or @@CI2@@.func~=@@CK0@@ then @@FC0@@(57)end
  elseif @@DBG0@@ and @@T0@@(@@DBG0@@.info)==@@KS0@@[2] then
   if @@DBG0@@.info(2,@@KS0@@[15])~=@@CK0@@ then @@FC0@@(57)end
  end
  return @@K0@@
 end
 local @@CMT0@@={__index=@@CFN0@@}
 local @@CN0@@=@@SMT0@@({},@@CMT0@@)
 if @@CN0@@[719]~=719 or @@GMT0@@(@@CN0@@)~=@@CMT0@@ or @@GMT0@@(@@CN0@@).__index~=@@CFN0@@ then @@FC0@@(59)end
 if @@T0@@(@@RE0@@)==@@KS0@@[2] and (@@RE0@@({},{}) or not @@RE0@@(@@CN0@@,@@CN0@@)) then @@FC0@@(61)end
 local function @@MFN0@@(_,@@K0@@)
  if @@DBG0@@ and @@T0@@(@@DBG0@@.getinfo)==@@KS0@@[2] then
   local @@CI2@@=@@DBG0@@.getinfo(2,@@KS0@@[15])
   if not @@CI2@@ or @@CI2@@.func~=@@CK0@@ then @@FC0@@(62)end
  elseif @@DBG0@@ and @@T0@@(@@DBG0@@.info)==@@KS0@@[2] then
   if @@DBG0@@.info(2,@@KS0@@[15])~=@@CK0@@ then @@FC0@@(62)end
  end
  return @@K0@@+1
 end
 local @@MMT0@@={__call=@@MFN0@@}
 local @@MC0@@=@@SMT0@@({},@@MMT0@@)
 if @@MC0@@(41)~=42 or @@GMT0@@(@@MC0@@)~=@@MMT0@@ or @@GMT0@@(@@MC0@@).__call~=@@MFN0@@ then @@FC0@@(63)end
 local @@EP0@@=pcall(@@E0@@,@@KS0@@[13],0)
 if @@EP0@@ then @@FC0@@(67)end
 if @@T0@@(@@CO0@@)==@@KS0@@[1] and @@T0@@(@@CO0@@.create)==@@KS0@@[2] and @@T0@@(@@CO0@@.status)==@@KS0@@[2] then
  local @@CT0@@=@@CO0@@.create(function()end)
  if @@CO0@@.status(@@CT0@@)~=@@KS0@@[14] then @@FC0@@(69)end
 end
 local @@ET0@@={}
 local @@EO0@@,@@EV0@@=pcall(@@E0@@,@@ET0@@)
 if @@EO0@@ or not @@RE0@@(@@EV0@@,@@ET0@@) then @@FC0@@(73)end
 local @@MO0@@,@@M1@@,@@M2@@,@@M3@@=pcall(function()return 11,nil,33 end)
 if not @@MO0@@ or @@M1@@~=11 or @@M2@@~=nil or @@M3@@~=33 then @@FC0@@(75)end
 if @@T0@@(@@XP0@@)==@@KS0@@[2] then
  local @@XO0@@,@@XV0@@=@@XP0@@(function()@@E0@@(@@ET0@@)end,function(@@XP1@@)return {@@XP1@@}end)
  if @@XO0@@ or @@T0@@(@@XV0@@)~=@@KS0@@[1] or not @@RE0@@(@@XV0@@[1],@@ET0@@) then @@FC0@@(77)end
  local @@XM0@@,@@X1@@,@@X2@@,@@X3@@=@@XP0@@(function()return 17,nil,53 end,function(@@XP1@@)return @@XP1@@ end)
  if not @@XM0@@ or @@X1@@~=17 or @@X2@@~=nil or @@X3@@~=53 then @@FC0@@(79)end
 end
 __DRAIN_2__
 local @@FNL0@@={}
 do
  local @@C0@@={@@P0@@,@@XP0@@,@@T0@@,@@E0@@,@@S0@@,@@TS0@@,@@BF0@@,@@CF0@@,@@SF0@@,@@GF0@@,@@FF0@@,@@RP0@@,@@CAT0@@,@@INS0@@,@@TUP0@@,@@FLR0@@,@@SMT0@@,@@GMT0@@,@@RE0@@,@@RG0@@,@@RS1@@,@@SFE0@@,@@LS0@@,@@CC1@@,@@CR1@@,@@CW1@@}
  for @@FI0@@=1,26 do
   if @@T0@@(@@C0@@[@@FI0@@])==@@KS0@@[2] then @@FNL0@@[#@@FNL0@@+1]=@@C0@@[@@FI0@@] end
  end
 end
 if @@T0@@(@@DM0@@)==@@KS0@@[2] then
  for @@FI0@@=1,#@@FNL0@@ do
   if pcall(@@DM0@@,@@FNL0@@[@@FI0@@]) then @@FC0@@(89)end
  end
 end
 local @@SC0@@,@@SS1@@
 if @@DBG0@@ and @@T0@@(@@DBG0@@.getinfo)==@@KS0@@[2] then
  local @@OK0@@,@@DI0@@=pcall(@@DBG0@@.getinfo,@@CK0@@,@@KS0@@[10])
  if @@OK0@@ and @@DI0@@ then
   if @@DI0@@.what and @@DI0@@.what~=@@KS0@@[11] and @@DI0@@.what~=@@KS0@@[12] then @@FC0@@(97)end
   if @@T0@@(@@DI0@@.source)==@@KS0@@[9] and #@@DI0@@.source>0 then @@SC0@@=@@DI0@@.source end
   if @@T0@@(@@DI0@@.short_src)==@@KS0@@[9] and #@@DI0@@.short_src>0 then @@SS1@@=@@DI0@@.short_src end
  end
  for @@FI0@@=1,#@@FNL0@@ do
   local @@FNC0@@=@@FNL0@@[@@FI0@@],@@OK0@@,@@DI0@@
   @@OK0@@,@@DI0@@=pcall(@@DBG0@@.getinfo,@@FNC0@@,@@KS0@@[10])
   if @@OK0@@ and @@DI0@@ and @@DI0@@.what~=@@KS0@@[19] then @@FC0@@(98)end
   if @@T0@@(@@DBG0@@.getupvalue)==@@KS0@@[2] then
    for @@UI0@@=1,4 do
     local @@UVK0@@,@@UVV0@@=@@DBG0@@.getupvalue(@@FNC0@@,@@UI0@@)
     if @@UVK0@@==nil then break end
     if @@T0@@(@@UVV0@@)==@@KS0@@[2] then @@FC0@@(99)end
    end
   end
  end
  if @@T0@@(@@P0@@)==@@KS0@@[2] then
   pcall(function()local @@I20@@,@@I30@@=@@DBG0@@.getinfo(2,@@KS0@@[15]),@@DBG0@@.getinfo(3,@@KS0@@[15])if not @@I20@@ or @@I20@@.func~=@@P0@@ or not @@I30@@ or @@I30@@.func~=@@CK0@@ then @@FC0@@(101)end end)
  end
  if @@T0@@(@@XP0@@)==@@KS0@@[2] then
   @@XP0@@(function()local @@I20@@,@@I30@@=@@DBG0@@.getinfo(2,@@KS0@@[15]),@@DBG0@@.getinfo(3,@@KS0@@[15])if not @@I20@@ or @@I20@@.func~=@@XP0@@ or not @@I30@@ or @@I30@@.func~=@@CK0@@ then @@FC0@@(103)end end,function()end)
  end
  @@GF0@@(@@KS0@@[18],@@KS0@@[18],function()local @@I20@@,@@I30@@=@@DBG0@@.getinfo(2,@@KS0@@[15]),@@DBG0@@.getinfo(3,@@KS0@@[15])if not @@I20@@ or @@I20@@.func~=@@GF0@@ or not @@I30@@ or @@I30@@.func~=@@CK0@@ then @@FC0@@(105)end return @@KS0@@[18]end)
  pcall(@@DBG0@@.getinfo,2,@@KS0@@[10])
 elseif @@DBG0@@ and @@T0@@(@@DBG0@@.info)==@@KS0@@[2] then
  for @@FI0@@=1,#@@FNL0@@ do
   local @@OK0@@,@@WS0@@=pcall(@@DBG0@@.info,@@FNL0@@[@@FI0@@],@@KS0@@[16])
   if @@OK0@@ and @@WS0@@~=@@KS0@@[17] then @@FC0@@(99)end
  end
  if @@T0@@(@@P0@@)==@@KS0@@[2] then
   pcall(function()if @@DBG0@@.info(2,@@KS0@@[15])~=@@P0@@ or @@DBG0@@.info(3,@@KS0@@[15])~=@@CK0@@ then @@FC0@@(101)end end)
  end
  if @@T0@@(@@XP0@@)==@@KS0@@[2] then
   @@XP0@@(function()if @@DBG0@@.info(2,@@KS0@@[15])~=@@XP0@@ or @@DBG0@@.info(3,@@KS0@@[15])~=@@CK0@@ then @@FC0@@(103)end end,function()end)
  end
  @@GF0@@(@@KS0@@[18],@@KS0@@[18],function()if @@DBG0@@.info(2,@@KS0@@[15])~=@@GF0@@ or @@DBG0@@.info(3,@@KS0@@[15])~=@@CK0@@ then @@FC0@@(105)end return @@KS0@@[18]end)
 end
 if @@DBG0@@ and @@T0@@(@@DBG0@@.gethook)==@@KS0@@[2] then
  local @@OK0@@,@@GH0@@,@@GM0@@,@@GC0@@=pcall(@@DBG0@@.gethook)
  if @@OK0@@ and @@GH0@@~=nil and @@T0@@(@@GM0@@)==@@KS0@@[9] and (@@FF0@@(@@GM0@@,@@KS0@@[21],1,true) or @@FF0@@(@@GM0@@,@@KS0@@[22],1,true) or @@FF0@@(@@GM0@@,@@KS0@@[23],1,true)) then @@FC0@@(119)end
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
 __DRAIN_3__
 __ROBLOX_BODY__
 __DRAIN_4__
]=]

local ROBLOX_BODY_TMPL = [=[
 local @@EG0@@=(getfenv and getfenv()) or _ENV or _G
 if @@T0@@(@@EG0@@)==@@KS0@@[1] then
  local @@RK0@@=@@RBX_KEYS@@
  local @@ILC@@=@@EG0@@[@@RK0@@[1]]
  if @@T0@@(@@ILC@@)==@@KS0@@[2] then
   local @@OK0@@,@@RV0@@=pcall(@@ILC@@,@@P0@@)
   if @@OK0@@ and @@RV0@@==true then @@FC0@@(211) end
   local @@OK1@@,@@RV1@@=pcall(@@ILC@@,@@S0@@)
   if @@OK1@@ and @@RV1@@==true then @@FC0@@(223) end
  end
  local @@GVF0@@=@@EG0@@[@@RK0@@[11]]
  if @@T0@@(@@GVF0@@)==@@KS0@@[2] then
   local @@OK0@@,@@GVT0@@=pcall(@@GVF0@@)
   if @@OK0@@ and @@T0@@(@@GVT0@@)==@@KS0@@[1] then
    if (@@GVT0@@[@@RK0@@[13]]~=nil and @@GVT0@@[@@RK0@@[13]]~=@@P0@@) or (@@GVT0@@[@@RK0@@[14]]~=nil and @@GVT0@@[@@RK0@@[14]]~=@@XP0@@) or (@@GVT0@@[@@RK0@@[15]]~=nil and @@GVT0@@[@@RK0@@[15]]~=@@E0@@) or (@@GVT0@@[@@RK0@@[16]]~=nil and @@GVT0@@[@@RK0@@[16]]~=@@T0@@) or (@@GVT0@@[@@RK0@@[17]]~=nil and @@GVT0@@[@@RK0@@[17]]~=@@SMT0@@) or (@@GVT0@@[@@RK0@@[18]]~=nil and @@GVT0@@[@@RK0@@[18]]~=@@GMT0@@) or (@@GVT0@@[@@RK0@@[19]]~=nil and @@GVT0@@[@@RK0@@[19]]~=@@RE0@@) then @@FC0@@(225) end
   end
  end
  local @@RMF0@@=@@EG0@@[@@RK0@@[12]]
  if @@T0@@(@@RMF0@@)==@@KS0@@[2] then
   local @@OK0@@,@@RMT0@@=pcall(@@RMF0@@,@@CN0@@)
   if @@OK0@@ and (@@RMT0@@~=@@CMT0@@ or @@RMT0@@.__index~=@@CFN0@@) then @@FC0@@(227) end
   local @@OK1@@,@@RMS0@@=pcall(@@RMF0@@,@@KS0@@[13])
   if @@OK1@@ and @@T0@@(@@RMS0@@)==@@KS0@@[1] and @@RMS0@@.__index~=nil then
    local @@MI0@@=@@RMS0@@.__index
    if @@MI0@@~=string and (@@T0@@(@@MI0@@)~=@@KS0@@[1] or @@MI0@@.byte~=@@BF0@@ or @@MI0@@.char~=@@CF0@@ or @@MI0@@.sub~=@@SF0@@ or @@MI0@@.find~=@@FF0@@) then @@FC0@@(228) end
   end
  end
  local @@HNS@@={@@EG0@@[@@RK0@@[2]],@@EG0@@[@@RK0@@[3]],@@EG0@@[@@RK0@@[4]],@@EG0@@[@@RK0@@[5]],@@EG0@@[@@RK0@@[6]],@@EG0@@[@@RK0@@[7]],@@EG0@@[@@RK0@@[8]],@@T0@@(@@EG0@@[@@RK0@@[9]])==@@KS0@@[1] and @@EG0@@[@@RK0@@[9]][@@RK0@@[7]] or nil,@@T0@@(@@EG0@@[@@RK0@@[10]])==@@KS0@@[1] and @@EG0@@[@@RK0@@[10]][@@RK0@@[7]] or nil}
  if @@T0@@(@@DM0@@)==@@KS0@@[2] then
   for @@HI0@@=1,9 do
    local @@HF0@@=@@HNS@@[@@HI0@@]
    if @@T0@@(@@HF0@@)==@@KS0@@[2] and pcall(@@DM0@@,@@HF0@@) then @@FC0@@(229+@@HI0@@) end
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
    "DEC0","DT0","DK0","DO0","DI1",
    "PF0","ER1","ER2","ER3","PFX","ET0","EO0","EV0","MO0","M1","M2","M3","XO0","XV0","XP1","XM0","X1","X2","X3",
    "CFN0","CMT0","MFN0","MMT0","CI2","FNL0","FI0","FNC0","UVK0","UVV0","UI0","WS0","I20","I30","RK0","GVF0","GVT0","RMF0","RMT0","RMS0",
    "RG0","RS1","SFE0","LS0","RP0","INS0","TUP0","CC1","CR1","CW1","GH0","GM0","GC0","EMT0","C0"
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
    local rbx_enc = {}
    for i = 1, #RAW_RBX do
        rbx_enc[i] = encode_str_expr(RAW_RBX[i], dec_name, prng, base_k, step_k)
    end
    map.RBX_KEYS = "{" .. table.concat(rbx_enc, ",") .. "}"

    local ck_body = ""
    local ps_init_stmt = ""
    if use_checks then
        ck_body = CK_BODY_TMPL
        local b1, b2, b3, b4 = prng:range(101, 999), prng:range(101, 999), prng:range(101, 999), prng:range(101, 999)
        local total_b = b1 + b2 + b3 + b4
        local fc_body = use_poison and "@@PF0@@=1 @@PS0@@=@@PS0@@+(@@DL0@@ or 137)" or "@@E0@@(@@ERR_RUNTIME@@,0)"
        ck_body = ck_body:gsub("__FC_BODY__", fc_body)
        ck_body = ck_body:gsub("__ROBLOX_BODY__", use_roblox and ROBLOX_BODY_TMPL or "")
        if use_poison then
            ck_body = ck_body:gsub("__DRAIN_1__", "if @@PF0@@==0 then @@PS0@@=@@PS0@@-" .. b1 .. " end @@PF0@@=0")
            ck_body = ck_body:gsub("__DRAIN_2__", "if @@PF0@@==0 then @@PS0@@=@@PS0@@-" .. b2 .. " end @@PF0@@=0")
            ck_body = ck_body:gsub("__DRAIN_3__", "if @@PF0@@==0 then @@PS0@@=@@PS0@@-" .. b3 .. " end @@PF0@@=0")
            ck_body = ck_body:gsub("__DRAIN_4__", "if @@PF0@@==0 then @@PS0@@=@@PS0@@-" .. b4 .. " end @@PF0@@=0")
            ps_init_stmt = map.PS0 .. "=" .. tostring(2 * total_b) .. "\n"
        else
            ck_body = ck_body:gsub("__DRAIN_[1-4]__", "")
        end
    end

    local prelude = PRELUDE_TMPL
    prelude = prelude:gsub("__CK_BODY__", ck_body)
    prelude = prelude:gsub("__BK__", tostring(base_k))
    prelude = prelude:gsub("__SK__", tostring(step_k))
    prelude = prelude:gsub("@@([A-Z0-9_]+)@@", function(k) return map[k] or ("@@" .. k .. "@@") end)
    prelude = prelude:gsub("@@CF0@@", map.CF0)
    local ir0 = map.IR0
    decoder = decoder:gsub("@@ERR_PAYLOAD@@", map.ERR_PAYLOAD)
    return prelude .. "\nlocal " .. ir0 .. "=" .. map.RI0 .. "(function()\n" .. ps_init_stmt .. map.CK0 .. "()\n" .. decoder ..
        "\n" .. map.CK0 .. "()\nreturn {" .. table.concat(exports, ",") .. "}\nend," .. retries .. ")\nlocal " ..
        table.concat(exports, ",") .. "=" .. map.UNP0 .. "(" .. ir0 .. ",1," .. #exports .. ")\n" .. ir0 .. "=nil\n",
        map.ERR_PAYLOAD
end

return Runtime
