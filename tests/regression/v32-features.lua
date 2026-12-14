-- HydroVm v3.2 Feature Verification:
-- 1. Luau v15.1/v15.2 syntax: if local / while local
-- 2. Macros: HYDRO_LINE, HYDRO_ENCSTR, HYDRO_NUMENC, HYDRO_OPAQUE, HYDRO_NO_VIRTUALIZE, HYDRO_ENCFUNC
-- 3. HARDCODE_GLOBALS: sealed stdlib immune to post-load _G tampering

local Pipeline = require("azurevm.pipeline")
local Presets  = require("presets")

local luau_src = [[
local ln = HYDRO_LINE
local s = HYDRO_ENCSTR("HYDRO_V32_SECRET")
local n = HYDRO_NUMENC(42)
local nv = HYDRO_NO_VIRTUALIZE(function(x: number): number return x * 2 end)
local enc_fn = HYDRO_ENCFUNC(function(a: number, b: number): number
    return a + b + 10
end, "my_secret_key_32")

local sum = 0
local idx = 0
local function next_val(): number?
    idx = idx + 1
    if idx <= 3 then return idx end
    return nil
end

while local v = next_val() do
    if local doubled = nv(v) then
        sum = sum + doubled
    end
end

if HYDRO_OPAQUE(sum == 12) then
    local saved_m = _G.math
    _G.math = nil
    local fl = math.floor(3.9)
    _G.math = saved_m
    return ln, s, n, sum, enc_fn(5, 7), fl
end
return 0
]]

local cfg = {}
for k, v in pairs(Presets.AzureGodUltra) do cfg[k] = v end
cfg.Seed = 32032
cfg.Compact = true

local obf = Pipeline:fromConfig(cfg):apply(luau_src)
assert(not obf:find("HYDRO_V32_SECRET", 1, true), "HYDRO_ENCSTR leaked plaintext!")

local fn, err = loadstring(obf)
assert(fn, "Compile error: " .. tostring(err))

local ok, ln, s, n, sum, ef, fl = pcall(fn)

assert(ok, "Runtime failed: " .. tostring(ln))
assert(type(ln) == "number" and ln >= 1, "HYDRO_LINE failed")
assert(s == "HYDRO_V32_SECRET", "HYDRO_ENCSTR mismatch: " .. tostring(s))
assert(n == 42, "HYDRO_NUMENC mismatch: " .. tostring(n))
assert(sum == 12, "while local / if local / HYDRO_NO_VIRTUALIZE mismatch: " .. tostring(sum))
assert(ef == 22, "HYDRO_ENCFUNC mismatch: " .. tostring(ef))
assert(fl == 3, "HARDCODE_GLOBALS failed when _G.math was nil: " .. tostring(fl))

print("PASS v32-features.lua (Luau if/while local, HYDRO_* macros, HARDCODE_GLOBALS, HYDRO_ENCFUNC)")
