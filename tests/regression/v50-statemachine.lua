-- HydroVm v5.0 (HydroMax) State-Machine Backend Regression Test
local Pipeline = require("azurevm.pipeline")
local Presets  = require("presets")

local src = [[
local flag = "V5_REGRESSION_TOKEN_8812"
local function calc(a, b)
    local acc = 2
    for i = 1, 6 do
        acc = acc + (a * i) - (b % 4)
    end
    return acc * 5 + 11
end
local function make_acc(start)
    local n = start
    return function(d) n = n + d; return n end
end
local f = make_acc(10)
local t = { x = 3 }
setmetatable(t, { __add = function(u, v) return { x = u.x + v.x } end })
local s = t + { x = 4 }
return flag, calc(7, 13), f(5), f(2), s.x
]]

local cfg = {}
for k, v in pairs(Presets.HydroMax) do cfg[k] = v end
cfg.Seed = 50505
cfg.Compact = true

local obf = Pipeline:fromConfig(cfg):apply(src)
assert(not obf:find("V5_REGRESSION_TOKEN_8812", 1, true), "Plaintext flag leaked!")
assert(not obf:find("LPH>", 1, true), "Legacy Base85 prefix found in StateMachine output!")
assert(#obf < 90000, "Unexpectedly large output: " .. tostring(#obf))

local fn, err = loadstring(obf)
assert(fn, "Compile error: " .. tostring(err))
local flag, v_calc, f1, f2, sx = fn()
assert(flag == "V5_REGRESSION_TOKEN_8812")
assert(v_calc == 726)
assert(f1 == 15 and f2 == 17)
assert(sx == 7)
print("PASS v50-statemachine.lua (" .. tostring(#obf) .. " bytes)")
