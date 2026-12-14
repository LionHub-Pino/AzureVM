-- TDD Red->Green verification for Real IR Control Flow Flattening & v7.1 Hardening
package.path = "./src/?.lua;./src/?/init.lua;" .. package.path

local Frontend = require("azurevm.frontend")
local Compiler = require("azurevm.compiler")
local Pipeline = require("azurevm.pipeline")
local Presets  = require("presets")

local function run_lua(code, env)
    local fn, err = (loadstring or load)(code, "@cff_test", "t", env)
    if not fn then return false, err end
    if setfenv and env then setfenv(fn, env) end
    return pcall(fn)
end

-- 1. Check IR actually flattens blocks and inserts state dispatch
local src_branch = [[
local function classify(x)
    local res = 0
    if x < 0 then
        res = -1
    elseif x == 0 then
        res = 10
    elseif x < 10 then
        res = x * 2
    else
        res = x + 100
    end
    for i = 1, 3 do
        res = res + i
    end
    return res
end
return classify(-5), classify(0), classify(4), classify(20)
]]

local ok_parse, ast = Frontend.parse(src_branch, {})
assert(ok_parse, "Parse failed: " .. tostring(ast))

local bundle = Compiler.compile(ast, 12345, {
    DeepControlFlowFlattening = true,
    MacroFusion = false,
})

local child_proto = bundle.protos[2]
assert(child_proto, "Expected child proto for classify")
assert(child_proto._cff_flattened == true, "Expected _cff_flattened == true after IrCff.run")
assert(child_proto._cff_state_reg ~= nil, "Expected _cff_state_reg to be allocated")

-- 2. Check full VM execution correctness across complex control flow + loops + upvalues
local complex_src = [[
local function make_acc(seed)
    local acc = seed
    return function(n)
        for i = 1, n do
            if i % 3 == 0 then
                acc = acc + i * 2
            elseif i % 2 == 0 then
                acc = acc + i
            else
                acc = acc - 1
            end
        end
        local t = { 10, 20, 30 }
        for k, v in ipairs(t) do
            acc = acc + k * v
        end
        local c = 0
        repeat
            c = c + 1
            acc = acc + c
        until c >= 3
        return acc
    end
end
local f = make_acc(5)
return f(7), f(3)
]]

local ok_orig, o1, o2 = run_lua(complex_src)
assert(ok_orig, "Original execution failed: " .. tostring(o1))

local pipe = Pipeline:fromConfig(Presets["AzureGodUltra"])
local obf_code = pipe:apply(complex_src)
local ok_obf, r1, r2 = run_lua(obf_code)
assert(ok_obf, "Obfuscated execution failed: " .. tostring(r1))
assert(r1 == o1 and r2 == o2, string.format("Mismatch: expected (%s, %s), got (%s, %s)", tostring(o1), tostring(o2), tostring(r1), tostring(r2)))

print("CFF_V71_EVAL_PASS:", r1, r2)
