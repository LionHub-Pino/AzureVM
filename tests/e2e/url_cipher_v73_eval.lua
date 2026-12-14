-- TDD Red->Green verification for Webhook/API URL Protection (v7.3.0)
package.path = "./src/?.lua;./src/?/init.lua;" .. package.path

local Frontend = require("azurevm.frontend")
local Compiler = require("azurevm.compiler")
local Pipeline = require("azurevm.pipeline")
local Presets  = require("presets")

local webhook_url = "https://discord.com/api/webhooks/1307048024241078312/vQ3ynUS2UzO0R-CrUSWTWwbKElB9oJNM3e7YtYoDDHpJafUg4sAOV8gnRZETF4adWtkb"
local api_url     = "https://api.example.com/v2/auth/verify?token=secret_key_998877"

local src = string.format([[
local wh = %q
local ep = %q
local function send_report(msg)
    if type(request) == "function" then
        return request({ Url = wh, Method = "POST", Body = msg, Headers = { ["x-api-key"] = ep } })
    end
    return wh .. "|" .. ep .. "|" .. msg
end
return send_report("ok_v73")
]], webhook_url, api_url)

-- 1. IR-level verification: no constant slot holds full URL or sensitive domain/path
local ok_parse, ast = Frontend.parse(src, {})
assert(ok_parse, "Parse failed: " .. tostring(ast))

local bundle = Compiler.compile(ast, 77777, {
    SplitStrings = true,
    DeepControlFlowFlattening = true,
})

for _, proto in ipairs(bundle.protos) do
    for _, c in ipairs(proto.constants) do
        if c.kind == "str" then
            assert(not c.val:find("discord.com", 1, true), "Leaked 'discord.com' in constant pool: " .. c.val)
            assert(not c.val:find("webhooks", 1, true), "Leaked 'webhooks' in constant pool: " .. c.val)
            assert(not c.val:find("https://", 1, true), "Leaked 'https://' in constant pool: " .. c.val)
            assert(not c.val:find("api.example.com", 1, true), "Leaked 'api.example.com' in constant pool: " .. c.val)
            assert(not c.val:find("secret_key", 1, true), "Leaked 'secret_key' in constant pool: " .. c.val)
        end
    end
end

-- 2. Full VM parity verification under AzureGodUltra
local pipe = Pipeline:fromConfig(Presets["AzureGodUltra"])
local obf = pipe:apply(src)

for _, needle in ipairs({ "discord.com", "webhooks", "https://", "api.example.com", "secret_key", "1307048024241078312" }) do
    assert(not obf:find(needle, 1, true), "Static output leaked needle: " .. needle)
end

local fn, err = (loadstring or load)(obf, "@wh_test")
assert(fn, "Load failed: " .. tostring(err))
local ok_run, res = pcall(fn)
if not ok_run then
    local f = io.open("/root/.gemini/antigravity-cli/brain/d9bbc216-41b8-4fe9-a14b-e415f94eb5ca/scratch/fail_obf.lua", "w")
    if f then f:write(obf) f:close() end
end
assert(ok_run, "Run failed: " .. tostring(res))
assert(res == (webhook_url .. "|" .. api_url .. "|ok_v73"), "Runtime result mismatch: " .. tostring(res))

print("WEBHOOK_URL_PROTECTION_PASS")
