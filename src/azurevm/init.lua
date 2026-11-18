-- Top-level AzureVM Module
-- Pure Lua 5.1 / LuaJIT clean-room obfuscation & virtualization engine
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)

local Frontend = require("azurevm.frontend")
local Compiler = require("azurevm.compiler")
local VM       = require("azurevm.vm")
local Pipeline = require("azurevm.pipeline")
local Seed     = require("azurevm.frontend.seed")

local AzureVM = {
    Frontend = Frontend,
    Compiler = Compiler,
    VM       = VM,
    Pipeline = Pipeline,
    Seed     = Seed,
}

function AzureVM.compile(source, options)
    if type(source) ~= "string" then
        error("Source must be a string", 2)
    end
    if options ~= nil and type(options) ~= "table" then
        error("Options must be a table", 2)
    end
    options = options or {}

    local ok_parse, ast_or_err = Frontend.parse(source, options)
    if not ok_parse then
        error(ast_or_err, 0)
    end

    local seed_val = options.Seed
    if not seed_val or seed_val == 0 then
        seed_val = Seed.random()
    end

    local bundle = Compiler.compile(ast_or_err, seed_val, options)
    local output = VM.compileBundle(bundle, options)
    return output
end

return AzureVM
