-- Clean-room Pipeline Orchestrator for AzureVM
-- Executes step-based and preset-driven obfuscation workflows
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)

local Frontend     = require("azurevm.frontend")
local Compiler     = require("azurevm.compiler")
local VM           = require("azurevm.vm")
local Seed         = require("azurevm.frontend.seed")

local Pipeline = {}
Pipeline.__index = Pipeline

function Pipeline:fromConfig(config)
    local self = setmetatable({}, Pipeline)
    self.config = config or {}
    self.Seed = self.config.Seed or 0
    self.seed = self.Seed
    return self
end

function Pipeline:apply(source)
    if type(source) ~= "string" then
        error("Source must be a string", 2)
    end

    local seed_val = self.seed or self.Seed or 0
    if not seed_val or seed_val == 0 then
        seed_val = Seed.random()
    end

    local opts = {
        Seed = seed_val,
        Compact = (self.config.Compact == true),
        Header = self.config.Header,
    }

    local retry_count = nil

    for _, step in ipairs(self.config.Steps or {}) do
        local name = step.Name
        local settings = step.Settings or {}

        if name == "AzureVM" or name == "Vmify" then
            for k, val in pairs(settings) do
                opts[k] = val
            end
        elseif name == "SplitStrings" then
            opts.SplitStrings = true
            opts.SplitStrings_opts = settings
        elseif name == "NumbersToExpressions" then
            opts.NumbersToExpressions = true
            opts.MixedBooleanArithmetic = true
            opts.Mba_opts = settings
        elseif name == "MixedBooleanArithmetic" then
            opts.MixedBooleanArithmetic = true
            opts.Mba_opts = settings
        elseif name == "OpaquePredicates" then
            opts.OpaquePredicates = true
            opts.Opaque_opts = settings
        elseif name == "DeepControlFlowFlattening" or name == "ControlFlowFlattening" then
            opts.DeepControlFlowFlattening = true
            opts.Cff_opts = settings
        elseif name == "SafeRetryWrapper" then
            retry_count = settings.RetryCount or 3
        end
    end

    if retry_count ~= nil then
        opts.RetryCount = retry_count
    end

    local ok_parse, ast_or_err = Frontend.parse(source, {
        LuaU = (self.config.LuaVersion == "LuaU"),
    })
    if not ok_parse then
        error(ast_or_err, 0)
    end

    local bundle = Compiler.compile(ast_or_err, seed_val, opts)
    local output = VM.compileBundle(bundle, opts)
    return output
end

return Pipeline
