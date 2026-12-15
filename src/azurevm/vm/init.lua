-- Clean-room VM Subsystem Entrypoint for AzureVM
-- Coordinates ISA generation, Bytecode Encoding, and Code Generation
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)

local ISA          = require("azurevm.vm.isa")
local Encoder      = require("azurevm.vm.encoder")
local Generator    = require("azurevm.vm.generator")
local RetryWrapper = require("azurevm.vm.retry_wrapper")
local Runtime      = require("azurevm.vm.runtime")
local StateMachine = require("azurevm.vm.statemachine")

local VM = {
    ISA          = ISA,
    Encoder      = Encoder,
    Generator    = Generator,
    RetryWrapper = RetryWrapper,
    Runtime      = Runtime,
    StateMachine = StateMachine,
}

function VM.compileBundle(bundle, opts)
    opts = opts or {}
    local output
    if opts.Mode == "StateMachine" then
        output = StateMachine.emit(bundle, opts)
    else
        local isa = ISA.new(bundle.seed or 12345)
        local encoded = Encoder.encode(bundle, isa, opts)
        output = Generator.emit(encoded, opts)
    end

    if opts.RetryCount and opts.RetryCount > 0 then
        output = RetryWrapper.wrap(output, opts.RetryCount, opts.Compact, bundle.seed)
    end

    return output
end

return VM
