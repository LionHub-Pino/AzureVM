-- Clean-room Compiler Entrypoint for AzureVM
-- Coordinates AST -> IR -> Obfuscation Passes -> ProtoBundle
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)

local AstToIR   = require("azurevm.compiler.ast_to_ir")
local IrStrings = require("azurevm.passes.ir_strings")
local IrMba     = require("azurevm.passes.ir_mba")
local IrOpaque  = require("azurevm.passes.ir_opaque")
local IrCff     = require("azurevm.passes.ir_cff")
local Fusion    = require("azurevm.compiler.fusion")
local Emitter   = require("azurevm.compiler.emitter")
local Seed      = require("azurevm.frontend.seed")

local Compiler = {
    AstToIR   = AstToIR,
    IrStrings = IrStrings,
    IrMba     = IrMba,
    IrOpaque  = IrOpaque,
    IrCff     = IrCff,
    Fusion    = Fusion,
    Emitter   = Emitter,
}

function Compiler.compile(ast, seed, opts)
    opts = opts or {}
    local prng = (type(seed) == "table" and seed.range) and seed or Seed.new(type(seed) == "number" and seed or 12345)
    local num_seed = type(seed) == "number" and seed or prng.seed

    -- 1. Lower AST to Canonical IR
    local module = AstToIR.compile(ast, num_seed)

    -- 2. Apply IR Obfuscation Passes
    if opts.SplitStrings then
        IrStrings.run(module, prng, opts.SplitStrings_opts or opts)
    end

    if opts.MixedBooleanArithmetic or opts.NumbersToExpressions then
        IrMba.run(module, prng, opts.Mba_opts or opts)
    end

    if opts.OpaquePredicates then
        IrOpaque.run(module, prng, opts.Opaque_opts or opts)
    end

    if opts.DeepControlFlowFlattening or opts.ControlFlowFlattening then
        IrCff.run(module, prng, opts.Cff_opts or opts)
    end

    if opts.MacroFusion ~= false then
        Fusion.run(module, prng, opts)
    end

    -- 3. Emit ProtoBundle
    local bundle = Emitter.emit(module, prng, opts)
    return bundle
end

return Compiler
