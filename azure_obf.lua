#!/usr/bin/env lua
--[[
    AzureVM v7.2.0 (AzureObf) - Pure-Lua Clean-Room VM Obfuscator
    Zero Prometheus runtime dependency; zero loadstring compilation.
    AST pipeline design inspired by Prometheus (by levno-710).
]]

local VERSION = "v7.2.0"

local function script_path()
    local str = debug.getinfo(1, "S").source:sub(2)
    return str:match("(.*[/%\\])") or "./"
end

local base_dir = script_path()
package.path = base_dir .. "src/?.lua;" .. base_dir .. "src/?/init.lua;" .. package.path

local Pipeline = require("azurevm.pipeline")
local Seed     = require("azurevm.frontend.seed")

local BANNER = [[
================================================================================
       ___                             ____  __      ____  
      /   | ____  __  __________      / __ \/ /_    / __/  
     / /| |/_  / / / / / ___/ _ \    / / / / __ \  / /_    
    / ___ | / /_/ /_/ / /  /  __/   / /_/ / /_/ / / __/    
   /_/  |_|/___/\__,_/_/   \___/    \____/_.___(_)_/       
                                                           
   AzureVM ]] .. VERSION .. [[ — Pure-Lua Clean-Room VM Obfuscator
   Custom opcode mapping - keyed SPN dispatch - rolling instruction encoding
================================================================================
]]

local function print_help()
    print(BANNER)
    print("Usage: lua azure_obf.lua <input.lua> [options]")
    print("")
    print("Options:")
    print("  -o, --out <file>       Output destination (default: <input>_protected.lua)")
    print("  --preset <name>        Protection profile (default: AzureCore):")
    print("                           AzureCore      : Baseline AzureVM mode 14 (alias: Classic, Default)")
    print("                           Azure14        : IR string/MBA transforms + mode 14 (alias: Stealth)")
    print("                           Azure15        : IR string/MBA transforms + mode 15 (alias: v15)")
    print("                           Azure15_2      : Full IR passes + Keyed SPN + Macro Fusion + Anti-Tamper")
    print("                           AzureUltra     : Pure VM mode 15 + SPN + Fusion + Retry (alias: PureVM, pure)")
    print("                           AzureGod       : IR transforms + 1.5x decoys, mode 14 (alias: Khoidieu)")
    print("                           AzureGod15     : IR transforms + 1.5x decoys, mode 15 (alias: Biendieu, Hardcore)")
    print("                           AzureGodUltra  : Deep CFF + MBA + Opaque + SPN + Retry (alias: Dudieu, Immortal)")
    print("                           Fast           : Minimal VM overhead (0.2x decoys)")
    print("                           Balanced       : Balanced IR transforms + mode 14 (alias: Standard)")
    print("                           Hardened       : Deep CFF + MBA + Opaque + mode 15 + Retry")
    print("                           Research       : Deterministic seed + IR transforms + mode 15")
    print("                           Weak           : Light IR string split + mode 14 (alias: Basic, Life)")
    print("                           Medium         : Balanced IR transforms + mode 14")
    print("                           Strong         : Full IR transforms + mode 15 + Anti-Tamper (alias: Solid, Shield)")
    print("                           Vmify          : Pure VM virtualization, zero IR passes")
    print("                           Minify         : Minimal VM wrapper (alias: Clean, Lite)")
    print("  --header <text>        Custom comment header (default: AzureVM v7.2.0 header)")
    print("  --compact              Emit a single physical line, including header")
    print("  --retry-count <N>      Payload retries 0..100; also --retry-count=N (Ultra: 3)")
    print("  --seed <number>        Integer 1..2147483647 for deterministic compilation")
    print("  -v, --version          Show version info")
    print("  -h, --help             Show this help menu")
    print("")
    print("Examples:")
    print("  lua5.1 azure_obf.lua main.lua -o main_obf.lua")
    print("  lua5.1 azure_obf.lua script.lua --preset AzureCore -o out.lua")
    print("  lua5.1 azure_obf.lua script.lua --preset AzureUltra --compact -o out.lua")
    print("  lua5.1 azure_obf.lua game.lua --preset AzureGodUltra --seed 99999 -o out.lua")
end

local function clone_table(value)
    if type(value) ~= "table" then
        return value
    end
    local copy = {}
    for k, v in pairs(value) do
        copy[k] = clone_table(v)
    end
    return copy
end

local args = { ... }
if #args == 0 then
    print_help()
    os.exit(0)
end

local input_file = nil
local output_file = nil
local preset = "AzureCore"
local seed = nil
local header_text = nil
local compact = false
local retry_count = nil

local function fail(message)
    io.stderr:write("[-] Error: " .. tostring(message) .. "\n")
    os.exit(1)
end

local function option_value(index, option)
    local value = args[index + 1]
    if not value or value:match("^%-%-") then
        fail("Missing value for " .. option)
    end
    return value
end

local function parse_retry_count(value)
    local count = tonumber(value)
    if not count or count ~= count or count < 0 or count > 100 or count % 1 ~= 0 then
        fail("Retry count must be an integer between 0 and 100")
    end
    return count
end

local function parse_seed(value)
    local num = tonumber(value)
    if not num or num ~= num or num < 1 or num > 2147483647 or num % 1 ~= 0 then
        fail("Seed must be an integer between 1 and 2147483647")
    end
    return num
end

local i = 1
while i <= #args do
    local arg = args[i]
    if arg == "-h" or arg == "--help" then
        print_help()
        os.exit(0)
    elseif arg == "-v" or arg == "--version" then
        print("AzureVM " .. VERSION .. " (Pure-Lua Clean-Room Edition)")
        os.exit(0)
    elseif arg == "-o" or arg == "--out" then
        output_file = option_value(i, arg)
        i = i + 1
    elseif arg == "--preset" then
        preset = option_value(i, arg)
        i = i + 1
    elseif arg == "--compact" then
        compact = true
    elseif arg == "--retry-count" then
        retry_count = parse_retry_count(option_value(i, arg))
        i = i + 1
    elseif arg:match("^%-%-retry%-count=") then
        retry_count = parse_retry_count(arg:match("=(.*)$"))
    elseif arg == "--header" then
        header_text = option_value(i, arg)
        i = i + 1
    elseif arg == "--seed" then
        seed = parse_seed(option_value(i, arg))
        i = i + 1
    elseif not input_file and not arg:match("^%-") then
        input_file = arg
    else
        fail("Unexpected argument: " .. arg)
    end
    i = i + 1
end

local presets = require("presets")
local base_config = presets[preset]
if not base_config then
    fail("Unknown preset: " .. preset)
end

-- Clone preset config so repeated in-process runs never mutate shared presets
local pipeline_config = clone_table(base_config)
pipeline_config.Steps = pipeline_config.Steps or {}

if seed == nil then
    if pipeline_config.Seed and pipeline_config.Seed > 0 then
        seed = pipeline_config.Seed
    else
        seed = Seed.random()
    end
end

if retry_count ~= nil then
    local found = false
    for _, step in ipairs(pipeline_config.Steps) do
        if step.Name == "SafeRetryWrapper" then
            step.Settings = step.Settings or {}
            step.Settings.RetryCount = retry_count
            found = true
        end
    end
    if not found and retry_count > 0 then
        local vm_index
        for index, step in ipairs(pipeline_config.Steps) do
            if step.Name == "AzureVM" or step.Name == "Vmify" then
                vm_index = index
            end
        end
        if not vm_index then
            fail("--retry-count requires an AzureVM preset")
        end
        table.insert(pipeline_config.Steps, vm_index + 1, {
            Name = "SafeRetryWrapper",
            Settings = { RetryCount = retry_count },
        })
    end
end

if not input_file then
    fail("No input file specified.")
end

if not output_file then
    output_file = input_file:gsub("%.lua$", "") .. "_protected.lua"
    if output_file == input_file then
        output_file = input_file .. ".protected.lua"
    end
end

-- Read source file
local f_in = io.open(input_file, "rb")
if not f_in then
    fail("Cannot open input file: " .. input_file)
end
local source_code = f_in:read("*a")
f_in:close()
if not source_code or #source_code == 0 then
    fail("Input file is empty (0 bytes): " .. input_file)
end

local lph_ver = 14
for _, step in ipairs(pipeline_config.Steps) do
    if (step.Name == "AzureVM" or step.Name == "Vmify") and step.Settings and step.Settings.LuraphVersion then
        lph_ver = step.Settings.LuraphVersion
    end
end

print(BANNER)
print(string.format("[*] Target Script : %s (%d bytes)", input_file, #source_code))
print(string.format("[*] Preset        : %s", preset))
print(string.format("[*] Engine Mode   : AzureVM %s (template mode %d)", VERSION, lph_ver))
print(string.format("[*] PRNG Seed     : %d", seed))
if compact then
    print("[*] Output Format : Single-line compact")
end
print("")

local clock_start = os.clock()

print("[1/2] Loading preset configuration...")
if header_text ~= nil or compact then
    if header_text ~= nil then
        pipeline_config.Header = header_text
    end
    if compact then
        pipeline_config.Compact = true
    end
    for _, step in ipairs(pipeline_config.Steps) do
        if step.Name == "AzureVM" or step.Name == "Vmify" then
            step.Settings = step.Settings or {}
            if header_text ~= nil then
                step.Settings.Header = header_text
            end
            if compact then
                step.Settings.Compact = true
            end
        end
    end
end

print("[2/2] Applying obfuscation pipeline...")
local pipeline = Pipeline:fromConfig(pipeline_config)
pipeline.Seed = seed
pipeline.seed = seed

local ok_run, final_code_or_err = pcall(function()
    return pipeline:apply(source_code)
end)

if not ok_run then
    fail(tostring(final_code_or_err))
end

local elapsed = os.clock() - clock_start

-- Write output
local f_out = io.open(output_file, "wb")
if not f_out then
    fail("Cannot write to output file: " .. output_file)
end
f_out:write(final_code_or_err)
f_out:close()

print("")
print(string.format("[+] Obfuscation successfully completed in %.2f seconds!", elapsed))
print(string.format("[+] Output File: %s (%d bytes)", output_file, #final_code_or_err))
print("[+] AzureVM " .. VERSION .. " output generated. Run tests before deploying to your target runtime.")
