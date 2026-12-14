-- src/cli.lua
--
-- Backward-compatible CLI entry point for AzureVM v6.0.0 (Pure-Lua Clean-Room Engine).
-- AST pipeline design inspired by Prometheus (by levno-710).
-- Prefer `azure_obf.lua` for new scripts and automation.

local function script_path()
	local info = debug.getinfo(2, "S")
	local str = info and info.source and info.source:sub(2) or ""
	return str:match("(.*[/%\\])") or "./"
end

local base = script_path()
package.path = base .. "?.lua;" .. base .. "?/init.lua;" .. package.path

local Config   = require("config")
local Logger   = require("logger")
local colors   = require("colors")
local Presets  = require("presets")
local Pipeline = require("azurevm.pipeline")
local Seed     = require("azurevm.frontend.seed")

Logger.logLevel = Logger.LogLevel.Info
Logger.errorCallback = function(...)
	local args = { ... }
	local message = table.concat(args, " ")
	io.stderr:write(colors(Config.NameUpper .. ": " .. message, "red") .. "\n")
	os.exit(1)
end

local function print_help()
	print(Config.NameAndVersion .. " CLI (Pure-Lua Clean-Room Engine)")
	print("Usage: lua cli.lua [options] <input.lua>")
	print("  (Recommended entrypoint: lua5.1 azure_obf.lua <input.lua> [options])")
	print("")
	print("Options:")
	print("  --preset, --p <name>   Use preset (default: AzureCore)")
	print("  --out, --o <file>      Set output path")
	print("  --seed <number>        Integer 1..2147483647 for deterministic builds")
	print("  --header <text>        Custom line-1 comment header")
	print("  --compact              Emit single physical line including header")
	print("  --Lua51                Force Lua 5.1 target")
	print("  --LuaU                 Force LuaU target")
	print("  --nocolors             Disable colored logs")
	print("  --saveerrors           Persist errors to <input>.error.txt")
	print("  --version, -v          Print CLI version")
	print("  --help, -h             Print this help message")
end

local function file_exists(file)
	local f = io.open(file, "rb")
	if f then
		f:close()
		return true
	end
	return false
end

local function read_file(file)
	local f = io.open(file, "rb")
	if not f then
		return nil
	end
	local content = f:read("*a")
	f:close()
	return content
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

local cli_args = arg or {}
if cli_args[1] == "--version" or cli_args[1] == "-v" then
	print(Config.NameAndVersion)
	os.exit(0)
end

if cli_args[1] == "--help" or cli_args[1] == "-h" or cli_args[1] == "help" then
	print_help()
	os.exit(0)
end

local function run_cli()
	local config, sourceFile, outFile, luaVersion, headerText, seedVal
	local compact = false

	colors.enabled = true

	local i = 1
	while i <= #cli_args do
		local curr = cli_args[i]
		if curr:sub(1, 1) == "-" then
			if curr == "--preset" or curr == "--p" then
				i = i + 1
				local presetName = cli_args[i]
				local preset = presetName and Presets[presetName]
				if not preset then
					Logger:error(string.format('A preset with the name "%s" was not found!', tostring(presetName)))
				end
				config = clone_table(preset)
			elseif curr == "--out" or curr == "--o" or curr == "-o" then
				i = i + 1
				outFile = cli_args[i]
				if not outFile then
					Logger:error("Missing value for " .. curr)
				end
			elseif curr == "--seed" then
				i = i + 1
				local n = tonumber(cli_args[i])
				if not n or n ~= n or n < 1 or n > 2147483647 or n % 1 ~= 0 then
					Logger:error("Seed must be an integer between 1 and 2147483647")
				end
				seedVal = n
			elseif curr == "--header" then
				i = i + 1
				headerText = cli_args[i]
				if not headerText then
					Logger:error("Missing value for --header")
				end
			elseif curr == "--compact" then
				compact = true
			elseif curr == "--nocolors" then
				colors.enabled = false
			elseif curr == "--Lua51" then
				luaVersion = "Lua51"
			elseif curr == "--LuaU" then
				luaVersion = "LuaU"
			elseif curr == "--saveerrors" then
				Logger.errorCallback = function(...)
					local args = { ... }
					local message = table.concat(args, " ")
					io.stderr:write(colors(Config.NameUpper .. ": " .. message, "red") .. "\n")
					if sourceFile then
						local fileName = sourceFile:sub(-4) == ".lua" and sourceFile:sub(1, -5) .. ".error.txt"
							or sourceFile .. ".error.txt"
						local handle = io.open(fileName, "w")
						if handle then
							handle:write(message)
							handle:close()
						end
					end
					os.exit(1)
				end
			else
				Logger:warn(string.format('The option "%s" is not valid and therefore ignored', curr))
			end
		else
			if sourceFile then
				Logger:error(string.format('Unexpected argument "%s"', curr))
			end
			sourceFile = tostring(curr)
		end
		i = i + 1
	end

	if not sourceFile then
		Logger:error("No input file was specified!")
	end

	if not config then
		config = clone_table(Presets.AzureCore)
	end

	config.LuaVersion = luaVersion or config.LuaVersion
	if compact then
		config.Compact = true
	end
	if headerText ~= nil then
		config.Header = headerText
	end

	if not file_exists(sourceFile) then
		Logger:error(string.format('The file "%s" was not found!', sourceFile))
	end

	if not outFile then
		if sourceFile:sub(-4) == ".lua" then
			outFile = sourceFile:sub(1, -5) .. ".obfuscated.lua"
		else
			outFile = sourceFile .. ".obfuscated.lua"
		end
	end

	local source = read_file(sourceFile)
	if not source or #source == 0 then
		Logger:error(string.format('The file "%s" is empty!', sourceFile))
	end

	local pipeline = Pipeline:fromConfig(config)
	local finalSeed = seedVal or (config.Seed and config.Seed > 0 and config.Seed) or Seed.random()
	pipeline.Seed = finalSeed
	pipeline.seed = finalSeed

	local out = pipeline:apply(source)
	Logger:info(string.format('Writing output to "%s"', outFile))

	local handle = io.open(outFile, "wb")
	if not handle then
		Logger:error(string.format('Cannot write output file "%s"', outFile))
	end
	handle:write(out)
	handle:close()
end

local ok, err = xpcall(run_cli, function(e)
	return tostring(e)
end)
if not ok then
	local message = tostring(err):gsub("^.-:%d+:%s*", "")
	io.stderr:write(colors(Config.NameUpper .. ": " .. message, "red") .. "\n")
	os.exit(1)
end
