-- config.lua
--
-- Global configuration metadata for AzureVM v6.0.0 (Pure-Lua Clean-Room Engine).
-- AST pipeline design inspired by Prometheus (by levno-710).

local NAME = "AzureVM"
local REVISION = "Pure-Lua"
local VERSION = "v6.0.0"

for _, currArg in pairs(arg or {}) do
	if currArg == "--CI" then
		local releaseName = string.gsub(string.format("%s %s %s", NAME, REVISION, VERSION), "%s", "-")
		print(releaseName)
	end

	if currArg == "--FullVersion" then
		print(VERSION)
	end
end

return {
	Name = NAME,
	NameUpper = string.upper(NAME),
	NameAndVersion = string.format("%s %s", NAME, VERSION),
	Version = VERSION,
	Revision = REVISION,
	IdentPrefix = "__azurevm_",

	SPACE = " ",
	TAB = "\t",
}
