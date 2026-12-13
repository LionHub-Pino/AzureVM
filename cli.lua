-- cli.lua
--
-- Backward-compatible launcher for AzureVM v6.0.0 CLI.
-- AST pipeline design inspired by Prometheus (by levno-710).
-- Prefer `azure_obf.lua` as the primary CLI entrypoint.

local function script_path()
	local info = debug.getinfo(2, "S")
	local str = info and info.source and info.source:sub(2) or ""
	return str:match("(.*[/%\\])") or ""
end

package.path = script_path() .. "?.lua;" .. script_path() .. "src/?.lua;" .. script_path() .. "src/?/init.lua;" .. package.path
require("src.cli")
