-- prometheus.lua
--
-- Compatibility shim for AzureVM v6.0.0 (Pure-Lua Clean-Room Engine).
-- Zero Prometheus runtime dependency.
-- Historical AST pipeline design inspired by Prometheus (by levno-710).

local function script_path()
	local info = debug.getinfo(2, "S")
	local str = info and info.source and info.source:sub(2) or ""
	return str:match("(.*[/%\\])") or "./"
end

local oldPkgPath = package.path
local base = script_path()
package.path = base .. "?.lua;" .. base .. "?/init.lua;" .. package.path

local function readonly(tbl)
	return setmetatable({}, {
		__index = tbl,
		__newindex = function()
			error("Attempt to modify readonly config table", 2)
		end,
		__metatable = false,
	})
end

local Pipeline  = require("azurevm.pipeline")
local AzureVM   = require("azurevm")
local highlight = require("highlightlua")
local colors    = require("colors")
local Logger    = require("logger")
local Presets   = require("presets")
local Config    = require("config")

package.path = oldPkgPath

return {
	Pipeline  = Pipeline,
	AzureVM   = AzureVM,
	colors    = colors,
	Config    = readonly(Config),
	Logger    = Logger,
	highlight = highlight,
	Presets   = Presets,
}
