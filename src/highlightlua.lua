-- highlightlua.lua
--
-- Lightweight standalone Lua syntax highlighter (zero external Prometheus deps).
-- Historical inspiration: Prometheus (by levno-710).

local colors = require("colors")

local keywords = {
	["and"] = true, ["break"] = true, ["do"] = true, ["else"] = true,
	["elseif"] = true, ["end"] = true, ["false"] = true, ["for"] = true,
	["function"] = true, ["goto"] = true, ["if"] = true, ["in"] = true,
	["local"] = true, ["nil"] = true, ["not"] = true, ["or"] = true,
	["repeat"] = true, ["return"] = true, ["then"] = true, ["true"] = true,
	["until"] = true, ["while"] = true,
}

local defaultGlobals = {
	["string"] = true, ["table"] = true, ["math"] = true,
	["bit32"] = true, ["bit"] = true, ["os"] = true, ["io"] = true,
}

return function(code)
	if type(code) ~= "string" then
		return ""
	end
	local out = {}
	local i, n = 1, #code
	while i <= n do
		local c = code:sub(i, i)
		if c == "-" and code:sub(i, i + 1) == "--" then
			local j = code:find("\n", i, true) or (n + 1)
			out[#out + 1] = colors(code:sub(i, j - 1), "grey")
			i = j
		elseif c == '"' or c == "'" then
			local j = i + 1
			while j <= n do
				local ch = code:sub(j, j)
				if ch == "\\" then
					j = j + 2
				elseif ch == c then
					j = j + 1
					break
				else
					j = j + 1
				end
			end
			out[#out + 1] = colors(code:sub(i, j - 1), "green")
			i = j
		elseif c:match("[%a_]") then
			local j = code:match("()[%W]", i) or (n + 1)
			local word = code:sub(i, j - 1)
			if keywords[word] then
				out[#out + 1] = colors(word, "yellow")
			elseif defaultGlobals[word] then
				out[#out + 1] = colors(word, "red")
			else
				out[#out + 1] = word
			end
			i = j
		elseif c:match("%d") then
			local j = code:match("()[^%w%.]", i) or (n + 1)
			out[#out + 1] = colors(code:sub(i, j - 1), "red")
			i = j
		else
			out[#out + 1] = c
			i = i + 1
		end
	end
	return table.concat(out)
end
