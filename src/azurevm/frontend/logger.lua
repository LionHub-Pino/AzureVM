-- Clean-room Logger & ANSI color utility for AzureVM
-- Pure Lua 5.1 / LuaJIT compatible

local Logger = {}

local LogLevel = {
    Silent = -1,
    Error  = 0,
    Warn   = 1,
    Log    = 2,
    Info   = 2,
    Debug  = 3,
}

Logger.LogLevel = LogLevel
Logger.logLevel = LogLevel.Log
Logger.prefix = "AzureVM"
Logger.useColors = true

local ANSI = {
    reset   = "\27[0m",
    bold    = "\27[1m",
    red     = "\27[31m",
    green   = "\27[32m",
    yellow  = "\27[33m",
    magenta = "\27[35m",
    cyan    = "\27[36m",
    grey    = "\27[90m",
}

Logger.Colors = ANSI

local function formatArgs(...)
    local n = select("#", ...)
    if n == 0 then
        return ""
    elseif n == 1 then
        return tostring((...))
    end
    local parts = {}
    for i = 1, n do
        parts[i] = tostring(select(i, ...))
    end
    return table.concat(parts, " ")
end

local function colorize(self, code, text)
    if self.useColors and code then
        return code .. text .. ANSI.reset
    end
    return text
end

Logger.debugCallback = function(self, msg)
    print(colorize(self, ANSI.grey, "[" .. self.prefix .. ":DEBUG] " .. msg))
end

Logger.logCallback = function(self, msg)
    print(colorize(self, ANSI.cyan, "[" .. self.prefix .. "] ") .. msg)
end

Logger.warnCallback = function(self, msg)
    print(colorize(self, ANSI.yellow, "[" .. self.prefix .. ":WARN] " .. msg))
end

Logger.errorCallback = function(self, msg)
    local formatted = "[-] Error: " .. msg
    if io and io.stderr then
        io.stderr:write(colorize(self, ANSI.red, formatted) .. "\n")
    else
        print(colorize(self, ANSI.red, formatted))
    end
end

local LoggerMT = { __index = Logger }

function Logger.new(opts)
    local inst = setmetatable({}, LoggerMT)
    if type(opts) == "table" then
        if opts.logLevel ~= nil then inst.logLevel = opts.logLevel end
        if opts.prefix ~= nil then inst.prefix = opts.prefix end
        if opts.useColors ~= nil then inst.useColors = opts.useColors end
        if opts.debugCallback ~= nil then inst.debugCallback = opts.debugCallback end
        if opts.logCallback ~= nil then inst.logCallback = opts.logCallback end
        if opts.warnCallback ~= nil then inst.warnCallback = opts.warnCallback end
        if opts.errorCallback ~= nil then inst.errorCallback = opts.errorCallback end
    end
    return inst
end

function Logger:debug(...)
    if self.logLevel >= LogLevel.Debug then
        local msg = formatArgs(...)
        self:debugCallback(msg)
    end
end

function Logger:log(...)
    if self.logLevel >= LogLevel.Log then
        local msg = formatArgs(...)
        self:logCallback(msg)
    end
end

function Logger:info(...)
    if self.logLevel >= LogLevel.Info then
        local msg = formatArgs(...)
        self:logCallback(msg)
    end
end

function Logger:warn(...)
    if self.logLevel >= LogLevel.Warn then
        local msg = formatArgs(...)
        self:warnCallback(msg)
    end
end

function Logger:error(...)
    local msg = formatArgs(...)
    if self.logLevel >= LogLevel.Error then
        self:errorCallback(msg)
    end
    error("[-] Error: " .. msg, 2)
end

return Logger
