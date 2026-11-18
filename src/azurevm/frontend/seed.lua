-- Clean-room deterministic PRNG & seed validation for AzureVM
-- Pure Lua 5.1 / LuaJIT compatible (53-bit exact integer arithmetic, zero bit/bit32)

local Seed = {}

Seed.MIN = 1
Seed.MAX = 2147483647 -- 2^31 - 1

local MOD32 = 4294967296 -- 2^32
local floor = math.floor

-- Precompute 4-bit XOR table for portable 32-bit XOR without bit/bit32
local XOR4 = {}
for a = 0, 15 do
    local row = {}
    for b = 0, 15 do
        local res = 0
        local bitval = 1
        local x, y = a, b
        for _ = 1, 4 do
            local xb = x % 2
            local yb = y % 2
            if xb ~= yb then
                res = res + bitval
            end
            x = (x - xb) / 2
            y = (y - yb) / 2
            bitval = bitval * 2
        end
        row[b] = res
    end
    XOR4[a] = row
end

local function bxor32(a, b)
    a = a % MOD32
    b = b % MOD32
    local res = 0
    local mul = 1
    for _ = 1, 8 do
        local na = a % 16
        local nb = b % 16
        res = res + XOR4[na][nb] * mul
        a = (a - na) / 16
        b = (b - nb) / 16
        mul = mul * 16
    end
    return res
end

local function lshift32(a, n)
    local p = 1
    for _ = 1, n do p = p * 2 end
    return (a * p) % MOD32
end

local function rshift32(a, n)
    local p = 1
    for _ = 1, n do p = p * 2 end
    return floor((a % MOD32) / p)
end

local function mul32(a, b)
    a = a % MOD32
    b = b % MOD32
    local a_lo = a % 65536
    local a_hi = (a - a_lo) / 65536
    local b_lo = b % 65536
    local b_hi = (b - b_lo) / 65536
    local low = a_lo * b_lo
    local mid = (a_lo * b_hi + a_hi * b_lo) % 65536
    return (low + mid * 65536) % MOD32
end

local function hashSalt(salt)
    if salt == nil then
        return 0
    elseif type(salt) == "number" then
        if salt ~= salt then return 0x9E3779B9 end
        return floor(salt) % MOD32
    else
        local s = tostring(salt)
        local h = 2166136261 -- FNV-1a offset basis
        for i = 1, #s do
            h = bxor32(h, s:byte(i))
            h = mul32(h, 16777619)
        end
        return h
    end
end

function Seed.validate(val)
    if type(val) == "number" and val == val and val >= Seed.MIN and val <= Seed.MAX and val % 1 == 0 then
        return true, val
    end
    return false, "Seed must be an integer between 1 and 2147483647"
end

local fallback_seq = 0

function Seed.random()
    if io and io.open then
        local f = io.open("/dev/urandom", "rb")
        if f then
            local bytes = f:read(4)
            f:close()
            if bytes and #bytes == 4 then
                local a, b, c, d = bytes:byte(1, 4)
                local raw = a + b * 256 + c * 65536 + d * 16777216
                return (raw % Seed.MAX) + Seed.MIN
            end
        end
    end

    -- Monotonic fallback when /dev/urandom is unavailable
    fallback_seq = (fallback_seq + 1) % Seed.MAX
    local t = (os and os.time and os.time()) or 0
    local c = (os and os.clock and floor(os.clock() * 1000000)) or 0
    local addr_str = tostring({}):match("0x([0-9a-fA-F]+)")
    local addr = (addr_str and tonumber(addr_str, 16)) or 0

    local state = bxor32(t % MOD32, mul32(c % MOD32, 2654435761))
    state = bxor32(state, addr % MOD32)
    state = (state + mul32(fallback_seq, 2246822519)) % MOD32
    state = bxor32(state, rshift32(state, 16))
    state = mul32(state, 2246822519)
    state = bxor32(state, rshift32(state, 13))
    return (state % Seed.MAX) + Seed.MIN
end

local PRNG = {}
PRNG.__index = PRNG

function PRNG:next32()
    -- Xorshift32 + Mulberry output mixer for strong bit diffusion
    local x = self.state
    x = bxor32(x, lshift32(x, 13))
    x = bxor32(x, rshift32(x, 17))
    x = bxor32(x, lshift32(x, 5))
    if x == 0 then
        x = 0x6D2B79F5
    end
    self.state = x
    local z = bxor32(x, rshift32(x, 15))
    z = mul32(z, 0x85EBCA6B)
    z = bxor32(z, rshift32(z, 13))
    return z
end

function PRNG:nextFloat()
    return self:next32() / MOD32
end

function PRNG:nextInt(lo, hi)
    if hi == nil then
        hi = lo
        lo = 1
    end
    if lo > hi then
        error("Seed:nextInt invalid range: lo > hi", 2)
    end
    if lo == hi then
        return lo
    end
    local span = hi - lo + 1
    local v = lo + floor((self:next32() / MOD32) * span)
    if v > hi then v = hi end
    if v < lo then v = lo end
    return v
end

function PRNG:range(lo, hi)
    return self:nextInt(lo, hi)
end

function PRNG:random(lo, hi)
    if lo == nil then
        return self:nextFloat()
    elseif hi == nil then
        return self:nextInt(1, lo)
    else
        return self:nextInt(lo, hi)
    end
end

function PRNG:bool(prob)
    if prob == nil then
        return (self:next32() % 2) == 1
    end
    return self:nextFloat() < prob
end

function PRNG:shuffle(arr)
    for i = #arr, 2, -1 do
        local j = self:nextInt(1, i)
        arr[i], arr[j] = arr[j], arr[i]
    end
    return arr
end

function PRNG:fork(sub_salt)
    local derived = self:nextInt(Seed.MIN, Seed.MAX)
    return Seed.new(derived, sub_salt)
end

function Seed.new(seed, salt)
    local ok, err = Seed.validate(seed)
    if not ok then
        error(err, 2)
    end
    local s = bxor32(seed % MOD32, hashSalt(salt))
    s = bxor32(s, 0x9E3779B9)
    if s == 0 then
        s = 0x6D2B79F5
    end
    local inst = setmetatable({
        seed = seed,
        state = s,
    }, PRNG)
    -- Warm up initial state
    for _ = 1, 4 do
        inst:next32()
    end
    return inst
end

return Seed
