-- Clean-room Stateful Stream Encoder for AzureVM
-- Packs Prototypes into encrypted binary stream with Base85 + S-Box + per-PC PRF
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero bit/bit32)

local Seed = require("azurevm.frontend.seed")

local Encoder = {}

local SUB_MAP = {
    EQ = 1, LT = 2, LE = 3,
    ADD = 4, SUB = 5, MUL = 6, DIV = 7, MOD = 8, POW = 9,
}

local POW41 = 2199023255552 -- 2^41
local POW38 = 274877906944  -- 2^38

local CHAR_LUT = {}
for i = 0, 255 do CHAR_LUT[i] = string.char(i) end

local function write_u8(buf, v)
    buf[#buf + 1] = CHAR_LUT[v % 256]
end

local function write_u16(buf, v)
    v = math.floor(v) % 65536
    buf[#buf + 1] = CHAR_LUT[v % 256] .. CHAR_LUT[math.floor(v / 256) % 256]
end

local function write_u32(buf, v)
    v = math.floor(v) % 4294967296
    local b1 = v % 256
    local b2 = math.floor(v / 256) % 256
    local b3 = math.floor(v / 65536) % 256
    local b4 = math.floor(v / 16777216) % 256
    buf[#buf + 1] = CHAR_LUT[b1] .. CHAR_LUT[b2] .. CHAR_LUT[b3] .. CHAR_LUT[b4]
end

local function write_u48(buf, v)
    v = math.floor(v)
    local b1 = v % 256; v = math.floor(v / 256)
    local b2 = v % 256; v = math.floor(v / 256)
    local b3 = v % 256; v = math.floor(v / 256)
    local b4 = v % 256; v = math.floor(v / 256)
    local b5 = v % 256; v = math.floor(v / 256)
    local b6 = v % 256
    buf[#buf + 1] = CHAR_LUT[b1] .. CHAR_LUT[b2] .. CHAR_LUT[b3] .. CHAR_LUT[b4] .. CHAR_LUT[b5] .. CHAR_LUT[b6]
end

local function write_f64(buf, num)
    local sign = 0
    if num ~= num then
        -- NaN
        buf[#buf + 1] = string.char(0, 0, 0, 0, 0, 0, 248, 127)
        return
    end
    if num == 0 then
        if 1 / num == -math.huge then
            sign = 128
        end
        buf[#buf + 1] = string.char(0, 0, 0, 0, 0, 0, 0, sign)
        return
    end
    if num < 0 then
        sign = 128
        num = -num
    end
    if num == math.huge then
        buf[#buf + 1] = string.char(0, 0, 0, 0, 0, 0, 240, sign + 127)
        return
    end
    local mantissa, exp = math.frexp(num)
    exp = exp + 1022
    local m
    if exp <= 0 then
        -- Subnormal
        m = math.floor(num * (2 ^ 1022) * (2 ^ 52) + 0.5)
        exp = 0
    else
        m = math.floor((mantissa * 2 - 1) * (2 ^ 52) + 0.5)
        if m >= 4503599627370496 then
            m = 0
            exp = exp + 1
        end
    end
    local b1 = m % 256; m = math.floor(m / 256)
    local b2 = m % 256; m = math.floor(m / 256)
    local b3 = m % 256; m = math.floor(m / 256)
    local b4 = m % 256; m = math.floor(m / 256)
    local b5 = m % 256; m = math.floor(m / 256)
    local b6 = m % 256; m = math.floor(m / 256)
    local b7 = (exp % 16) * 16 + (m % 16)
    local b8 = sign + math.floor(exp / 16)
    buf[#buf + 1] = string.char(b1, b2, b3, b4, b5, b6, b7, b8)
end

local function adler32(data)
    local a, b = 1, 0
    for i = 1, #data do
        a = (a + data:byte(i)) % 65521
        b = (b + a) % 65521
    end
    return b * 65536 + a
end

local function base85_encode(data, alpha)
    local pad = (4 - (#data % 4)) % 4
    if pad > 0 then
        data = data .. string.rep("\0", pad)
    end
    local out = {}
    local idx = 1
    for i = 1, #data, 4 do
        local b1, b2, b3, b4 = data:byte(i, i + 3)
        local val = b1 * 16777216 + b2 * 65536 + b3 * 256 + b4
        local c5 = val % 85 + 1; val = math.floor(val / 85)
        local c4 = val % 85 + 1; val = math.floor(val / 85)
        local c3 = val % 85 + 1; val = math.floor(val / 85)
        local c2 = val % 85 + 1; val = math.floor(val / 85)
        local c1 = val % 85 + 1
        out[idx] = alpha:sub(c1, c1) .. alpha:sub(c2, c2) .. alpha:sub(c3, c3) .. alpha:sub(c4, c4) .. alpha:sub(c5, c5)
        idx = idx + 1
    end
    return table.concat(out), pad
end

function Encoder.encode(bundle, isa, options)
    options = options or {}
    local prng = Seed.new(bundle.seed or 12345)

    -- 1. Build randomized S-Box (0..255)
    local sbox_arr = {}
    for i = 0, 255 do sbox_arr[i + 1] = i end
    prng:shuffle(sbox_arr)
    local sbox = {}
    local inv_sbox = {}
    for i = 0, 255 do
        local v = sbox_arr[i + 1]
        sbox[i] = v
        inv_sbox[v] = i
    end

    -- 2. Build randomized Base85 alphabet (safe printable chars)
    local base_chars = {}
    for c = 33, 126 do
        local ch = string.char(c)
        if ch ~= '"' and ch ~= "'" and ch ~= "\\" and ch ~= "[" and ch ~= "]" then
            base_chars[#base_chars + 1] = ch
        end
    end
    prng:shuffle(base_chars)
    local alpha_chars = {}
    for i = 1, 85 do alpha_chars[i] = base_chars[i] end
    local a85_alpha = table.concat(alpha_chars)

    -- Per-build randomized PRF multipliers (strictly exact within IEEE-754 2^53)
    local k1_c1 = prng:range(500000, 1000000000) * 2 + 1
    local k1_c2 = prng:range(500000, 1000000000) * 2 + 1
    local k2_c1 = prng:range(500000, 1000000000) * 2 + 1
    local k2_c2 = prng:range(500000, 1000000000) * 2 + 1
    local stream_mul = prng:range(2000, 131071) * 2 + 1
    local str_c1 = prng:range(5, 125) * 2 + 1
    local str_c2 = prng:range(3, 125) * 2 + 1
    local w_mix  = prng:range(1001, 65535) * 2 + 1
    local k1_sb_mul = prng:range(1001, 65535) * 2 + 1
    local k2_sb_mul = prng:range(1001, 65535) * 2 + 1
    local psig_mul1 = prng:range(1001, 65535) * 2 + 1
    local psig_mul2 = prng:range(1001, 65535) * 2 + 1
    local active_sub_map = isa.sub_map or SUB_MAP

    -- 3. Serialize prototypes into binary stream
    -- Placeholder 4 bytes for directory offset
    local buf = { "\0\0\0\0" }
    local cur_len = 4
    local proto_offsets = {}

    local function emit_chunk(parts)
        local s = table.concat(parts)
        buf[#buf + 1] = s
        cur_len = cur_len + #s
    end

    for p_i = 1, #bundle.protos do
        local p = bundle.protos[p_i]
        proto_offsets[p.id] = cur_len + 1 -- 1-based byte offset in decoded _BIN

        local entry_key = prng:range(100000, 2000000000)
        local pbuf = {}

        write_u16(pbuf, p.num_params or 0)
        write_u8(pbuf, p.is_vararg and 1 or 0)
        write_u16(pbuf, p.max_stack or 2)
        write_u32(pbuf, entry_key)
        write_u32(pbuf, #p.constants)
        write_u32(pbuf, #p.instructions)
        write_u16(pbuf, #p.upvals)
        write_u16(pbuf, #p.children)

        local psig = ((p.num_params or 0) * 131 + (p.is_vararg and 1 or 0) * 257 + (p.max_stack or 2) * 17 + (#p.constants) * 31 + (#p.instructions) * 7 + (#p.upvals) * 19 + (#p.children) * 23) % 65536

        -- Constants (strings encrypted with sbox + nonce)
        for c_i = 1, #p.constants do
            local c = p.constants[c_i]
            if c.kind == "nil" then
                write_u8(pbuf, 0)
                psig = (psig * 33 + 1) % 65536
            elseif c.kind == "bool" then
                write_u8(pbuf, 1)
                write_u8(pbuf, c.val and 1 or 0)
                psig = (psig * 33 + (c.val and 3 or 2)) % 65536
            elseif c.kind == "num" then
                write_u8(pbuf, 2)
                local is_nz = c.is_neg_zero or (c.val == 0 and 1 / c.val == -math.huge)
                write_u8(pbuf, is_nz and 1 or 0)
                write_f64(pbuf, c.val)
                psig = (psig * 33 + (is_nz and 5 or 4)) % 65536
            elseif c.kind == "str" then
                write_u8(pbuf, 3)
                local str_val = c.val or ""
                local slen = #str_val
                local nonce = prng:range(1, 2000000000)
                write_u32(pbuf, slen)
                write_u32(pbuf, nonce)
                psig = (psig * 33 + (slen + (nonce % 256)) % 256 + 7) % 65536
                local s_enc = {}
                for j = 1, slen do
                    local k = (nonce + (entry_key % 256) + j * str_c1 + (j * j) * str_c2) % 256
                    local ob = str_val:byte(j)
                    s_enc[j] = CHAR_LUT[sbox[(ob + k) % 256]]
                end
                pbuf[#pbuf + 1] = table.concat(s_enc)
            end
        end

        -- Upvalues
        for u_i = 1, #p.upvals do
            local u = p.upvals[u_i]
            write_u8(pbuf, u.in_stack and 1 or 0)
            write_u16(pbuf, u.idx or 0)
            psig = (psig * 33 + (u.in_stack and 1 or 0) * 29 + (u.idx or 0)) % 65536
        end

        -- Children IDs
        for ch_i = 1, #p.children do
            write_u32(pbuf, p.children[ch_i])
            psig = (psig * 33 + (p.children[ch_i] % 256)) % 65536
        end

        -- Instructions (encrypted per-PC with PRF(entry_key, pc))
        for pc = 1, #p.instructions do
            local inst = p.instructions[pc]
            local op_pair = isa.op_map[inst.op]
            if not op_pair then
                error("Encoder: unknown instruction op " .. tostring(inst.op))
            end
            local op_id = op_pair[prng:range(1, #op_pair)]
            local a = (inst.a or 0) % 512
            local b = (inst.b or 0) % 512
            local c = (inst.c or 0) % 512
            local kb = inst.kb and 1 or 0
            local kc = inst.kc and 1 or 0
            local sub_id = (inst.sub_op and active_sub_map[inst.sub_op]) or 0

            local bx_sbx = 0
            if inst.sbx ~= nil then
                bx_sbx = (inst.sbx + 131072) % 1048576
            elseif inst.bx ~= nil then
                bx_sbx = inst.bx % 1048576
            end
            local call_b = (inst.call_b or 0) % 512
            local call_c = (inst.call_c or 0) % 512

            local fvals = {
                op = op_id, a = a, b = b, c = c,
                kb = kb, kc = kc, sid = sub_id,
            }
            local w1 = 0
            local mult = 1
            for _, fld in ipairs(isa.w1_fields) do
                w1 = w1 + fvals[fld.name] * mult
                mult = mult * fld.radix
            end
            local w2_vals = {
                bx_sbx = bx_sbx, call_b = call_b, call_c = call_c,
            }
            local w2 = 0
            local m2 = 1
            for _, fld in ipairs(isa.w2_fields) do
                w2 = w2 + w2_vals[fld.name] * m2
                m2 = m2 * fld.radix
            end

            local sb_val = inv_sbox[(pc + (entry_key % 256)) % 256]
            local kh_add = p.enc_key_hash or 0
            local k1 = ((entry_key % 65536) * k1_c1 + pc * k1_c2 + sb_val * k1_sb_mul + kh_add + psig * psig_mul1) % POW41
            local ew1 = (w1 + k1) % POW41

            local k2 = ((entry_key % 65536) * k2_c1 + pc * k2_c2 + (ew1 % 65536) * w_mix + sb_val * k2_sb_mul + kh_add + psig * psig_mul2) % POW38
            local ew2 = (w2 + k2) % POW38

            write_u48(pbuf, ew1)
            write_u48(pbuf, ew2)
        end

        emit_chunk(pbuf)
    end

    -- Write directory at end
    local dir_offset = cur_len + 1
    local dbuf = {}
    write_u32(dbuf, #bundle.protos)
    for i = 1, #bundle.protos do
        write_u32(dbuf, proto_offsets[i] or 0)
    end
    emit_chunk(dbuf)

    -- Patch dir_offset at bytes 1..4
    local hdr_buf = {}
    write_u32(hdr_buf, dir_offset)
    buf[1] = hdr_buf[1]

    local raw_bin = table.concat(buf)
    local checksum = adler32(raw_bin)

    -- 4. Stream-encrypt raw_bin with S-Box + rolling key
    local stream_k0 = prng:range(100000, 2000000000)
    local stream_k1 = prng:range(100000, 2000000000)
    local enc_bytes = {}
    local st = stream_k0
    for i = 1, #raw_bin do
        st = (st * stream_mul + stream_k1 + i) % 4294967296
        local ks = math.floor(st / 65536) % 256
        local b = raw_bin:byte(i)
        enc_bytes[i] = CHAR_LUT[sbox[(b + ks) % 256]]
    end
    local enc_bin = table.concat(enc_bytes)

    -- 5. Base85 encode
    local blob, pad = base85_encode(enc_bin, a85_alpha)

    return {
        seed       = bundle.seed,
        isa        = isa,
        root_id    = bundle.root.id,
        a85_alpha  = a85_alpha,
        blob       = blob,
        pad        = pad,
        checksum   = checksum,
        inv_sbox   = inv_sbox,
        stream_k0  = stream_k0,
        stream_k1  = stream_k1,
        stream_mul = stream_mul,
        k1_c1      = k1_c1,
        k1_c2      = k1_c2,
        k2_c1      = k2_c1,
        k2_c2      = k2_c2,
        k1_sb_mul  = k1_sb_mul,
        k2_sb_mul  = k2_sb_mul,
        psig_mul1  = psig_mul1,
        psig_mul2  = psig_mul2,
        str_c1     = str_c1,
        str_c2     = str_c2,
        w_mix      = w_mix,
        base85_encode = base85_encode,
    }
end

return Encoder
