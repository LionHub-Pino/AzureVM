-- Clean-room Polymorphic In-Flight Streaming VM Generator for AzureVM
-- Zero _raw_p handover, zero _pts instruction table, zero _INV_MAP opcode strings
-- Pure Lua 5.1 / LuaJIT / Roblox Luau compatible (zero Prometheus, zero loadstring)

local Runtime = require("azurevm.vm.runtime")
local Seed    = require("azurevm.frontend.seed")

local Generator = {}

local function obf_num(n, prng)
    if n == 0 then
        local r = prng:range(17, 991)
        return string.format("(%d-%d)", r, r)
    end
    local mode = prng:range(1, 3)
    if mode == 1 then
        local a = prng:range(13, 251)
        local b = math.floor(n / a)
        if b >= 3 then
            local c = n - a * b
            if c == 0 then
                b = b - 1
                c = a
            end
            if c > 0 then
                return string.format("(%d*%d+%d)", a, b, c)
            else
                return string.format("(%d*%d-%d)", a, b, -c)
            end
        end
    end
    if mode == 2 then
        local r1 = prng:range(111, 99999)
        local r2 = prng:range(17, 991)
        return string.format("(%d-%d+%d)", n + r1 - r2, r1, r2)
    else
        local r1 = prng:range(101, 50000)
        local r2 = prng:range(13, 997)
        return string.format("((%d+%d)-%d)", n + r1, r2, r1 + r2)
    end
end

local function obf_num_rt(n, prng, rt_z)
    if not rt_z then return obf_num(n, prng) end
    local mode = prng:range(1, 3)
    if n == 0 then
        local r = prng:range(17, 991)
        return string.format("((%d+%s)-%d)", r, rt_z, r)
    end
    if mode == 1 then
        local a = prng:range(13, 251)
        local b = math.floor(n / a)
        if b >= 3 then
            local c = n - a * b
            if c == 0 then b = b - 1; c = a end
            if c > 0 then
                return string.format("((%d+%s)*%d+%d)", a, rt_z, b, c)
            else
                return string.format("((%d+%s)*%d-%d)", a, rt_z, b, -c)
            end
        end
    end
    if mode == 2 then
        local r1 = prng:range(111, 99999)
        return string.format("((%d-%s)-%d)", n + r1, rt_z, r1)
    else
        local r1 = prng:range(101, 50000)
        local r2 = prng:range(13, 997)
        return string.format("((%d+%s+%d)-%d)", n + r1, rt_z, r2, r1 + r2)
    end
end

local function build_safe_header(header_text, compact)
    if not header_text or header_text == "" then
        header_text = "This file was protected using HydroVm v3.2 [Protected]"
    end
    local safe_hdr = header_text:gsub("[\r\n]+", " ")
    if compact then
        local equals = "==="
        while safe_hdr:find("]" .. equals .. "]", 1, true) do
            equals = equals .. "="
        end
        return "--[" .. equals .. "[" .. safe_hdr .. "]" .. equals .. "]"
    else
        return "-- " .. safe_hdr
    end
end

local function make_op_handlers()
    return {
        MOVE = [==[ @@M_R@@[@@M_a@@]=@@M_R@@[@@M_b@@] ]==],
        LOADK = [==[ @@M_R@@[@@M_a@@]=@@M_get_k@@(@@M_bx@@) ]==],
        LOADBOOL = [==[ @@M_R@@[@@M_a@@]=(@@M_b@@~=0) if @@M_c@@~=0 then @@M_pc@@=@@M_pc@@+1 end ]==],
        LOADNIL = [==[ for @@M_i@@=@@M_a@@,@@M_b@@ do @@M_R@@[@@M_i@@]=nil end ]==],
        GETUPVAL = [==[ local @@M_u@@=@@M_inherited_uvs@@[@@M_b@@+1] @@M_R@@[@@M_a@@]=@@M_u@@ and @@M_get_uv@@(@@M_u@@) ]==],
        SETUPVAL = [==[ local @@M_u@@=@@M_inherited_uvs@@[@@M_b@@+1] if @@M_u@@ then @@M_set_uv@@(@@M_u@@,@@M_R@@[@@M_a@@]) end ]==],
        GETGLOBAL = [==[ local @@M_k@@=@@M_get_k@@(@@M_bx@@) local @@M_gv@@=(@@M_fenv@@ and @@M_RGET@@(@@M_fenv@@,@@M_k@@)) or @@M_SG@@[@@M_k@@] or @@M_RGET@@(_G,@@M_k@@) if @@M_gv@@==nil then @@M_gv@@=_G[@@M_k@@] end @@M_R@@[@@M_a@@]=@@M_gv@@ ]==],
        SETGLOBAL = [==[ _G[@@M_get_k@@(@@M_bx@@)]=@@M_R@@[@@M_a@@] ]==],
        NEWTABLE = [==[ @@M_R@@[@@M_a@@]={} ]==],
        GETTABLE = [==[ local @@M_k@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) @@M_R@@[@@M_a@@]=@@M_R@@[@@M_b@@][@@M_k@@] ]==],
        SETTABLE = [==[ local @@M_k@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) @@M_R@@[@@M_a@@][@@M_k@@]=@@M_v@@ ]==],
        SELF = [==[ local @@M_k@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) local @@M_o@@=@@M_R@@[@@M_b@@] @@M_R@@[@@M_a@@+1]=@@M_o@@ @@M_R@@[@@M_a@@]=@@M_o@@[@@M_k@@] ]==],
        ADD = [==[ @@M_R@@[@@M_a@@]=@@M_rkb@@(@@M_kb@@,@@M_b@@)+@@M_rkc@@(@@M_kc@@,@@M_c@@) ]==],
        SUB = [==[ @@M_R@@[@@M_a@@]=@@M_rkb@@(@@M_kb@@,@@M_b@@)-@@M_rkc@@(@@M_kc@@,@@M_c@@) ]==],
        MUL = [==[ @@M_R@@[@@M_a@@]=@@M_rkb@@(@@M_kb@@,@@M_b@@)*@@M_rkc@@(@@M_kc@@,@@M_c@@) ]==],
        DIV = [==[ @@M_R@@[@@M_a@@]=@@M_rkb@@(@@M_kb@@,@@M_b@@)/@@M_rkc@@(@@M_kc@@,@@M_c@@) ]==],
        MOD = [==[ @@M_R@@[@@M_a@@]=@@M_rkb@@(@@M_kb@@,@@M_b@@)%@@M_rkc@@(@@M_kc@@,@@M_c@@) ]==],
        POW = [==[ @@M_R@@[@@M_a@@]=@@M_rkb@@(@@M_kb@@,@@M_b@@)^@@M_rkc@@(@@M_kc@@,@@M_c@@) ]==],
        UNM = [==[ @@M_R@@[@@M_a@@]=-@@M_R@@[@@M_b@@] ]==],
        NOT = [==[ @@M_R@@[@@M_a@@]=not @@M_R@@[@@M_b@@] ]==],
        LEN = [==[ @@M_R@@[@@M_a@@]=#@@M_R@@[@@M_b@@] ]==],
        CONCAT = [==[ local @@M_s@@=@@M_R@@[@@M_c@@] for @@M_i@@=@@M_c@@-1,@@M_b@@,-1 do @@M_s@@=@@M_R@@[@@M_i@@]..@@M_s@@ end @@M_R@@[@@M_a@@]=@@M_s@@ ]==],
        JMP = [==[ @@M_pc@@=@@M_pc@@+@@M_sbx@@ ]==],
        EQ = [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) if (@@M_v1@@==@@M_v2@@)~=(@@M_a@@~=0) then @@M_pc@@=@@M_pc@@+1 end ]==],
        LT = [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) if (@@M_v1@@<@@M_v2@@)~=(@@M_a@@~=0) then @@M_pc@@=@@M_pc@@+1 end ]==],
        LE = [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) if (@@M_v1@@<=@@M_v2@@)~=(@@M_a@@~=0) then @@M_pc@@=@@M_pc@@+1 end ]==],
        TEST = [==[ if (@@M_R@@[@@M_a@@]==nil or @@M_R@@[@@M_a@@]==false)==(@@M_c@@~=0) then @@M_pc@@=@@M_pc@@+1 end ]==],
        TESTSET = [==[ if (@@M_R@@[@@M_b@@]==nil or @@M_R@@[@@M_b@@]==false)==(@@M_c@@~=0) then @@M_pc@@=@@M_pc@@+1 else @@M_R@@[@@M_a@@]=@@M_R@@[@@M_b@@] end ]==],
        CALL = [==[ local @@M_args@@={} local @@M_na@@=(@@M_b@@==0) and (@@M_top@@-@@M_a@@) or (@@M_b@@-1) for @@M_i@@=1,@@M_na@@ do @@M_args@@[@@M_i@@]=@@M_R@@[@@M_a@@+@@M_i@@] end local @@M_res@@=@@M_pk@@(@@M_R@@[@@M_a@@](@@M_UNP@@(@@M_args@@,1,@@M_na@@))) if @@M_c@@==0 then @@M_top@@=@@M_a@@+@@M_res@@.n-1 for @@M_i@@=1,@@M_res@@.n do @@M_R@@[@@M_a@@+@@M_i@@-1]=@@M_res@@[@@M_i@@] end else for @@M_i@@=1,@@M_c@@-1 do @@M_R@@[@@M_a@@+@@M_i@@-1]=@@M_res@@[@@M_i@@] end end ]==],
        TAILCALL = [==[ local @@M_args@@={} local @@M_na@@=(@@M_b@@==0) and (@@M_top@@-@@M_a@@) or (@@M_b@@-1) for @@M_i@@=1,@@M_na@@ do @@M_args@@[@@M_i@@]=@@M_R@@[@@M_a@@+@@M_i@@] end @@M_close_uvs@@(0) return @@M_RET_SENTINEL@@,@@M_pk@@(@@M_R@@[@@M_a@@](@@M_UNP@@(@@M_args@@,1,@@M_na@@))) ]==],
        RETURN = [==[ @@M_close_uvs@@(0) if @@M_b@@==0 then local @@M_ret@@={n=0} local @@M_ri@@=1 for @@M_i@@=@@M_a@@,@@M_top@@ do @@M_ret@@[@@M_ri@@]=@@M_R@@[@@M_i@@] @@M_ri@@=@@M_ri@@+1 end @@M_ret@@.n=@@M_ri@@-1 return @@M_RET_SENTINEL@@,@@M_ret@@ elseif @@M_b@@==1 then return @@M_RET_SENTINEL@@,{n=0} else local @@M_ret@@={n=@@M_b@@-1} local @@M_ri@@=1 for @@M_i@@=@@M_a@@,@@M_a@@+@@M_b@@-2 do @@M_ret@@[@@M_ri@@]=@@M_R@@[@@M_i@@] @@M_ri@@=@@M_ri@@+1 end return @@M_RET_SENTINEL@@,@@M_ret@@ end ]==],
        FORPREP = [==[ @@M_R@@[@@M_a@@]=@@M_R@@[@@M_a@@]-@@M_R@@[@@M_a@@+2] @@M_pc@@=@@M_pc@@+@@M_sbx@@ ]==],
        FORLOOP = [==[ local @@M_st@@=@@M_R@@[@@M_a@@+2] local @@M_ix@@=@@M_R@@[@@M_a@@]+@@M_st@@ local @@M_lm@@=@@M_R@@[@@M_a@@+1] @@M_R@@[@@M_a@@]=@@M_ix@@ if (@@M_st@@>0 and @@M_ix@@<=@@M_lm@@) or (@@M_st@@<=0 and @@M_ix@@>=@@M_lm@@) then @@M_R@@[@@M_a@@+3]=@@M_ix@@ @@M_pc@@=@@M_pc@@+@@M_sbx@@ end ]==],
        TFORLOOP = [==[ local @@M_gen@@,@@M_st@@,@@M_in@@=@@M_R@@[@@M_a@@],@@M_R@@[@@M_a@@+1],@@M_R@@[@@M_a@@+2] local @@M_res@@=@@M_pk@@(@@M_gen@@(@@M_st@@,@@M_in@@)) for @@M_i@@=1,@@M_c@@ do @@M_R@@[@@M_a@@+2+@@M_i@@]=@@M_res@@[@@M_i@@] end if @@M_R@@[@@M_a@@+3]~=nil then @@M_R@@[@@M_a@@+2]=@@M_R@@[@@M_a@@+3] else @@M_pc@@=@@M_pc@@+1 end ]==],
        SETLIST = [==[ local @@M_cnt@@=(@@M_b@@==0) and (@@M_top@@-@@M_a@@) or @@M_b@@ local @@M_off@@=(@@M_c@@-1)*50 local @@M_t@@=@@M_R@@[@@M_a@@] for @@M_i@@=1,@@M_cnt@@ do @@M_t@@[@@M_off@@+@@M_i@@]=@@M_R@@[@@M_a@@+@@M_i@@] end ]==],
        CLOSE = [==[ @@M_close_uvs@@(@@M_a@@) ]==],
        CLOSURE = [==[ local @@M_cid@@=@@M_ch@@[@@M_bx@@+1] local @@M_cp@@=@@M_parse_proto@@(@@M_cid@@) local @@M_cuvs@@={} for @@M_ui@@=1,#@@M_cp@@.uvs do local @@M_ud@@=@@M_cp@@.uvs[@@M_ui@@] if @@M_ud@@[1] then @@M_cuvs@@[@@M_ui@@]=@@M_open_uv@@(@@M_ud@@[2]) else @@M_cuvs@@[@@M_ui@@]=@@M_inherited_uvs@@[@@M_ud@@[2]+1] end end local @@M_kh@@=0 if @@M_kb@@ then local @@M_ks@@=@@M_TS@@(@@M_R@@[@@M_c@@]) @@M_kh@@=5381 for @@M_ki@@=1,#@@M_ks@@ do @@M_kh@@=(@@M_kh@@*33+@@M_BYTE@@(@@M_ks@@,@@M_ki@@))%4294967296 end end @@M_R@@[@@M_a@@]=@@M_make_closure@@(@@M_cid@@,@@M_cuvs@@,@@M_kh@@) ]==],
        VARARG = [==[ local @@M_np@@=@@M_p@@.np local @@M_n@@=@@M_vargs@@.n-@@M_np@@ if @@M_n@@<0 then @@M_n@@=0 end if @@M_b@@==0 then @@M_top@@=@@M_a@@+@@M_n@@-1 for @@M_i@@=1,@@M_n@@ do @@M_R@@[@@M_a@@+@@M_i@@-1]=@@M_vargs@@[@@M_np@@+@@M_i@@] end else for @@M_i@@=1,@@M_b@@-1 do @@M_R@@[@@M_a@@+@@M_i@@-1]=@@M_vargs@@[@@M_np@@+@@M_i@@] end end ]==],
        LOADK_SETTABLE = [==[ local @@M_k@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) @@M_R@@[@@M_a@@][@@M_k@@]=@@M_get_k@@(@@M_bx@@) ]==],
        GETGLOBAL_CALL = [==[ local @@M_gk@@=@@M_get_k@@(@@M_bx@@) local @@M_fn@@=(@@M_fenv@@ and @@M_RGET@@(@@M_fenv@@,@@M_gk@@)) or @@M_SG@@[@@M_gk@@] or @@M_RGET@@(_G,@@M_gk@@) if @@M_fn@@==nil then @@M_fn@@=_G[@@M_gk@@] end @@M_R@@[@@M_a@@]=@@M_fn@@ local @@M_args@@={} local @@M_na@@=(@@M_cb@@==0) and (@@M_top@@-@@M_a@@) or (@@M_cb@@-1) for @@M_i@@=1,@@M_na@@ do @@M_args@@[@@M_i@@]=@@M_R@@[@@M_a@@+@@M_i@@] end local @@M_res@@=@@M_pk@@(@@M_fn@@(@@M_UNP@@(@@M_args@@,1,@@M_na@@))) if @@M_cc@@==0 then @@M_top@@=@@M_a@@+@@M_res@@.n-1 for @@M_i@@=1,@@M_res@@.n do @@M_R@@[@@M_a@@+@@M_i@@-1]=@@M_res@@[@@M_i@@] end else for @@M_i@@=1,@@M_cc@@-1 do @@M_R@@[@@M_a@@+@@M_i@@-1]=@@M_res@@[@@M_i@@] end end ]==],
        SELF_CALL = [==[ local @@M_k@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) local @@M_o@@=@@M_R@@[@@M_b@@] @@M_R@@[@@M_a@@+1]=@@M_o@@ local @@M_fn@@=@@M_o@@[@@M_k@@] @@M_R@@[@@M_a@@]=@@M_fn@@ local @@M_args@@={@@M_o@@} local @@M_na@@=(@@M_cb@@==0) and (@@M_top@@-@@M_a@@) or (@@M_cb@@-1) for @@M_i@@=2,@@M_na@@ do @@M_args@@[@@M_i@@]=@@M_R@@[@@M_a@@+@@M_i@@] end local @@M_res@@=@@M_pk@@(@@M_fn@@(@@M_UNP@@(@@M_args@@,1,@@M_na@@))) if @@M_cc@@==0 then @@M_top@@=@@M_a@@+@@M_res@@.n-1 for @@M_i@@=1,@@M_res@@.n do @@M_R@@[@@M_a@@+@@M_i@@-1]=@@M_res@@[@@M_i@@] end else for @@M_i@@=1,@@M_cc@@-1 do @@M_R@@[@@M_a@@+@@M_i@@-1]=@@M_res@@[@@M_i@@] end end ]==],
        COMPARE_JMP = [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) local @@M_res@@=(@@M_sid@@==1 and @@M_v1@@==@@M_v2@@) or (@@M_sid@@==2 and @@M_v1@@<@@M_v2@@) or (@@M_sid@@==3 and @@M_v1@@<=@@M_v2@@) if @@M_res@@==(@@M_a@@~=0) then @@M_pc@@=@@M_pc@@+@@M_sbx@@ end ]==],
        MOVE_RETURN = [==[ @@M_R@@[@@M_a@@]=@@M_R@@[@@M_b@@] @@M_close_uvs@@(0) return @@M_RET_SENTINEL@@,{n=1,@@M_R@@[@@M_a@@]} ]==],
        LOADK_ADD = [==[ @@M_R@@[@@M_a@@]=@@M_R@@[@@M_b@@]+@@M_get_k@@(@@M_bx@@) ]==],
        ARITH_STORE = [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) if @@M_sid@@==4 then @@M_R@@[@@M_a@@]=@@M_v1@@+@@M_v2@@ elseif @@M_sid@@==5 then @@M_R@@[@@M_a@@]=@@M_v1@@-@@M_v2@@ elseif @@M_sid@@==6 then @@M_R@@[@@M_a@@]=@@M_v1@@*@@M_v2@@ elseif @@M_sid@@==7 then @@M_R@@[@@M_a@@]=@@M_v1@@/@@M_v2@@ elseif @@M_sid@@==8 then @@M_R@@[@@M_a@@]=@@M_v1@@%@@M_v2@@ elseif @@M_sid@@==9 then @@M_R@@[@@M_a@@]=@@M_v1@@^@@M_v2@@ end ]==],
        GETTABLE_ADD = [==[ local @@M_k@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) @@M_R@@[@@M_a@@]=@@M_R@@[@@M_b@@][@@M_k@@]+@@M_get_k@@(@@M_bx@@) ]==],
    }
end

local function make_op_variants()
    return {
        MOVE = {
            [==[ @@M_R@@[@@M_a@@]=@@M_R@@[@@M_b@@] ]==],
            [==[ local @@M_v1@@=@@M_R@@[@@M_b@@] @@M_R@@[@@M_a@@]=@@M_v1@@ ]==],
            [==[ local @@M_i@@=@@M_a@@ @@M_R@@[@@M_i@@]=@@M_R@@[@@M_b@@] ]==],
        },
        LOADK = {
            [==[ @@M_R@@[@@M_a@@]=@@M_get_k@@(@@M_bx@@) ]==],
            [==[ local @@M_v1@@=@@M_get_k@@(@@M_bx@@) @@M_R@@[@@M_a@@]=@@M_v1@@ ]==],
        },
        ADD = {
            [==[ @@M_R@@[@@M_a@@]=@@M_rkb@@(@@M_kb@@,@@M_b@@)+@@M_rkc@@(@@M_kc@@,@@M_c@@) ]==],
            [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) @@M_R@@[@@M_a@@]=@@M_v1@@+@@M_v2@@ ]==],
        },
        SUB = {
            [==[ @@M_R@@[@@M_a@@]=@@M_rkb@@(@@M_kb@@,@@M_b@@)-@@M_rkc@@(@@M_kc@@,@@M_c@@) ]==],
            [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) @@M_R@@[@@M_a@@]=@@M_v1@@-@@M_v2@@ ]==],
        },
        MUL = {
            [==[ @@M_R@@[@@M_a@@]=@@M_rkb@@(@@M_kb@@,@@M_b@@)*@@M_rkc@@(@@M_kc@@,@@M_c@@) ]==],
            [==[ local @@M_v1@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) local @@M_v2@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) @@M_R@@[@@M_a@@]=@@M_v2@@*@@M_v1@@ ]==],
        },
        JMP = {
            [==[ @@M_pc@@=@@M_pc@@+@@M_sbx@@ ]==],
            [==[ local @@M_v1@@=@@M_sbx@@ @@M_pc@@=@@M_pc@@+@@M_v1@@ ]==],
        },
        GETGLOBAL = {
            [==[ local @@M_k@@=@@M_get_k@@(@@M_bx@@) local @@M_gv@@=(@@M_fenv@@ and @@M_RGET@@(@@M_fenv@@,@@M_k@@)) or @@M_SG@@[@@M_k@@] or @@M_RGET@@(_G,@@M_k@@) if @@M_gv@@==nil then @@M_gv@@=_G[@@M_k@@] end @@M_R@@[@@M_a@@]=@@M_gv@@ ]==],
            [==[ local @@M_k@@=@@M_get_k@@(@@M_bx@@) local @@M_gv@@=(@@M_fenv@@ and @@M_RGET@@(@@M_fenv@@,@@M_k@@)) or @@M_SG@@[@@M_k@@] or @@M_RGET@@(_G,@@M_k@@) @@M_R@@[@@M_a@@]=(@@M_gv@@~=nil) and @@M_gv@@ or _G[@@M_k@@] ]==],
        },
        GETTABLE = {
            [==[ local @@M_k@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) @@M_R@@[@@M_a@@]=@@M_R@@[@@M_b@@][@@M_k@@] ]==],
            [==[ local @@M_o@@=@@M_R@@[@@M_b@@] local @@M_k@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) @@M_R@@[@@M_a@@]=@@M_o@@[@@M_k@@] ]==],
        },
        SETTABLE = {
            [==[ local @@M_k@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) @@M_R@@[@@M_a@@][@@M_k@@]=@@M_v@@ ]==],
            [==[ local @@M_t@@=@@M_R@@[@@M_a@@] local @@M_k@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) @@M_t@@[@@M_k@@]=@@M_rkc@@(@@M_kc@@,@@M_c@@) ]==],
        },
        DIV = {
            [==[ @@M_R@@[@@M_a@@]=@@M_rkb@@(@@M_kb@@,@@M_b@@)/@@M_rkc@@(@@M_kc@@,@@M_c@@) ]==],
            [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) @@M_R@@[@@M_a@@]=@@M_v1@@/@@M_v2@@ ]==],
        },
        MOD = {
            [==[ @@M_R@@[@@M_a@@]=@@M_rkb@@(@@M_kb@@,@@M_b@@)%@@M_rkc@@(@@M_kc@@,@@M_c@@) ]==],
            [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) @@M_R@@[@@M_a@@]=@@M_v1@@%@@M_v2@@ ]==],
        },
        EQ = {
            [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) if (@@M_v1@@==@@M_v2@@)~=(@@M_a@@~=0) then @@M_pc@@=@@M_pc@@+1 end ]==],
            [==[ local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) if (@@M_a@@==0)==(@@M_v1@@==@@M_v2@@) then @@M_pc@@=@@M_pc@@+1 end ]==],
        },
        LT = {
            [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) if (@@M_v1@@<@@M_v2@@)~=(@@M_a@@~=0) then @@M_pc@@=@@M_pc@@+1 end ]==],
            [==[ local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) if (@@M_a@@==0)==(@@M_v1@@<@@M_v2@@) then @@M_pc@@=@@M_pc@@+1 end ]==],
        },
        TEST = {
            [==[ if (@@M_R@@[@@M_a@@]==nil or @@M_R@@[@@M_a@@]==false)==(@@M_c@@~=0) then @@M_pc@@=@@M_pc@@+1 end ]==],
            [==[ local @@M_v1@@=@@M_R@@[@@M_a@@] if (not @@M_v1@@)==(@@M_c@@~=0) then @@M_pc@@=@@M_pc@@+1 end ]==],
        },
        CALL = {
            [==[ local @@M_args@@={} local @@M_na@@=(@@M_b@@==0) and (@@M_top@@-@@M_a@@) or (@@M_b@@-1) for @@M_i@@=1,@@M_na@@ do @@M_args@@[@@M_i@@]=@@M_R@@[@@M_a@@+@@M_i@@] end local @@M_res@@=@@M_pk@@(@@M_R@@[@@M_a@@](@@M_UNP@@(@@M_args@@,1,@@M_na@@))) if @@M_c@@==0 then @@M_top@@=@@M_a@@+@@M_res@@.n-1 for @@M_i@@=1,@@M_res@@.n do @@M_R@@[@@M_a@@+@@M_i@@-1]=@@M_res@@[@@M_i@@] end else for @@M_i@@=1,@@M_c@@-1 do @@M_R@@[@@M_a@@+@@M_i@@-1]=@@M_res@@[@@M_i@@] end end ]==],
            [==[ local @@M_fn@@=@@M_R@@[@@M_a@@] local @@M_na@@=(@@M_b@@~=0) and (@@M_b@@-1) or (@@M_top@@-@@M_a@@) local @@M_args@@={} for @@M_i@@=1,@@M_na@@ do @@M_args@@[@@M_i@@]=@@M_R@@[@@M_a@@+@@M_i@@] end local @@M_res@@=@@M_pk@@(@@M_fn@@(@@M_UNP@@(@@M_args@@,1,@@M_na@@))) local @@M_lim@@=(@@M_c@@==0) and @@M_res@@.n or (@@M_c@@-1) if @@M_c@@==0 then @@M_top@@=@@M_a@@+@@M_lim@@-1 end for @@M_i@@=1,@@M_lim@@ do @@M_R@@[@@M_a@@+@@M_i@@-1]=@@M_res@@[@@M_i@@] end ]==],
        },
        RETURN = {
            [==[ @@M_close_uvs@@(0) if @@M_b@@==0 then local @@M_ret@@={n=0} local @@M_ri@@=1 for @@M_i@@=@@M_a@@,@@M_top@@ do @@M_ret@@[@@M_ri@@]=@@M_R@@[@@M_i@@] @@M_ri@@=@@M_ri@@+1 end @@M_ret@@.n=@@M_ri@@-1 return @@M_RET_SENTINEL@@,@@M_ret@@ elseif @@M_b@@==1 then return @@M_RET_SENTINEL@@,{n=0} else local @@M_ret@@={n=@@M_b@@-1} local @@M_ri@@=1 for @@M_i@@=@@M_a@@,@@M_a@@+@@M_b@@-2 do @@M_ret@@[@@M_ri@@]=@@M_R@@[@@M_i@@] @@M_ri@@=@@M_ri@@+1 end return @@M_RET_SENTINEL@@,@@M_ret@@ end ]==],
            [==[ @@M_close_uvs@@(0) if @@M_b@@==1 then return @@M_RET_SENTINEL@@,{n=0} end local @@M_hi@@=(@@M_b@@==0) and @@M_top@@ or (@@M_a@@+@@M_b@@-2) local @@M_ret@@={} local @@M_ri@@=0 for @@M_i@@=@@M_a@@,@@M_hi@@ do @@M_ri@@=@@M_ri@@+1 @@M_ret@@[@@M_ri@@]=@@M_R@@[@@M_i@@] end @@M_ret@@.n=@@M_ri@@ return @@M_RET_SENTINEL@@,@@M_ret@@ ]==],
        },
        FORLOOP = {
            [==[ local @@M_st@@=@@M_R@@[@@M_a@@+2] local @@M_ix@@=@@M_R@@[@@M_a@@]+@@M_st@@ local @@M_lm@@=@@M_R@@[@@M_a@@+1] @@M_R@@[@@M_a@@]=@@M_ix@@ if (@@M_st@@>0 and @@M_ix@@<=@@M_lm@@) or (@@M_st@@<=0 and @@M_ix@@>=@@M_lm@@) then @@M_R@@[@@M_a@@+3]=@@M_ix@@ @@M_pc@@=@@M_pc@@+@@M_sbx@@ end ]==],
            [==[ local @@M_ix@@=@@M_R@@[@@M_a@@]+@@M_R@@[@@M_a@@+2] @@M_R@@[@@M_a@@]=@@M_ix@@ local @@M_st@@=@@M_R@@[@@M_a@@+2] local @@M_lm@@=@@M_R@@[@@M_a@@+1] if (@@M_st@@<=0 and @@M_ix@@>=@@M_lm@@) or (@@M_st@@>0 and @@M_ix@@<=@@M_lm@@) then @@M_R@@[@@M_a@@+3]=@@M_ix@@ @@M_pc@@=@@M_pc@@+@@M_sbx@@ end ]==],
        },
        GETGLOBAL_CALL = {
            [==[ local @@M_gk@@=@@M_get_k@@(@@M_bx@@) local @@M_fn@@=(@@M_fenv@@ and @@M_RGET@@(@@M_fenv@@,@@M_gk@@)) or @@M_SG@@[@@M_gk@@] or @@M_RGET@@(_G,@@M_gk@@) if @@M_fn@@==nil then @@M_fn@@=_G[@@M_gk@@] end @@M_R@@[@@M_a@@]=@@M_fn@@ local @@M_args@@={} local @@M_na@@=(@@M_cb@@==0) and (@@M_top@@-@@M_a@@) or (@@M_cb@@-1) for @@M_i@@=1,@@M_na@@ do @@M_args@@[@@M_i@@]=@@M_R@@[@@M_a@@+@@M_i@@] end local @@M_res@@=@@M_pk@@(@@M_fn@@(@@M_UNP@@(@@M_args@@,1,@@M_na@@))) if @@M_cc@@==0 then @@M_top@@=@@M_a@@+@@M_res@@.n-1 for @@M_i@@=1,@@M_res@@.n do @@M_R@@[@@M_a@@+@@M_i@@-1]=@@M_res@@[@@M_i@@] end else for @@M_i@@=1,@@M_cc@@-1 do @@M_R@@[@@M_a@@+@@M_i@@-1]=@@M_res@@[@@M_i@@] end end ]==],
            [==[ local @@M_gk@@=@@M_get_k@@(@@M_bx@@) local @@M_fn@@=(@@M_fenv@@ and @@M_RGET@@(@@M_fenv@@,@@M_gk@@)) or @@M_SG@@[@@M_gk@@] or @@M_RGET@@(_G,@@M_gk@@) or _G[@@M_gk@@] @@M_R@@[@@M_a@@]=@@M_fn@@ local @@M_na@@=(@@M_cb@@~=0) and (@@M_cb@@-1) or (@@M_top@@-@@M_a@@) local @@M_args@@={} for @@M_i@@=1,@@M_na@@ do @@M_args@@[@@M_i@@]=@@M_R@@[@@M_a@@+@@M_i@@] end local @@M_res@@=@@M_pk@@(@@M_fn@@(@@M_UNP@@(@@M_args@@,1,@@M_na@@))) local @@M_lim@@=(@@M_cc@@==0) and @@M_res@@.n or (@@M_cc@@-1) if @@M_cc@@==0 then @@M_top@@=@@M_a@@+@@M_lim@@-1 end for @@M_i@@=1,@@M_lim@@ do @@M_R@@[@@M_a@@+@@M_i@@-1]=@@M_res@@[@@M_i@@] end ]==],
        },
        CLOSURE = {
            [==[ local @@M_cid@@=@@M_ch@@[@@M_bx@@+1] local @@M_cp@@=@@M_parse_proto@@(@@M_cid@@) local @@M_cuvs@@={} for @@M_ui@@=1,#@@M_cp@@.uvs do local @@M_ud@@=@@M_cp@@.uvs[@@M_ui@@] if @@M_ud@@[1] then @@M_cuvs@@[@@M_ui@@]=@@M_open_uv@@(@@M_ud@@[2]) else @@M_cuvs@@[@@M_ui@@]=@@M_inherited_uvs@@[@@M_ud@@[2]+1] end end local @@M_kh@@=0 if @@M_kb@@ then local @@M_ks@@=@@M_TS@@(@@M_R@@[@@M_c@@]) @@M_kh@@=5381 for @@M_ki@@=1,#@@M_ks@@ do @@M_kh@@=(@@M_kh@@*33+@@M_BYTE@@(@@M_ks@@,@@M_ki@@))%4294967296 end end @@M_R@@[@@M_a@@]=@@M_make_closure@@(@@M_cid@@,@@M_cuvs@@,@@M_kh@@) ]==],
            [==[ local @@M_cid@@=@@M_ch@@[@@M_bx@@+1] local @@M_cp@@=@@M_parse_proto@@(@@M_cid@@) local @@M_uvl@@=@@M_cp@@.uvs local @@M_cuvs@@={} for @@M_ui@@=1,#@@M_uvl@@ do local @@M_ud@@=@@M_uvl@@[@@M_ui@@] @@M_cuvs@@[@@M_ui@@]=@@M_ud@@[1] and @@M_open_uv@@(@@M_ud@@[2]) or @@M_inherited_uvs@@[@@M_ud@@[2]+1] end local @@M_kh@@=0 if @@M_kb@@ then local @@M_ks@@=@@M_TS@@(@@M_R@@[@@M_c@@]) @@M_kh@@=5381 for @@M_ki@@=1,#@@M_ks@@ do @@M_kh@@=(@@M_kh@@*33+@@M_BYTE@@(@@M_ks@@,@@M_ki@@))%4294967296 end end @@M_R@@[@@M_a@@]=@@M_make_closure@@(@@M_cid@@,@@M_cuvs@@,@@M_kh@@) ]==],
        },
        MOVE_RETURN = {
            [==[ @@M_R@@[@@M_a@@]=@@M_R@@[@@M_b@@] @@M_close_uvs@@(0) return @@M_RET_SENTINEL@@,{n=1,@@M_R@@[@@M_a@@]} ]==],
            [==[ local @@M_v1@@=@@M_R@@[@@M_b@@] @@M_R@@[@@M_a@@]=@@M_v1@@ @@M_close_uvs@@(0) return @@M_RET_SENTINEL@@,{n=1,@@M_v1@@} ]==],
        },
    }
end

local DECOY_TEMPLATES = {
    [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) @@M_R@@[@@M_a@@]=@@M_v1@@ ]==],
    [==[ local @@M_k@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) local @@M_o@@=@@M_R@@[@@M_b@@] if @@M_o@@ then @@M_R@@[@@M_a@@]=@@M_o@@[@@M_k@@] end ]==],
    [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) if (@@M_v1@@==@@M_v2@@)~=(@@M_a@@~=0) then @@M_pc@@=@@M_pc@@+1 end ]==],
    [==[ local @@M_st@@=@@M_R@@[@@M_a@@+2] local @@M_ix@@=@@M_R@@[@@M_a@@] if @@M_st@@ and @@M_ix@@ then @@M_R@@[@@M_a@@]=@@M_ix@@+@@M_st@@ end ]==],
    [==[ local @@M_t@@=@@M_R@@[@@M_a@@] if @@M_t@@ then @@M_t@@[@@M_b@@]=@@M_rkc@@(@@M_kc@@,@@M_c@@) end ]==],
    [==[ @@M_R@@[@@M_a@@]=@@M_get_k@@(@@M_bx@@) if @@M_c@@~=0 then @@M_pc@@=@@M_pc@@+1 end ]==],
    [==[ local @@M_u@@=@@M_inherited_uvs@@[@@M_b@@+1] if @@M_u@@ then @@M_R@@[@@M_a@@]=@@M_get_uv@@(@@M_u@@) end ]==],
    [==[ local @@M_v1@@=@@M_R@@[@@M_b@@] if @@M_v1@@~=nil then @@M_R@@[@@M_a@@]=not @@M_v1@@ end ]==],
    [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) if @@M_v1@@ and @@M_v2@@ then @@M_R@@[@@M_a@@]=@@M_v1@@+@@M_v2@@ end ]==],
    [==[ local @@M_v1@@=@@M_rkb@@(@@M_kb@@,@@M_b@@) local @@M_v2@@=@@M_rkc@@(@@M_kc@@,@@M_c@@) if (@@M_v1@@<@@M_v2@@)~=(@@M_a@@~=0) then @@M_pc@@=@@M_pc@@+1 end ]==],
    [==[ local @@M_t@@={} @@M_t@@[1]=@@M_R@@[@@M_b@@] @@M_R@@[@@M_a@@]=@@M_t@@ ]==],
    [==[ local @@M_k@@=@@M_get_k@@(@@M_bx@@) if @@M_k@@~=nil then @@M_R@@[@@M_a@@]=_G[@@M_k@@] end ]==],
    [==[ if @@M_R@@[@@M_a@@]==nil then @@M_pc@@=@@M_pc@@+@@M_sbx@@ end ]==],
    [==[ local @@M_s@@=@@M_R@@[@@M_c@@] if @@M_s@@ then @@M_R@@[@@M_a@@]=@@M_s@@ end ]==],
    [==[ if @@M_pc@@<0 then local @@M_args@@={} local @@M_res@@=@@M_pk@@(@@M_R@@[@@M_a@@](@@M_UNP@@(@@M_args@@,1,0))) @@M_R@@[@@M_a@@]=@@M_res@@[1] end ]==],
    [==[ if @@M_ek@@<0 then @@M_close_uvs@@(0) return @@M_RET_SENTINEL@@,{n=1,@@M_R@@[@@M_a@@]} end ]==],
}

function Generator.emit(encoded_data, options)
    options = options or {}
    local prng = Seed.new(encoded_data.seed or 12345)
    local is_compact = (options.Compact == true)



    local used_names = { _G = true, _ENV = true }
    local id_prefixes = { "a", "v", "s" }
    local function rand_ident()
        while true do
            local pfx = id_prefixes[prng:range(1, 3)]
            local num = prng:range(10, 999999)
            local id = pfx .. tostring(num)
            if not used_names[id] then
                used_names[id] = true
                return id
            end
        end
    end
    local mangle_map = {}
    local function ng()
        return rand_ident()
    end

    local s1_arr, s2_arr = {}, {}
    for i = 0, 255 do
        s1_arr[i + 1] = i
        s2_arr[i + 1] = i
    end
    prng:shuffle(s1_arr)
    prng:shuffle(s2_arr)
    local spn_s1, spn_s2 = {}, {}
    for i = 0, 255 do
        spn_s1[i] = s1_arr[i + 1]
        spn_s2[i] = s2_arr[i + 1]
    end

    -- Pack inv_sbox (256B) + spn_s1 (256B) + spn_s2 (256B) into an LCG-masked Base85 string (zero {[0]=...} tables)
    local sb_k0  = prng:range(100000, 2000000000)
    local sb_k1  = prng:range(100000, 2000000000)
    local sb_mul = prng:range(2000, 131071) * 2 + 1
    local sb_raw = {}
    local sb_st = sb_k0
    local function push_sb(val)
        local idx = #sb_raw + 1
        sb_st = (sb_st * sb_mul + sb_k1 + idx) % 4294967296
        local ks = math.floor(sb_st / 65536) % 256
        sb_raw[idx] = string.char((val + ks) % 256)
    end
    for i = 0, 255 do push_sb(encoded_data.inv_sbox[i]) end
    for i = 0, 255 do push_sb(spn_s1[i]) end
    for i = 0, 255 do push_sb(spn_s2[i]) end
    local sb_blob = encoded_data.base85_encode(table.concat(sb_raw), encoded_data.a85_alpha)

    -- Split main Base85 blob into 4 shuffled chunks
    local full_blob = encoded_data.blob
    local blen = #full_blob
    local c_sz = math.max(1, math.floor(blen / 4))
    local b_chunks = {
        full_blob:sub(1, c_sz),
        full_blob:sub(c_sz + 1, c_sz * 2),
        full_blob:sub(c_sz * 2 + 1, c_sz * 3),
        full_blob:sub(c_sz * 3 + 1),
    }

    local eqs = "==="
    while full_blob:find("]" .. eqs .. "]", 1, true) or encoded_data.a85_alpha:find("]" .. eqs .. "]", 1, true) or sb_blob:find("]" .. eqs .. "]", 1, true) do
        eqs = eqs .. "="
    end
    local l_open = "[" .. eqs .. "["
    local l_close = "]" .. eqs .. "]"

    local bin_v    = ng()
    local pto_v    = ng()
    local vtab_v   = ng()
    local isb_v    = ng()
    local spn1_v   = ng()
    local spn2_v   = ng()
    local blob_v   = ng()
    local alp_v    = ng()
    local b85m_v   = ng()
    local st_v     = ng()
    local out_v    = ng()
    local chka_v   = ng()
    local chkb_v   = ng()
    local adiff_v  = ng()
    local poison_v = ng()

    local stream_mul = encoded_data.stream_mul or 65539
    local err_payload = "@@ERR_PAYLOAD@@"
    local rtz_v = ng()

    local chunk_vars = { ng(), ng(), ng(), ng() }
    local chunk_assigns = {}
    for ci = 1, 4 do
        chunk_assigns[ci] = string.format("local %s=%s%s%s", chunk_vars[ci], l_open, b_chunks[ci], l_close)
    end
    prng:shuffle(chunk_assigns)

    -- Split Base85 alphabet into 4 shuffled fragments
    local a85 = encoded_data.a85_alpha
    local alp_parts = {
        a85:sub(1, 21),
        a85:sub(22, 42),
        a85:sub(43, 63),
        a85:sub(64, 85),
    }
    local alp_vars = { ng(), ng(), ng(), ng() }
    local alp_assigns = {}
    for ai = 1, 4 do
        alp_assigns[ai] = string.format("local %s=%s%s%s", alp_vars[ai], l_open, alp_parts[ai], l_close)
    end
    prng:shuffle(alp_assigns)

    -- Shuffled numeric constant bank for decoder/dispatch (hides 256, 512, 65536, 16777216)
    local kc_v = ng()
    local kc_vals = { 256, 512, 65536, 16777216 }
    local kc_perm = { 1, 2, 3, 4 }
    prng:shuffle(kc_perm)
    local kc_exprs = {}
    local kc_idx = {}
    for pos = 1, 4 do
        local orig_i = kc_perm[pos]
        kc_exprs[pos] = obf_num(kc_vals[orig_i], prng)
        kc_idx[kc_vals[orig_i]] = string.format("%s[%d]", kc_v, pos)
    end
    local kc_init = string.format("local %s={%s}", kc_v, table.concat(kc_exprs, ","))

    local chunk_init = table.concat(chunk_assigns, "\n") .. string.format("\nlocal %s=table.concat({%s,%s,%s,%s})", blob_v, chunk_vars[1], chunk_vars[2], chunk_vars[3], chunk_vars[4]) .. "\n" .. table.concat(alp_assigns, "\n")
    local alp_concat_expr = string.format("table.concat({%s,%s,%s,%s})", alp_vars[1], alp_vars[2], alp_vars[3], alp_vars[4])

    local decoder_code = string.format([===[
local %s={}
for @@M_di@@=0,255 do %s[@@M_di@@]=string.char(@@M_di@@) end
%s
local %s=%s
local %s={}
for @@M_di@@=1,85 do %s[string.byte(%s,@@M_di@@)]=@@M_di@@-1 end
local function @@M_b85d@@(@@M_bs@@)
 local @@M_bt@@={}
 local @@M_oi@@=1
 local @@M_bl@@=#@@M_bs@@
 for @@M_di@@=1,@@M_bl@@,5 do
  local @@M_dv@@=(%s[string.byte(@@M_bs@@,@@M_di@@)]*%s)+(%s[string.byte(@@M_bs@@,@@M_di@@+1)]*%s)+(%s[string.byte(@@M_bs@@,@@M_di@@+2)]*%s)+(%s[string.byte(@@M_bs@@,@@M_di@@+3)]*%s)+%s[string.byte(@@M_bs@@,@@M_di@@+4)]
  local @@M_db4@@=@@M_dv@@%%%s @@M_dv@@=math.floor(@@M_dv@@/%s)
  local @@M_db3@@=@@M_dv@@%%%s @@M_dv@@=math.floor(@@M_dv@@/%s)
  local @@M_db2@@=@@M_dv@@%%%s local @@M_db1@@=math.floor(@@M_dv@@/%s)
  @@M_bt@@[@@M_oi@@]=%s[@@M_db1@@] @@M_bt@@[@@M_oi@@+1]=%s[@@M_db2@@] @@M_bt@@[@@M_oi@@+2]=%s[@@M_db3@@] @@M_bt@@[@@M_oi@@+3]=%s[@@M_db4@@]
  @@M_oi@@=@@M_oi@@+4
 end
 return table.concat(@@M_bt@@)
end
local @@M_sbr@@=@@M_b85d@@(%s%s%s)
local %s,%s,%s={},{},{}
local @@M_sbst@@=%s
for @@M_di@@=1,768 do
 @@M_sbst@@=(@@M_sbst@@*%s+%s+@@M_di@@)%%%s
 local @@M_sbks@@=math.floor(@@M_sbst@@/%s)%%256
 local @@M_sbv@@=(string.byte(@@M_sbr@@,@@M_di@@)-@@M_sbks@@)%%256
 if @@M_sbv@@<0 then @@M_sbv@@=@@M_sbv@@+256 end
 if @@M_di@@<=256 then %s[@@M_di@@-1]=@@M_sbv@@
 elseif @@M_di@@<=512 then %s[@@M_di@@-257]=@@M_sbv@@
 else %s[@@M_di@@-513]=@@M_sbv@@ end
end
local @@M_raw@@=@@M_b85d@@(%s)
if %s>0 then @@M_raw@@=string.sub(@@M_raw@@,1,-%s-1) end
local %s={}
local %s=%s
for @@M_di@@=1,#@@M_raw@@ do
 %s=(%s*%s+%s+@@M_di@@)%%%s
 local @@M_dks@@=math.floor(%s/%s)%%256
 local @@M_ddb@@=(%s[string.byte(@@M_raw@@,@@M_di@@)]-@@M_dks@@)%%256
 if @@M_ddb@@<0 then @@M_ddb@@=@@M_ddb@@+256 end
 %s[@@M_di@@]=%s[@@M_ddb@@]
end
local %s=table.concat(%s)
local %s,%s=1,0
for @@M_di@@=1,#%s do
 %s=(%s+string.byte(%s,@@M_di@@))%%%s
 %s=(%s+%s)%%%s
end
local %s=%s*%s+%s-%s
if %s~=0 then error(%s,0) end
local @@M_d1@@,@@M_d2@@,@@M_d3@@,@@M_d4@@=string.byte(%s,1,4)
local @@M_doff@@=@@M_d1@@+@@M_d2@@*%s+@@M_d3@@*%s+@@M_d4@@*%s
local @@M_dn1@@,@@M_dn2@@,@@M_dn3@@,@@M_dn4@@=string.byte(%s,@@M_doff@@,@@M_doff@@+3)
local @@M_dnp@@=@@M_dn1@@+@@M_dn2@@*%s+@@M_dn3@@*%s+@@M_dn4@@*%s
local %s={}
local @@M_dpos@@=@@M_doff@@+4
for @@M_di@@=1,@@M_dnp@@ do
 local @@M_do1@@,@@M_do2@@,@@M_do3@@,@@M_do4@@=string.byte(%s,@@M_dpos@@,@@M_dpos@@+3)
 %s[@@M_di@@]=@@M_do1@@+@@M_do2@@*%s+@@M_do3@@*%s+@@M_do4@@*%s
 @@M_dpos@@=@@M_dpos@@+4
end
]===],
        vtab_v, vtab_v,
        chunk_init,
        alp_v, alp_concat_expr,
        b85m_v, b85m_v, alp_v,
        b85m_v, obf_num(52200625, prng), b85m_v, obf_num(614125, prng), b85m_v, obf_num(7225, prng), b85m_v, obf_num(85, prng), b85m_v,
        kc_idx[256], kc_idx[256], kc_idx[256], kc_idx[256], kc_idx[256], kc_idx[256],
        vtab_v, vtab_v, vtab_v, vtab_v,
        l_open, sb_blob, l_close,
        isb_v, spn1_v, spn2_v,
        obf_num(sb_k0, prng),
        obf_num(sb_mul, prng), obf_num(sb_k1, prng), obf_num(4294967296, prng),
        obf_num(65536, prng),
        isb_v, spn1_v, spn2_v,
        blob_v,
        obf_num(encoded_data.pad, prng), obf_num(encoded_data.pad, prng),
        out_v, st_v, obf_num(encoded_data.stream_k0, prng),
        st_v, st_v, obf_num(stream_mul, prng), obf_num(encoded_data.stream_k1, prng), obf_num(4294967296, prng),
        st_v, obf_num(65536, prng), isb_v,
        out_v, vtab_v,
        bin_v, out_v,
        chka_v, chkb_v, bin_v,
        chka_v, chka_v, bin_v, obf_num(65521, prng),
        chkb_v, chkb_v, chka_v, obf_num(65521, prng),
        adiff_v, chkb_v, kc_idx[65536], chka_v, obf_num(encoded_data.checksum, prng),
        adiff_v, err_payload,
        bin_v, kc_idx[256], kc_idx[65536], kc_idx[16777216],
        bin_v, kc_idx[256], kc_idx[65536], kc_idx[16777216],
        pto_v, bin_v, pto_v, kc_idx[256], kc_idx[65536], kc_idx[16777216]
    )

    local wrapped_boot = Runtime.wrap(decoder_code, { bin_v, pto_v, vtab_v, isb_v, spn1_v, spn2_v, adiff_v }, options, ng, nil, poison_v)
    wrapped_boot = wrapped_boot .. string.format("local %s=(#%s-255)\n", rtz_v, vtab_v)

    -- Shuffled State-Table slot indices (1..5) for mutable VM state + packed instruction words
    local slot_names = { "R", "pc", "top", "w1", "w2" }
    local slot_nums = {}
    for si = 1, #slot_names do slot_nums[si] = si end
    prng:shuffle(slot_nums)
    local S_MAP = {}
    for si, sname in ipairs(slot_names) do
        S_MAP["@@M_" .. sname .. "@@"] = "@@M_S@@[" .. tostring(slot_nums[si]) .. "]"
    end

    -- Precompute per-build bitfield divisors from shuffled w1_fields and w2_fields
    local w1_divs, w2_divs = {}, {}
    local op_div = 1
    do
        local mult = 1
        for _, fld in ipairs(encoded_data.isa.w1_fields) do
            w1_divs[fld.name] = { div = mult, radix = fld.radix }
            if fld.name == "op" then op_div = mult end
            mult = mult * fld.radix
        end
        local m2 = 1
        for _, fld in ipairs(encoded_data.isa.w2_fields) do
            w2_divs[fld.name] = { div = m2, radix = fld.radix }
            m2 = m2 * fld.radix
        end
    end

    local OPERAND_ORDER = { "a", "b", "c", "kb", "kc", "sid", "bx", "sbx", "cb", "cc" }
    local function operand_expr(name)
        local w1_ref = S_MAP["@@M_w1@@"]
        local w2_ref = S_MAP["@@M_w2@@"]
        if w1_divs[name] then
            local info = w1_divs[name]
            local base = (info.div == 1) and w1_ref or string.format("@@M_FLR@@(%s/%.0f)", w1_ref, info.div)
            if name == "kb" or name == "kc" then
                return string.format("(%s%%2==1)", base)
            else
                return string.format("(%s%%%d)", base, info.radix)
            end
        elseif name == "bx" or name == "sbx" then
            local info = w2_divs.bx_sbx
            local base = (info.div == 1) and w2_ref or string.format("@@M_FLR@@(%s/%.0f)", w2_ref, info.div)
            local raw_bx = string.format("(%s%%%d)", base, info.radix)
            if name == "bx" then return raw_bx end
            return string.format("(%s-131072)", raw_bx)
        elseif name == "cb" or name == "cc" then
            local key = (name == "cb") and "call_b" or "call_c"
            local info = w2_divs[key]
            local base = (info.div == 1) and w2_ref or string.format("@@M_FLR@@(%s/%.0f)", w2_ref, info.div)
            return string.format("(%s%%%d)", base, info.radix)
        end
        return "0"
    end

    local function apply_state_slots(code_str)
        local prelude_ops = {}
        local op_locals = {}
        for _, name in ipairs(OPERAND_ORDER) do
            local tok = "@@M_" .. name .. "@@"
            if code_str:find(tok, 1, true) then
                local ltok = "@@M_h_" .. name .. "@@"
                op_locals[tok] = ltok
                prelude_ops[#prelude_ops + 1] = string.format("local %s=%s", ltok, operand_expr(name))
            end
        end
        local body = (code_str:gsub("@@M_[A-Za-z0-9_]+@@", function(tok)
            return S_MAP[tok] or op_locals[tok] or tok
        end))
        if #prelude_ops > 0 then
            return table.concat(prelude_ops, " ") .. " " .. body
        end
        return body
    end

    -- Wrap handler code in a runtime-dependent non-linear opaque predicate (cannot be constant-folded)
    -- Randomly flips polarity (then vs else) so static parsers cannot assume branch position.
    local function wrap_opaque(code_str, is_decoy)
        local pkind = prng:range(1, 6)
        local v1 = prng:range(3, 47)
        local v2 = prng:range(11, 89)
        local flip = (prng:range(1, 2) == 1)
        local dead_reg = prng:range(0, 7)
        local dkind = prng:range(1, 4)
        local dead_s
        if dkind == 1 then
            dead_s = string.format("@@M_S@@[%d][%d]=@@M_S@@[%d][%d]", slot_nums[1], dead_reg, slot_nums[1], (dead_reg + 1) % 8)
        elseif dkind == 2 then
            dead_s = string.format("local _dz=(@@M_ek@@%%%d)+%d", v1 + 3, v2)
        elseif dkind == 3 then
            dead_s = string.format("%s=%s+%s", S_MAP["@@M_pc@@"], S_MAP["@@M_pc@@"], rtz_v)
        else
            dead_s = string.format("if @@M_ni@@<0 then %s=%s+1 end", S_MAP["@@M_top@@"], S_MAP["@@M_top@@"])
        end
        local pc_ref = S_MAP["@@M_pc@@"]
        local cond
        if pkind == 1 then
            cond = string.format("(((@@M_ek@@%%97)*((@@M_ek@@%%97)+1))%%2==0)")
        elseif pkind == 2 then
            cond = string.format("(((%s+%d)^2-%s*%s-%d*%s)==%d)", pc_ref, v1, pc_ref, pc_ref, 2 * v1, pc_ref, v1 * v1)
        elseif pkind == 3 then
            cond = string.format("(((@@M_ek@@%%19)*((@@M_ek@@%%19)+1)*((@@M_ek@@%%19)+2))%%6==0)")
        elseif pkind == 4 then
            cond = string.format("((%s*%s+%d)>0)", pc_ref, pc_ref, v2)
        elseif pkind == 5 then
            cond = string.format("((@@M_ni@@+%d)>=%d)", v1, v1)
        else
            cond = string.format("((%s*%s+%s)==0)", rtz_v, pc_ref, rtz_v)
        end
        if is_decoy then
            if flip then
                return string.format("if not %s then %s else %s end", cond, code_str, dead_s)
            else
                return string.format("if %s then %s else %s end", cond, dead_s, code_str)
            end
        else
            if flip then
                return string.format("if not %s then %s else %s end", cond, dead_s, code_str)
            else
                return string.format("if %s then %s else %s end", cond, code_str, dead_s)
            end
        end
    end

    local handlers = make_op_handlers()
    local variants = make_op_variants()
    local dispatch_list = {}
    for op_name, code in pairs(handlers) do
        local ids = encoded_data.isa.op_map[op_name]
        if ids then
            local vlist = variants[op_name]
            for vi = 1, #ids do
                local chosen = (vlist and vlist[((vi - 1) % #vlist) + 1]) or code
                dispatch_list[#dispatch_list + 1] = {
                    ids = { ids[vi] },
                    code = wrap_opaque(apply_state_slots(chosen), false),
                }
            end
        end
    end
    local target_decoys = math.max(16, math.min(56, math.floor((options.DecoyDensity or 1.0) * 24)))
    local decoy_count = math.min(target_decoys, #encoded_data.isa.decoy_ids)
    for d_i = 1, decoy_count do
        local did = encoded_data.isa.decoy_ids[d_i]
        dispatch_list[#dispatch_list + 1] = {
            ids = { did },
            code = wrap_opaque(apply_state_slots(DECOY_TEMPLATES[prng:range(1, #DECOY_TEMPLATES)]), true),
        }
    end
    prng:shuffle(dispatch_list)

    local spn_rk1 = prng:range(1, 254)
    local spn_m1  = prng:range(1, 127) * 2 + 1
    local spn_rk2 = prng:range(1, 254)
    local spn_rk3 = prng:range(1, 254)

    local function spn_eval(op)
        local r1 = spn_s1[(op + spn_rk1) % 256]
        local r2 = spn_s2[(r1 * spn_m1 + spn_rk2) % 256]
        local sv = (r2 + spn_rk3) % 256
        local bk = sv % 2
        return sv, bk
    end

    -- Zero-local-slot handler registration across 2 split dispatch banks
    local disp_parts = { "local @@M_dtbl0@@,@@M_dtbl1@@={},{} local @@M_hf@@" }
    for i = 1, #dispatch_list do
        local item = dispatch_list[i]
        disp_parts[#disp_parts + 1] = string.format("@@M_hf@@=function() %s end", item.code)
        for _, oid in ipairs(item.ids) do
            local sv, bk = spn_eval(oid)
            local tbl_name = (bk == 0) and "@@M_dtbl0@@" or "@@M_dtbl1@@"
            disp_parts[#disp_parts + 1] = string.format("%s[%s]=@@M_hf@@", tbl_name, obf_num(sv, prng))
        end
    end
    local dispatch_table_init = table.concat(disp_parts, "\n")
    local spn_rk1_expr = obf_num_rt(spn_rk1, prng, rtz_v)
    local spn_m1_expr  = obf_num_rt(spn_m1, prng, rtz_v)
    local spn_rk2_expr = obf_num_rt(spn_rk2, prng, rtz_v)
    local spn_rk3_expr = obf_num_rt(spn_rk3, prng, rtz_v)
    local str_c1_expr  = obf_num_rt(encoded_data.str_c1 or 37, prng, rtz_v)
    local str_c2_expr  = obf_num_rt(encoded_data.str_c2 or 11, prng, rtz_v)
    local w_mix_expr   = obf_num_rt(encoded_data.w_mix or 1001, prng, rtz_v)
    local k1_c1 = obf_num_rt(encoded_data.k1_c1 or 1103515245, prng, rtz_v)
    local k1_c2 = obf_num_rt(encoded_data.k1_c2 or 2654435761, prng, rtz_v)
    local k2_c1 = obf_num_rt(encoded_data.k2_c1 or 1664525, prng, rtz_v)
    local k2_c2 = obf_num_rt(encoded_data.k2_c2 or 2246822519, prng, rtz_v)
    local k1_sb_mul = obf_num_rt(encoded_data.k1_sb_mul or 1001, prng, rtz_v)
    local k2_sb_mul = obf_num_rt(encoded_data.k2_sb_mul or 1003, prng, rtz_v)

    local op_extract_code = (op_div == 1)
        and "local @@M_op@@=@@M_w1@@%256"
        or string.format("local @@M_op@@=@@M_FLR@@(@@M_w1@@/%.0f)%%256", op_div)

    local vm_body = string.format([===[
local @@M_BYTE@@,@@M_SUB@@,@@M_FLR@@,@@M_CAT@@,@@M_SEL@@,@@M_CHR@@,@@M_TS@@=string.byte,string.sub,math.floor,table.concat,select,string.char,tostring
local @@M_UNP@@,@@M_RGET@@=unpack or (table and table.unpack),rawget or function(t,k)return t[k]end
local @@M_SG@@=%s
local @@M_GFV@@=getfenv
local @@M_SH@@=@@M_CHR@@(35)
local function @@M_pk@@(...) return {n=@@M_SEL@@(@@M_SH@@,...),...} end
local @@M_ss1@@=%s
local @@M_ss2@@=%s
local function @@M_ru16@@(@@M_p@@) local @@M_a@@,@@M_b@@=@@M_BYTE@@(%s,@@M_p@@,@@M_p@@+1) return @@M_a@@+@@M_b@@*256,@@M_p@@+2 end
local function @@M_ru32@@(@@M_p@@) local @@M_a@@,@@M_b@@,@@M_c@@,@@M_d@@=@@M_BYTE@@(%s,@@M_p@@,@@M_p@@+3) return @@M_a@@+@@M_b@@*256+@@M_c@@*65536+@@M_d@@*16777216,@@M_p@@+4 end
local function @@M_ru48@@(@@M_p@@) local @@M_a@@,@@M_b@@,@@M_c@@,@@M_d@@,@@M_e@@,@@M_f@@=@@M_BYTE@@(%s,@@M_p@@,@@M_p@@+5) return @@M_a@@+@@M_b@@*256+@@M_c@@*65536+@@M_d@@*16777216+@@M_e@@*4294967296+@@M_f@@*1099511627776,@@M_p@@+6 end
local function @@M_rf64@@(@@M_p@@)
 local @@M_b1@@,@@M_b2@@,@@M_b3@@,@@M_b4@@,@@M_b5@@,@@M_b6@@,@@M_b7@@,@@M_b8@@=@@M_BYTE@@(%s,@@M_p@@,@@M_p@@+7)
 local @@M_sg@@=(@@M_b8@@>=128) and -1 or 1
 local @@M_ex@@=(@@M_b8@@%%128)*16+@@M_FLR@@(@@M_b7@@/16)
 local @@M_mn@@=(@@M_b7@@%%16)*281474976710656+@@M_b6@@*1099511627776+@@M_b5@@*4294967296+@@M_b4@@*16777216+@@M_b3@@*65536+@@M_b2@@*256+@@M_b1@@
 if @@M_ex@@==0 then if @@M_mn@@==0 then return (@@M_sg@@<0) and (-0.0) or 0,@@M_p@@+8 end return @@M_sg@@*(@@M_mn@@/4503599627370496)*(2^-1022),@@M_p@@+8 end
 if @@M_ex@@==2047 then return (@@M_mn@@==0) and (@@M_sg@@*(1/0)) or (0/0),@@M_p@@+8 end
 return @@M_sg@@*(1+@@M_mn@@/4503599627370496)*(2^(@@M_ex@@-1023)),@@M_p@@+8
end
local @@M_pcache@@={}
local function @@M_parse_proto@@(@@M_pid@@)
 local @@M_c@@=@@M_pcache@@[@@M_pid@@]
 if @@M_c@@ then return @@M_c@@ end
 local @@M_pos@@=%s[@@M_pid@@]
 local @@M_np@@,@@M_iv@@,@@M_ms@@,@@M_ek@@,@@M_nc@@,@@M_ni@@,@@M_nuv@@,@@M_nch@@
 @@M_np@@,@@M_pos@@=@@M_ru16@@(@@M_pos@@)
 @@M_iv@@=(@@M_BYTE@@(%s,@@M_pos@@)==1) @@M_pos@@=@@M_pos@@+1
 @@M_ms@@,@@M_pos@@=@@M_ru16@@(@@M_pos@@)
 @@M_ek@@,@@M_pos@@=@@M_ru32@@(@@M_pos@@)
 @@M_nc@@,@@M_pos@@=@@M_ru32@@(@@M_pos@@)
 @@M_ni@@,@@M_pos@@=@@M_ru32@@(@@M_pos@@)
 @@M_nuv@@,@@M_pos@@=@@M_ru16@@(@@M_pos@@)
 @@M_nch@@,@@M_pos@@=@@M_ru16@@(@@M_pos@@)
 local @@M_cs@@={}
 for @@M_i@@=1,@@M_nc@@ do
  local @@M_kd@@=@@M_BYTE@@(%s,@@M_pos@@) @@M_pos@@=@@M_pos@@+1
  if @@M_kd@@==0 then @@M_cs@@[@@M_i@@]={0}
  elseif @@M_kd@@==1 then local @@M_bv@@=(@@M_BYTE@@(%s,@@M_pos@@)==1) @@M_pos@@=@@M_pos@@+1 @@M_cs@@[@@M_i@@]={1,@@M_bv@@}
  elseif @@M_kd@@==2 then local @@M_nz@@=(@@M_BYTE@@(%s,@@M_pos@@)==1) @@M_pos@@=@@M_pos@@+1 local @@M_nv@@ @@M_nv@@,@@M_pos@@=@@M_rf64@@(@@M_pos@@) @@M_cs@@[@@M_i@@]={2,@@M_nv@@,@@M_nz@@}
  elseif @@M_kd@@==3 then
   local @@M_sl@@,@@M_nn@@
   @@M_sl@@,@@M_pos@@=@@M_ru32@@(@@M_pos@@)
   @@M_nn@@,@@M_pos@@=@@M_ru32@@(@@M_pos@@)
   @@M_cs@@[@@M_i@@]={3,@@M_pos@@,@@M_nn@@,@@M_sl@@}
   @@M_pos@@=@@M_pos@@+@@M_sl@@
  end
 end
 local @@M_uvs@@={}
 for @@M_i@@=1,@@M_nuv@@ do
  local @@M_isu@@=(@@M_BYTE@@(%s,@@M_pos@@)==1) @@M_pos@@=@@M_pos@@+1
  local @@M_ix@@ @@M_ix@@,@@M_pos@@=@@M_ru16@@(@@M_pos@@)
  @@M_uvs@@[@@M_i@@]={@@M_isu@@,@@M_ix@@}
 end
 local @@M_ch@@={}
 for @@M_i@@=1,@@M_nch@@ do
  local @@M_cid@@ @@M_cid@@,@@M_pos@@=@@M_ru32@@(@@M_pos@@)
  @@M_ch@@[@@M_i@@]=@@M_cid@@
 end
 @@M_c@@={np=@@M_np@@,iv=@@M_iv@@,ms=@@M_ms@@,ek=@@M_ek@@,cs=@@M_cs@@,ni=@@M_ni@@,uvs=@@M_uvs@@,ch=@@M_ch@@,ibase=@@M_pos@@}
 @@M_pcache@@[@@M_pid@@]=@@M_c@@
 return @@M_c@@
end
local @@M_make_closure@@
local @@M_exec@@=setmetatable({},{__call=function(@@M_self@@,@@M_pid@@,@@M_inherited_uvs@@,@@M_fenv@@,@@M_khash@@,...)
 local @@M_p@@=@@M_parse_proto@@(@@M_pid@@)
 local @@M_cs@@=@@M_p@@.cs
 local @@M_ch@@=@@M_p@@.ch
 local @@M_ek@@=@@M_p@@.ek
 local @@M_ibase@@=@@M_p@@.ibase
 local @@M_ni@@=@@M_p@@.ni
 local @@M_lru@@,@@M_lri@@={},0
 local function @@M_get_k@@(@@M_kidx@@)
  local @@M_e@@=@@M_cs@@[@@M_kidx@@+1]
  local @@M_kd@@=@@M_e@@[1]
  if @@M_kd@@==0 then return nil
  elseif @@M_kd@@==1 then return @@M_e@@[2]
  elseif @@M_kd@@==2 then if @@M_e@@[3] then return -0.0 end return @@M_e@@[2]
  elseif @@M_kd@@==3 then
   local @@M_sv_out@@=@@M_e@@[5]
   if not @@M_sv_out@@ then
    local @@M_soff@@,@@M_nn@@,@@M_sl@@=@@M_e@@[2],@@M_e@@[3],@@M_e@@[4]
    local @@M_chars@@={}
    for @@M_i@@=1,@@M_sl@@ do
     local @@M_k@@=(@@M_nn@@+(@@M_ek@@%%256)+@@M_i@@*%s+(@@M_i@@*@@M_i@@)*%s)%%256
     local @@M_eb@@=@@M_BYTE@@(%s,@@M_soff@@+@@M_i@@-1)
     local @@M_ob@@=(%s[@@M_eb@@]-@@M_k@@)%%256
     if @@M_ob@@<0 then @@M_ob@@=@@M_ob@@+256 end
     @@M_chars@@[@@M_i@@]=%s[@@M_ob@@]
    end
    @@M_sv_out@@=@@M_CAT@@(@@M_chars@@)
    if @@M_sl@@>8 then @@M_lri@@=(@@M_lri@@%%4)+1 local @@M_ev@@=@@M_lru@@[@@M_lri@@] if @@M_ev@@ then @@M_ev@@[5]=nil end @@M_lru@@[@@M_lri@@]=@@M_e@@ @@M_e@@[5]=@@M_sv_out@@ end
   end
   return @@M_sv_out@@
  end
 end
 local @@M_S@@={}
 %s={}
 local _G=@@M_fenv@@ or (@@M_GFV@@ and @@M_GFV@@()) or _ENV or _G
 local @@M_vargs@@={n=@@M_SEL@@(@@M_SH@@,...),...}
 for @@M_i@@=1,@@M_p@@.np do %s[@@M_i@@-1]=@@M_vargs@@[@@M_i@@] end
 %s=@@M_p@@.ms
 %s=1
 local @@M_open_uvs@@={}
 local @@M_open_list@@={}
 local function @@M_rkb@@(@@M_f@@,@@M_i@@) if @@M_f@@ then return @@M_get_k@@(@@M_i@@) else return %s[@@M_i@@] end end
 local function @@M_rkc@@(@@M_f@@,@@M_i@@) if @@M_f@@ then return @@M_get_k@@(@@M_i@@) else return %s[@@M_i@@] end end
 local function @@M_get_uv@@(@@M_u@@) if @@M_u@@.open then return @@M_u@@.stk[@@M_u@@.reg] end return @@M_u@@[1] end
 local function @@M_set_uv@@(@@M_u@@,@@M_v@@) if @@M_u@@.open then @@M_u@@.stk[@@M_u@@.reg]=@@M_v@@ else @@M_u@@[1]=@@M_v@@ end end
 local function @@M_close_uvs@@(@@M_lim@@)
  for @@M_i@@=#@@M_open_list@@,1,-1 do
   local @@M_r@@=@@M_open_list@@[@@M_i@@]
   if @@M_r@@>=@@M_lim@@ then
    local @@M_u@@=@@M_open_uvs@@[@@M_r@@]
    if @@M_u@@ then @@M_u@@[1]=@@M_u@@.stk[@@M_r@@] @@M_u@@.open=false @@M_open_uvs@@[@@M_r@@]=nil end
    @@M_open_list@@[@@M_i@@]=@@M_open_list@@[#@@M_open_list@@]
    @@M_open_list@@[#@@M_open_list@@]=nil
   end
  end
 end
 local function @@M_open_uv@@(@@M_r@@)
  local @@M_u@@=@@M_open_uvs@@[@@M_r@@]
  if not @@M_u@@ then @@M_u@@={[1]=nil,open=true,stk=%s,reg=@@M_r@@} @@M_open_uvs@@[@@M_r@@]=@@M_u@@ @@M_open_list@@[#@@M_open_list@@+1]=@@M_r@@ end
  return @@M_u@@
 end
 local @@M_RET_SENTINEL@@={}
%s
 while %s<=@@M_ni@@ do
  local @@M_ioff@@=@@M_ibase@@+(%s-1)*12
  local @@M_ew1@@=@@M_ru48@@(@@M_ioff@@)
  local @@M_ew2@@=@@M_ru48@@(@@M_ioff@@+6)
  local @@M_KM@@={%s,%s,%s,%s}
  local @@M_sbv@@=%s[(%s+@@M_ek@@)%%%s]
  local @@M_k1@@=((@@M_ek@@%%%s)*%s+%s*%s+@@M_sbv@@*%s+@@M_khash@@+(%s+%s)*%s)%%@@M_KM@@[1]
  local @@M_k2@@=((@@M_ek@@%%%s)*%s+%s*%s+(@@M_ew1@@%%%s)*%s+@@M_sbv@@*%s+@@M_khash@@+(%s+%s)*%s)%%@@M_KM@@[2]
  %s=%s+1
  local @@M_w1@@=(@@M_ew1@@-@@M_k1@@)%%@@M_KM@@[1]
  if @@M_w1@@<0 then @@M_w1@@=@@M_w1@@+@@M_KM@@[1] end
  local @@M_w2@@=(@@M_ew2@@-@@M_k2@@)%%@@M_KM@@[2]
  if @@M_w2@@<0 then @@M_w2@@=@@M_w2@@+@@M_KM@@[2] end
  %s=@@M_w1@@
  %s=@@M_w2@@
  %s
  if (%s%%64)==0 and (type(@@M_CHR@@)~=type(@@M_BYTE@@) or @@M_BYTE@@(@@M_CHR@@(65))~=65) then %s=%s+17 end
  local @@M_sp1@@=@@M_ss1@@[(@@M_op@@+%s)%%%s]
  local @@M_sv@@=(@@M_ss2@@[(@@M_sp1@@*%s+%s)%%%s]+%s+%s)%%%s
  local @@M_h@@=((@@M_sv@@%%2)==0) and @@M_dtbl0@@[@@M_sv@@] or @@M_dtbl1@@[@@M_sv@@]
  if @@M_h@@ then
   local @@M_rf@@,@@M_rv@@=@@M_h@@()
   if @@M_rf@@==@@M_RET_SENTINEL@@ then for @@M_li@@=1,4 do if @@M_lru@@[@@M_li@@] then @@M_lru@@[@@M_li@@][5]=nil @@M_lru@@[@@M_li@@]=nil end end return @@M_UNP@@(@@M_rv@@,1,@@M_rv@@.n) end
  end
  @@M_ew1@@=0 @@M_ew2@@=0 @@M_w1@@=0 @@M_w2@@=0 @@M_op@@=0
 end
 for @@M_li@@=1,4 do if @@M_lru@@[@@M_li@@] then @@M_lru@@[@@M_li@@][5]=nil @@M_lru@@[@@M_li@@]=nil end end
 @@M_close_uvs@@(0)
end,__metatable=false})
@@M_make_closure@@=function(@@M_pid@@,@@M_inherited_uvs@@,@@M_kh@@)
 return function(...) return @@M_exec@@(@@M_pid@@,@@M_inherited_uvs@@,@@M_GFV@@ and @@M_GFV@@(1),@@M_kh@@ or 0,...) end
end
return @@M_make_closure@@(%d,{},0)(...)
]===],
        (options.HardcodeGlobals ~= false) and "{math=math,string=string,table=table,type=type,tostring=tostring,tonumber=tonumber,pairs=pairs,ipairs=ipairs,next=next,pcall=pcall,xpcall=xpcall,select=select,unpack=@@M_UNP@@,rawget=rawget,rawset=rawset,rawequal=rawequal,error=error,assert=assert}" or "{}",
        spn1_v, spn2_v,
        bin_v, bin_v, bin_v, bin_v,
        pto_v, bin_v, bin_v, bin_v, bin_v, bin_v,
        str_c1_expr, str_c2_expr,
        bin_v, isb_v, vtab_v,
        S_MAP["@@M_R@@"], S_MAP["@@M_R@@"],
        S_MAP["@@M_top@@"], S_MAP["@@M_pc@@"],
        S_MAP["@@M_R@@"], S_MAP["@@M_R@@"], S_MAP["@@M_R@@"],
        dispatch_table_init,
        S_MAP["@@M_pc@@"], S_MAP["@@M_pc@@"],
        obf_num_rt(2199023255552, prng, rtz_v), obf_num_rt(274877906944, prng, rtz_v), obf_num_rt(1048576, prng, rtz_v), obf_num_rt(131072, prng, rtz_v),
        isb_v, S_MAP["@@M_pc@@"], kc_idx[256],
        kc_idx[65536], k1_c1, S_MAP["@@M_pc@@"], k1_c2, k1_sb_mul, poison_v, adiff_v, obf_num_rt(131071, prng, rtz_v),
        kc_idx[65536], k2_c1, S_MAP["@@M_pc@@"], k2_c2, kc_idx[65536], w_mix_expr, k2_sb_mul, poison_v, adiff_v, obf_num_rt(65537, prng, rtz_v),
        S_MAP["@@M_pc@@"], S_MAP["@@M_pc@@"],
        S_MAP["@@M_w1@@"],
        S_MAP["@@M_w2@@"],
        op_extract_code,
        S_MAP["@@M_pc@@"], poison_v, poison_v,
        spn_rk1_expr, kc_idx[256], spn_m1_expr, spn_rk2_expr, kc_idx[256], spn_rk3_expr, poison_v, kc_idx[256],
        encoded_data.root_id
    )

    local full_body = kc_init .. "\n" .. wrapped_boot .. "\n" .. vm_body
    full_body = full_body:gsub("@@(M_[A-Za-z0-9_]+)@@", function(k)
        local v = mangle_map[k]
        if not v then
            v = rand_ident()
            mangle_map[k] = v
        end
        return v
    end)
    full_body = full_body:gsub("[\r\n]+", " ")
    local outer_body = "return(function(...) " .. full_body .. " end)(...);"

    local header = build_safe_header(options.Header, is_compact)
    if is_compact then
        return (header .. " " .. outer_body):gsub("[\r\n]+", "")
    else
        return header .. "\n\n" .. outer_body
    end
end

return Generator
