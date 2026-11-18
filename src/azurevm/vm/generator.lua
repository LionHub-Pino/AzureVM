-- Clean-room Polymorphic In-Flight Streaming VM Generator for AzureVM
-- Zero _raw_p handover, zero _pts instruction table, zero _INV_MAP opcode strings
-- Pure Lua 5.1 / LuaJIT / Roblox Luau compatible (zero Prometheus, zero loadstring)

local Runtime = require("azurevm.vm.runtime")
local Seed    = require("azurevm.frontend.seed")

local Generator = {}

local function build_safe_header(header_text, compact)
    if not header_text or header_text == "" then
        header_text = "Protected by Clean-room Engine"
    end
    if compact then
        local safe_hdr = header_text:gsub("[\r\n]+", " ")
        local equals = "==="
        while safe_hdr:find("%]" .. equals .. "%]") do
            equals = equals .. "="
        end
        return "--[" .. equals .. "[" .. safe_hdr .. "]" .. equals .. "]"
    else
        return "-- " .. header_text:gsub("[\r\n]+", " ")
    end
end

local function make_op_handlers()
    return {
        MOVE = [==[ _R[_a]=_R[_b] ]==],
        LOADK = [==[ _R[_a]=_get_k(_bx) ]==],
        LOADBOOL = [==[ _R[_a]=(_b~=0) if _c~=0 then _pc=_pc+1 end ]==],
        LOADNIL = [==[ for _i=_a,_b do _R[_i]=nil end ]==],
        GETUPVAL = [==[ local _u=_inherited_uvs[_b+1] _R[_a]=_u and _get_uv(_u) ]==],
        SETUPVAL = [==[ local _u=_inherited_uvs[_b+1] if _u then _set_uv(_u,_R[_a]) end ]==],
        GETGLOBAL = [==[ _R[_a]=_G[_get_k(_bx)] ]==],
        SETGLOBAL = [==[ _G[_get_k(_bx)]=_R[_a] ]==],
        NEWTABLE = [==[ _R[_a]={} ]==],
        GETTABLE = [==[ local _k=_rkc(_kc,_c) _R[_a]=_R[_b][_k] ]==],
        SETTABLE = [==[ local _k=_rkb(_kb,_b) local _v=_rkc(_kc,_c) _R[_a][_k]=_v ]==],
        SELF = [==[ local _k=_rkc(_kc,_c) local _o=_R[_b] _R[_a+1]=_o _R[_a]=_o[_k] ]==],
        ADD = [==[ _R[_a]=_rkb(_kb,_b)+_rkc(_kc,_c) ]==],
        SUB = [==[ _R[_a]=_rkb(_kb,_b)-_rkc(_kc,_c) ]==],
        MUL = [==[ _R[_a]=_rkb(_kb,_b)*_rkc(_kc,_c) ]==],
        DIV = [==[ _R[_a]=_rkb(_kb,_b)/_rkc(_kc,_c) ]==],
        MOD = [==[ _R[_a]=_rkb(_kb,_b)%_rkc(_kc,_c) ]==],
        POW = [==[ _R[_a]=_rkb(_kb,_b)^_rkc(_kc,_c) ]==],
        UNM = [==[ _R[_a]=-_R[_b] ]==],
        NOT = [==[ _R[_a]=not _R[_b] ]==],
        LEN = [==[ _R[_a]=#_R[_b] ]==],
        CONCAT = [==[ local _s=_R[_c] for _i=_c-1,_b,-1 do _s=_R[_i].._s end _R[_a]=_s ]==],
        JMP = [==[ _pc=_pc+_sbx ]==],
        EQ = [==[ local _v1=_rkb(_kb,_b) local _v2=_rkc(_kc,_c) if (_v1==_v2)~=(_a~=0) then _pc=_pc+1 end ]==],
        LT = [==[ local _v1=_rkb(_kb,_b) local _v2=_rkc(_kc,_c) if (_v1<_v2)~=(_a~=0) then _pc=_pc+1 end ]==],
        LE = [==[ local _v1=_rkb(_kb,_b) local _v2=_rkc(_kc,_c) if (_v1<=_v2)~=(_a~=0) then _pc=_pc+1 end ]==],
        TEST = [==[ if (_R[_a]==nil or _R[_a]==false)==(_c~=0) then _pc=_pc+1 end ]==],
        TESTSET = [==[ if (_R[_b]==nil or _R[_b]==false)==(_c~=0) then _pc=_pc+1 else _R[_a]=_R[_b] end ]==],
        CALL = [==[ local _args={} local _na=(_b==0) and (_top-_a) or (_b-1) for _i=1,_na do _args[_i]=_R[_a+_i] end local _res={n=0} local function _pk(...) return {n=_SEL('#',...),...} end _res=_pk(_R[_a](_UNP(_args,1,_na))) if _c==0 then _top=_a+_res.n-1 for _i=1,_res.n do _R[_a+_i-1]=_res[_i] end else for _i=1,_c-1 do _R[_a+_i-1]=_res[_i] end end ]==],
        TAILCALL = [==[ local _args={} local _na=(_b==0) and (_top-_a) or (_b-1) for _i=1,_na do _args[_i]=_R[_a+_i] end _close_uvs(0) return _R[_a](_UNP(_args,1,_na)) ]==],
        RETURN = [==[ _close_uvs(0) if _b==0 then local _ret={} local _ri=1 for _i=_a,_top do _ret[_ri]=_R[_i] _ri=_ri+1 end return _UNP(_ret,1,_ri-1) elseif _b==1 then return else local _ret={} local _ri=1 for _i=_a,_a+_b-2 do _ret[_ri]=_R[_i] _ri=_ri+1 end return _UNP(_ret,1,_b-1) end ]==],
        FORPREP = [==[ _R[_a]=_R[_a]-_R[_a+2] _pc=_pc+_sbx ]==],
        FORLOOP = [==[ local _st=_R[_a+2] local _ix=_R[_a]+_st local _lm=_R[_a+1] _R[_a]=_ix if (_st>0 and _ix<=_lm) or (_st<=0 and _ix>=_lm) then _R[_a+3]=_ix _pc=_pc+_sbx end ]==],
        TFORLOOP = [==[ local _gen,_st,_in=_R[_a],_R[_a+1],_R[_a+2] local function _pk(...) return {n=_SEL('#',...),...} end local _res=_pk(_gen(_st,_in)) for _i=1,_c do _R[_a+2+_i]=_res[_i] end if _R[_a+3]~=nil then _R[_a+2]=_R[_a+3] else _pc=_pc+1 end ]==],
        SETLIST = [==[ local _cnt=(_b==0) and (_top-_a) or _b local _off=(_c-1)*50 local _t=_R[_a] for _i=1,_cnt do _t[_off+_i]=_R[_a+_i] end ]==],
        CLOSE = [==[ _close_uvs(_a) ]==],
        CLOSURE = [==[ local _cid=_ch[_bx+1] local _cp=_parse_proto(_cid) local _cuvs={} for _ui=1,#_cp.uvs do local _ud=_cp.uvs[_ui] if _ud[1] then _cuvs[_ui]=_open_uv(_ud[2]) else _cuvs[_ui]=_inherited_uvs[_ud[2]+1] end end _R[_a]=_make_closure(_cid,_cuvs) ]==],
        VARARG = [==[ local _n=_vargs.n if _b==0 then _top=_a+_n-1 for _i=1,_n do _R[_a+_i-1]=_vargs[_i] end else for _i=1,_b-1 do _R[_a+_i-1]=_vargs[_i] end end ]==],
        LOADK_SETTABLE = [==[ local _k=_rkb(_kb,_b) _R[_a][_k]=_get_k(_bx) ]==],
        GETGLOBAL_CALL = [==[ local _fn=_G[_get_k(_bx)] _R[_a]=_fn local _args={} local _na=(_cb==0) and (_top-_a) or (_cb-1) for _i=1,_na do _args[_i]=_R[_a+_i] end local function _pk(...) return {n=_SEL('#',...),...} end local _res=_pk(_fn(_UNP(_args,1,_na))) if _cc==0 then _top=_a+_res.n-1 for _i=1,_res.n do _R[_a+_i-1]=_res[_i] end else for _i=1,_cc-1 do _R[_a+_i-1]=_res[_i] end end ]==],
        SELF_CALL = [==[ local _k=_rkc(_kc,_c) local _o=_R[_b] _R[_a+1]=_o local _fn=_o[_k] _R[_a]=_fn local _args={_o} local _na=(_cb==0) and (_top-_a) or (_cb-1) for _i=2,_na do _args[_i]=_R[_a+_i] end local function _pk(...) return {n=_SEL('#',...),...} end local _res=_pk(_fn(_UNP(_args,1,_na))) if _cc==0 then _top=_a+_res.n-1 for _i=1,_res.n do _R[_a+_i-1]=_res[_i] end else for _i=1,_cc-1 do _R[_a+_i-1]=_res[_i] end end ]==],
        COMPARE_JMP = [==[ local _v1=_rkb(_kb,_b) local _v2=_rkc(_kc,_c) local _res=(_sid==1 and _v1==_v2) or (_sid==2 and _v1<_v2) or (_sid==3 and _v1<=_v2) if _res==(_a~=0) then _pc=_pc+_sbx end ]==],
        MOVE_RETURN = [==[ _R[_a]=_R[_b] _close_uvs(0) return _R[_a] ]==],
        LOADK_ADD = [==[ _R[_a]=_R[_b]+_get_k(_bx) ]==],
        ARITH_STORE = [==[ local _v1=_rkb(_kb,_b) local _v2=_rkc(_kc,_c) if _sid==4 then _R[_a]=_v1+_v2 elseif _sid==5 then _R[_a]=_v1-_v2 elseif _sid==6 then _R[_a]=_v1*_v2 elseif _sid==7 then _R[_a]=_v1/_v2 elseif _sid==8 then _R[_a]=_v1%_v2 elseif _sid==9 then _R[_a]=_v1^_v2 end ]==],
        GETTABLE_ADD = [==[ local _k=_rkc(_kc,_c) _R[_a]=_R[_b][_k]+_get_k(_bx) ]==],
    }
end

function Generator.emit(encoded_data, options)
    options = options or {}
    local prng = Seed.new(encoded_data.seed or 12345)
    local is_compact = (options.Compact == true)

    local name_idx = 0
    local function ng()
        name_idx = name_idx + 1
        return string.format("_x%d", name_idx)
    end

    local isb_parts = {}
    for i = 0, 255 do
        isb_parts[i + 1] = string.format("[%d]=%d", i, encoded_data.inv_sbox[i])
    end
    local isb_lit = "{" .. table.concat(isb_parts, ",") .. "}"

    local eqs = "==="
    while encoded_data.blob:find("%]" .. eqs .. "%]") or encoded_data.a85_alpha:find("%]" .. eqs .. "%]") do
        eqs = eqs .. "="
    end
    local l_open = "[" .. eqs .. "["
    local l_close = "]" .. eqs .. "]"

    local bin_v   = ng()
    local pto_v   = ng()
    local vtab_v  = ng()
    local isb_v   = ng()
    local blob_v  = ng()
    local alp_v   = ng()
    local b85m_v  = ng()
    local st_v    = ng()
    local out_v   = ng()
    local chka_v  = ng()
    local chkb_v  = ng()

    local err_payload = "\\065\\122\\117\\114\\101\\086\\077\\032\\112\\097\\121\\108\\111\\097\\100\\032\\105\\110\\116\\101\\103\\114\\105\\116\\121\\032\\099\\104\\101\\099\\107\\032\\102\\097\\105\\108\\101\\100"

    local decoder_code = string.format([===[
local %s={}
for _i=0,255 do %s[_i]=string.char(_i) end
local %s=%s
local %s=%s%s%s
local %s=%s%s%s
local %s={}
for _i=1,85 do %s[string.byte(%s,_i)]=_i-1 end
local %s={}
local _oi=1
local _bl=#%s
for _i=1,_bl,5 do
 local _v=(%s[string.byte(%s,_i)]*52200625)+(%s[string.byte(%s,_i+1)]*614125)+(%s[string.byte(%s,_i+2)]*7225)+(%s[string.byte(%s,_i+3)]*85)+%s[string.byte(%s,_i+4)]
 local _b4=_v%%256 _v=math.floor(_v/256)
 local _b3=_v%%256 _v=math.floor(_v/256)
 local _b2=_v%%256 local _b1=math.floor(_v/256)
 %s[_oi]=%s[_b1] %s[_oi+1]=%s[_b2] %s[_oi+2]=%s[_b3] %s[_oi+3]=%s[_b4]
 _oi=_oi+4
end
local _raw=table.concat(%s)
if %d>0 then _raw=string.sub(_raw,1,-%d-1) end
local %s={}
local %s=%d
for _i=1,#_raw do
 %s=(%s*65539+%d+_i)%%4294967296
 local _ks=math.floor(%s/65536)%%256
 local _db=(%s[string.byte(_raw,_i)]-_ks)%%256
 if _db<0 then _db=_db+256 end
 %s[_i]=%s[_db]
end
local %s=table.concat(%s)
local %s,%s=1,0
for _i=1,#%s do
 %s=(%s+string.byte(%s,_i))%%65521
 %s=(%s+%s)%%65521
end
if %s*65536+%s~=%d then error("%s",0) end
local _d1,_d2,_d3,_d4=string.byte(%s,1,4)
local _doff=_d1+_d2*256+_d3*65536+_d4*16777216
local _n1,_n2,_n3,_n4=string.byte(%s,_doff,_doff+3)
local _np=_n1+_n2*256+_n3*65536+_n4*16777216
local %s={}
local _pos=_doff+4
for _i=1,_np do
 local _o1,_o2,_o3,_o4=string.byte(%s,_pos,_pos+3)
 %s[_i]=_o1+_o2*256+_o3*65536+_o4*16777216
 _pos=_pos+4
end
]===],
        vtab_v, vtab_v,
        isb_v, isb_lit,
        blob_v, l_open, encoded_data.blob, l_close,
        alp_v, l_open, encoded_data.a85_alpha, l_close,
        b85m_v, b85m_v, alp_v,
        out_v, blob_v,
        b85m_v, blob_v, b85m_v, blob_v, b85m_v, blob_v, b85m_v, blob_v, b85m_v, blob_v,
        out_v, vtab_v, out_v, vtab_v, out_v, vtab_v, out_v, vtab_v,
        out_v, encoded_data.pad, encoded_data.pad,
        out_v, st_v, encoded_data.stream_k0,
        st_v, st_v, encoded_data.stream_k1,
        st_v, isb_v,
        out_v, vtab_v,
        bin_v, out_v,
        chka_v, chkb_v, bin_v,
        chka_v, chka_v, bin_v,
        chkb_v, chkb_v, chka_v,
        chkb_v, chka_v, encoded_data.checksum, err_payload,
        bin_v, bin_v, pto_v, bin_v, pto_v
    )

    local wrapped_boot = Runtime.wrap(decoder_code, { bin_v, pto_v, vtab_v, isb_v }, options, ng)

    local handlers = make_op_handlers()
    local dispatch_list = {}
    for op_name, code in pairs(handlers) do
        local ids = encoded_data.isa.op_map[op_name]
        if ids then
            dispatch_list[#dispatch_list + 1] = {
                id1 = ids[1],
                id2 = ids[2],
                code = code,
            }
        end
    end
    local decoy_count = math.min(6, #encoded_data.isa.decoy_ids)
    for d_i = 1, decoy_count do
        local did = encoded_data.isa.decoy_ids[d_i]
        dispatch_list[#dispatch_list + 1] = {
            id1 = did,
            id2 = did,
            code = "_R[_a]=_R[_b] _pc=_pc+0",
        }
    end
    prng:shuffle(dispatch_list)

    local disp_parts = {}
    for i = 1, #dispatch_list do
        local item = dispatch_list[i]
        local cond = (item.id1 == item.id2)
            and string.format("_op==%d", item.id1)
            or string.format("(_op==%d or _op==%d)", item.id1, item.id2)
        if i == 1 then
            disp_parts[i] = "if " .. cond .. " then " .. item.code
        else
            disp_parts[i] = "elseif " .. cond .. " then " .. item.code
        end
    end
    disp_parts[#disp_parts + 1] = "end"
    local dispatch_chain = table.concat(disp_parts, "\n")

    local vm_body = string.format([===[
local _BYTE,_SUB,_FLR,_CAT,_SEL=string.byte,string.sub,math.floor,table.concat,select
local _UNP=unpack or (table and table.unpack)
local function _ru16(_p) local _a,_b=_BYTE(%s,_p,_p+1) return _a+_b*256,_p+2 end
local function _ru32(_p) local _a,_b,_c,_d=_BYTE(%s,_p,_p+3) return _a+_b*256+_c*65536+_d*16777216,_p+4 end
local function _ru48(_p) local _a,_b,_c,_d,_e,_f=_BYTE(%s,_p,_p+5) return _a+_b*256+_c*65536+_d*16777216+_e*4294967296+_f*1099511627776,_p+6 end
local function _rf64(_p)
 local _b1,_b2,_b3,_b4,_b5,_b6,_b7,_b8=_BYTE(%s,_p,_p+7)
 local _sg=(_b8>=128) and -1 or 1
 local _ex=(_b8%%128)*16+_FLR(_b7/16)
 local _mn=(_b7%%16)*281474976710656+_b6*1099511627776+_b5*4294967296+_b4*16777216+_b3*65536+_b2*256+_b1
 if _ex==0 then if _mn==0 then return (_sg<0) and (-0.0) or 0,_p+8 end return _sg*(_mn/4503599627370496)*(2^-1022),_p+8 end
 if _ex==2047 then return (_mn==0) and (_sg*(1/0)) or (0/0),_p+8 end
 return _sg*(1+_mn/4503599627370496)*(2^(_ex-1023)),_p+8
end
local _pcache={}
local function _parse_proto(_pid)
 local _c=_pcache[_pid]
 if _c then return _c end
 local _pos=%s[_pid]
 local _np,_iv,_ms,_ek,_nc,_ni,_nuv,_nch
 _np,_pos=_ru16(_pos)
 _iv=(_BYTE(%s,_pos)==1) _pos=_pos+1
 _ms,_pos=_ru16(_pos)
 _ek,_pos=_ru32(_pos)
 _nc,_pos=_ru32(_pos)
 _ni,_pos=_ru32(_pos)
 _nuv,_pos=_ru16(_pos)
 _nch,_pos=_ru16(_pos)
 local _cs={}
 for _i=1,_nc do
  local _kd=_BYTE(%s,_pos) _pos=_pos+1
  if _kd==0 then _cs[_i]={0}
  elseif _kd==1 then local _bv=(_BYTE(%s,_pos)==1) _pos=_pos+1 _cs[_i]={1,_bv}
  elseif _kd==2 then local _nz=(_BYTE(%s,_pos)==1) _pos=_pos+1 local _nv _nv,_pos=_rf64(_pos) _cs[_i]={2,_nv,_nz}
  elseif _kd==3 then
   local _sl,_nn
   _sl,_pos=_ru32(_pos)
   _nn,_pos=_ru32(_pos)
   _cs[_i]={3,_pos,_nn,_sl}
   _pos=_pos+_sl
  end
 end
 local _uvs={}
 for _i=1,_nuv do
  local _is=(_BYTE(%s,_pos)==1) _pos=_pos+1
  local _ix _ix,_pos=_ru16(_pos)
  _uvs[_i]={_is,_ix}
 end
 local _ch={}
 for _i=1,_nch do
  local _cid _cid,_pos=_ru32(_pos)
  _ch[_i]=_cid
 end
 _c={np=_np,iv=_iv,ms=_ms,ek=_ek,cs=_cs,ni=_ni,uvs=_uvs,ch=_ch,ibase=_pos}
 _pcache[_pid]=_c
 return _c
end
local function _make_closure(_pid,_inherited_uvs)
 local _p=_parse_proto(_pid)
 local _cs=_p.cs
 local _ch=_p.ch
 local _ek=_p.ek
 local _ibase=_p.ibase
 local _ni=_p.ni
 local function _get_k(_k_idx)
  local _e=_cs[_k_idx+1]
  local _kd=_e[1]
  if _kd==0 then return nil
  elseif _kd==1 then return _e[2]
  elseif _kd==2 then if _e[3] then return -0.0 end return _e[2]
  elseif _kd==3 then
   if not _e[5] then
    local _soff,_nn,_sl=_e[2],_e[3],_e[4]
    local _chars={}
    for _i=1,_sl do
     local _k=(_nn+_i*37+(_i*_i)*11)%%256
     local _eb=_BYTE(%s,_soff+_i-1)
     local _ob=(%s[_eb]-_k)%%256
     if _ob<0 then _ob=_ob+256 end
     _chars[_i]=%s[_ob]
    end
    _e[5]=_CAT(_chars)
   end
   return _e[5]
  end
 end
 local function _closure(...)
  local _R={}
  local _G=(getfenv and getfenv()) or _ENV or _G
  local _vargs={n=_SEL('#',...),...}
  for _i=1,_p.np do _R[_i-1]=_vargs[_i] end
  local _top=_p.ms
  local _pc=1
  local _open_uvs={}
  local function _rkb(_f,_i) if _f then return _get_k(_i) else return _R[_i] end end
  local function _rkc(_f,_i) if _f then return _get_k(_i) else return _R[_i] end end
  local function _get_uv(_u) if _u.open then return _u.stk[_u.reg] end return _u[1] end
  local function _set_uv(_u,_v) if _u.open then _u.stk[_u.reg]=_v else _u[1]=_v end end
  local function _close_uvs(_lim)
   for _r,_u in pairs(_open_uvs) do
    if _r>=_lim then _u[1]=_u.stk[_r] _u.open=false _open_uvs[_r]=nil end
   end
  end
  local function _open_uv(_r)
   local _u=_open_uvs[_r]
   if not _u then _u={[1]=nil,open=true,stk=_R,reg=_r} _open_uvs[_r]=_u end
   return _u
  end
  while _pc<=_ni do
   local _ioff=_ibase+(_pc-1)*12
   local _ew1=_ru48(_ioff)
   local _ew2=_ru48(_ioff+6)
   local _k1=((_ek%%65536)*1103515245+_pc*2654435761)%%2199023255552
   local _k2=((_ek%%65536)*1664525+_pc*2246822519)%%274877906944
   _pc=_pc+1
   local _w1=(_ew1-_k1)%%2199023255552
   if _w1<0 then _w1=_w1+2199023255552 end
   local _w2=(_ew2-_k2)%%274877906944
   if _w2<0 then _w2=_w2+274877906944 end
   local _op=_w1%%256 _w1=_FLR(_w1/256)
   local _a=_w1%%512 _w1=_FLR(_w1/512)
   local _b=_w1%%512 _w1=_FLR(_w1/512)
   local _c=_w1%%512 _w1=_FLR(_w1/512)
   local _kb=(_w1%%2==1) _w1=_FLR(_w1/2)
   local _kc=(_w1%%2==1) _w1=_FLR(_w1/2)
   local _sid=_w1%%16
   local _bxs=_w2%%1048576 _w2=_FLR(_w2/1048576)
   local _cb=_w2%%512 _w2=_FLR(_w2/512)
   local _cc=_w2%%512
   local _bx=_bxs
   local _sbx=_bxs-131072
%s
   _ew1=0 _ew2=0 _w1=0 _w2=0 _op=0 _a=0 _b=0 _c=0 _bx=0 _sbx=0
  end
  _close_uvs(0)
 end
 return _closure
end
return _make_closure(%d,{})(...)
]===],
        bin_v, bin_v, bin_v, bin_v,
        pto_v, bin_v, bin_v, bin_v, bin_v, bin_v,
        bin_v, isb_v, vtab_v,
        dispatch_chain,
        encoded_data.root_id
    )

    local full_body = wrapped_boot .. "\n" .. vm_body
    local outer_body
    if is_compact then
        full_body = full_body:gsub("[\r\n]+", " ")
        outer_body = "return(function(...) " .. full_body .. " end)(...);"
    else
        outer_body = "return(function(...)\n" .. full_body .. "\nend)(...);"
    end

    local header = build_safe_header(options.Header, is_compact)
    if is_compact then
        return (header .. " " .. outer_body):gsub("[\r\n]+", "")
    else
        return header .. "\n\n" .. outer_body
    end
end

return Generator
