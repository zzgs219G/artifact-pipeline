mod opcode_table;
mod insn;

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;
use opcode_table::Fmt;
use insn::*;

const H_FILE_SIZE: usize = 0x20;
const H_MAP_OFF: usize = 0x34;
const H_STRING_IDS_SIZE: usize = 0x38;
const H_STRING_IDS_OFF: usize = 0x3c;
const H_TYPE_IDS_SIZE: usize = 0x40;
const H_TYPE_IDS_OFF: usize = 0x44;
const H_PROTO_IDS_SIZE: usize = 0x48;
const H_PROTO_IDS_OFF: usize = 0x4c;
const H_METHOD_IDS_SIZE: usize = 0x58;
const H_METHOD_IDS_OFF: usize = 0x5c;
const H_CLASS_DEFS_SIZE: usize = 0x60;
const H_CLASS_DEFS_OFF: usize = 0x64;
const H_DATA_SIZE: usize = 0x68;
const H_DATA_OFF: usize = 0x6c;

const T_HEADER: u16 = 0x0000;
const T_STRING_ID: u16 = 0x0001;
const T_TYPE_ID: u16 = 0x0002;
const T_PROTO_ID: u16 = 0x0003;
const T_FIELD_ID: u16 = 0x0004;
const T_METHOD_ID: u16 = 0x0005;
const T_CLASS_DEF: u16 = 0x0006;
const T_MAP_LIST: u16 = 0x1000;
const T_TYPE_LIST: u16 = 0x1001;
const T_ANNOTATION_SET_REF_LIST: u16 = 0x1002;
const T_ANNOTATION_SET_ITEM: u16 = 0x1003;
const T_CLASS_DATA: u16 = 0x2000;
const T_CODE_ITEM: u16 = 0x2001;
const T_STRING_DATA: u16 = 0x2002;
const T_DEBUG_INFO: u16 = 0x2003;
const T_ANNOTATION_ITEM: u16 = 0x2004;
const T_ENCODED_ARRAY: u16 = 0x2005;
const T_ANNOTATIONS_DIRECTORY: u16 = 0x2006;

const ACC_STATIC: u32 = 0x8;

fn ru16(b: &[u8], o: usize) -> u16 { u16::from_le_bytes([b[o], b[o + 1]]) }
fn ru32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) }
fn wu32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
fn align_up(x: usize, a: usize) -> usize { if a <= 1 || x % a == 0 { x } else { x + (a - x % a) } }
fn is_data_type(t: u16) -> bool {
    matches!(t, T_STRING_DATA | T_TYPE_LIST | T_ANNOTATION_SET_REF_LIST | T_ANNOTATION_SET_ITEM
        | T_CLASS_DATA | T_CODE_ITEM | T_DEBUG_INFO | T_ANNOTATION_ITEM | T_ENCODED_ARRAY
        | T_ANNOTATIONS_DIRECTORY)
}
fn section_align(t: u16) -> usize {
    match t {
        T_CLASS_DATA | T_STRING_DATA | T_DEBUG_INFO | T_ANNOTATION_ITEM | T_ENCODED_ARRAY => 1,
        _ => 4,
    }
}

fn read_uleb(b: &[u8], p: usize) -> Result<(u32, usize), String> {
    let mut result = 0u32;
    let mut shift = 0u32;
    let mut q = p;
    loop {
        if q >= b.len() { return Err("uleb 越界".into()); }
        let byte = b[q];
        q += 1;
        result |= ((byte & 0x7f) as u32) << shift;
        if byte & 0x80 == 0 { return Ok((result, q)); }
        shift += 7;
        if shift > 35 { return Err("uleb 过长".into()); }
    }
}
fn read_sleb(b: &[u8], p: usize) -> Result<(i32, usize), String> {
    let mut result = 0i32;
    let mut shift = 0u32;
    let mut q = p;
    loop {
        if q >= b.len() { return Err("sleb 越界".into()); }
        let byte = b[q];
        q += 1;
        result |= ((byte & 0x7f) as i32) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 32 && (byte & 0x40) != 0 { result |= !0 << shift; }
            return Ok((result, q));
        }
        if shift > 35 { return Err("sleb 过长".into()); }
    }
}
fn write_uleb(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 { b |= 0x80; }
        out.push(b);
        if v == 0 { break; }
    }
}

fn decode_mutf8(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let a = bytes[i];
        if a == 0 { break; }
        if a < 0x80 { out.push(a as char); i += 1; }
        else if a & 0xe0 == 0xc0 && i + 1 < bytes.len() {
            let b = bytes[i + 1];
            let cp = (((a & 0x1f) as u32) << 6) | ((b & 0x3f) as u32);
            out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
            i += 2;
        } else if a & 0xf0 == 0xe0 && i + 2 < bytes.len() {
            let b = bytes[i + 1];
            let c = bytes[i + 2];
            let cp = (((a & 0x0f) as u32) << 12) | (((b & 0x3f) as u32) << 6) | ((c & 0x3f) as u32);
            out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
            i += 3;
        } else {
            out.push('\u{fffd}');
            i += 1;
        }
    }
    out
}

fn fnv1a(s: &str) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for b in s.as_bytes() { h ^= *b as u64; h = h.wrapping_mul(0x100000001b3); }
    h
}

#[derive(Clone)]
struct MapEntry { typ: u16, count: u32, off: u32 }

#[derive(Clone)]
struct ProtoInfo {
    wide: Vec<bool>,
    slots: usize,
}

#[derive(Clone)]
struct MethodMeta {
    skip_class: bool,
    name: String,
    slots: usize,
    class_hash: u64,
    name_hash: u64,
}

#[derive(Clone)]
struct ClassDataParsed {
    sf: u32, inf: u32, dm: u32, vm: u32,
    fields: Vec<(u32, u32)>,
    methods: Vec<(u32, u32, u32)>,
}

#[derive(Clone)]
struct ClassInfo {
    class_data_off: u32,
    descriptor: String,
    data: Option<ClassDataParsed>,
}

#[derive(Clone)]
struct CodeParsed {
    regs: u16,
    ins: u16,
    outs: u16,
    tries: u16,
    insns: Vec<u16>,
    total_len: usize,
}

fn parse_code_item(raw: &[u8], off: usize) -> Result<CodeParsed, String> {
    if off + 16 > raw.len() { return Err("code_item 越界".into()); }
    let regs = ru16(raw, off);
    let ins = ru16(raw, off + 2);
    let outs = ru16(raw, off + 4);
    let tries = ru16(raw, off + 6);
    let _debug = ru32(raw, off + 8);
    let insns_size = ru32(raw, off + 12);
    let insns_start = off + 16;
    let insns_bytes = insns_size as usize * 2;
    if insns_start + insns_bytes > raw.len() { return Err("code_item insns 越界".into()); }
    let mut insns = Vec::with_capacity(insns_size as usize);
    for i in 0..insns_size as usize { insns.push(ru16(raw, insns_start + i * 2)); }
    let mut p = insns_start + insns_bytes;
    if tries > 0 && (insns_size & 1) == 1 { p += 2; }
    if tries > 0 {
        p += tries as usize * 8;
        if p >= raw.len() { return Err("code_item tries 越界".into()); }
        let (hcount, mut q) = read_uleb(raw, p)?;
        for _ in 0..hcount {
            let (sz, nq) = read_sleb(raw, q)?;
            q = nq;
            let n = sz.unsigned_abs() as usize;
            for _ in 0..n {
                let (_, a) = read_uleb(raw, q)?; q = a;
                let (_, b) = read_uleb(raw, q)?; q = b;
            }
            if sz <= 0 {
                let (_, r) = read_uleb(raw, q)?; q = r;
            }
        }
        p = q;
    }
    let total_len = p - off;
    Ok(CodeParsed { regs, ins, outs, tries, insns, total_len })
}

fn skip_class_type(desc: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "android.", "androidx.", "android.support.", "com.android.",
        "com.google.android.", "dalvik.", "java.", "javax.",
        "kotlin.", "kotlinx.", "org.jetbrains.",
        "org.apache.", "org.json.", "org.w3c.", "org.xml.", "sun.",
        "xcrash.", "okhttp3.", "okio.", "com.google.gson.", "org.jsoup.",
        "org.commonmark.", "io.ktor.", "coil3.", "moe.shizuku.",
    ];
    if !(desc.starts_with('L') && desc.ends_with(';')) { return true; }
    let dot = desc[1..desc.len() - 1].replace('/', ".");
    PREFIXES.iter().any(|p| dot.starts_with(p))
}

#[derive(Default, Clone, Copy)]
struct Stats { classes: u64, methods: u64, c0: u64, d: u64, f: u64, e: u64, c: u64, errors: u64 }

#[derive(Clone)]
struct Opts {
    seed: u64,
    max_cond_flip: i32,
    enable_f: bool,
    enable_d: bool,
    enable_c0: bool,
    enable_e: bool,
}

struct DexCtx {
    protos: Vec<ProtoInfo>,
    method_proto: Vec<u16>,
    classes: Vec<ClassInfo>,
    metas: Vec<MethodMeta>,
    code_meta: HashMap<u32, usize>,
}

fn parse_dex_context(raw: &[u8]) -> Result<DexCtx, String> {
    if raw.len() < 112 || &raw[0..4] != b"dex\n" { return Err("不是 dex".into()); }
    let ss = ru32(raw, H_STRING_IDS_SIZE) as usize;
    let so = ru32(raw, H_STRING_IDS_OFF) as usize;
    let mut strings = Vec::with_capacity(ss);
    for i in 0..ss {
        let sd = ru32(raw, so + i * 4) as usize;
        let (_, mut p) = read_uleb(raw, sd)?;
        let start = p;
        while p < raw.len() && raw[p] != 0 { p += 1; }
        strings.push(decode_mutf8(&raw[start..p]));
    }
    let ts = ru32(raw, H_TYPE_IDS_SIZE) as usize;
    let to = ru32(raw, H_TYPE_IDS_OFF) as usize;
    let mut types = Vec::with_capacity(ts);
    for i in 0..ts {
        let si = ru32(raw, to + i * 4) as usize;
        types.push(strings.get(si).cloned().unwrap_or_default());
    }
    let ps = ru32(raw, H_PROTO_IDS_SIZE) as usize;
    let po = ru32(raw, H_PROTO_IDS_OFF) as usize;
    let mut protos = Vec::with_capacity(ps);
    for i in 0..ps {
        let params_off = ru32(raw, po + i * 12 + 8) as usize;
        let mut wide = Vec::new();
        if params_off != 0 {
            let n = ru32(raw, params_off) as usize;
            for k in 0..n {
                let ti = ru16(raw, params_off + 4 + k * 2) as usize;
                let d = types.get(ti).map(|s| s.as_str()).unwrap_or("");
                wide.push(d == "J" || d == "D");
            }
        }
        let slots: usize = wide.iter().map(|&w| if w { 2 } else { 1 }).sum();
        protos.push(ProtoInfo { wide, slots });
    }
    let ms = ru32(raw, H_METHOD_IDS_SIZE) as usize;
    let mo = ru32(raw, H_METHOD_IDS_OFF) as usize;
    let mut method_proto = Vec::with_capacity(ms);
    for i in 0..ms { method_proto.push(ru16(raw, mo + i * 8 + 2)); }

    let cs = ru32(raw, H_CLASS_DEFS_SIZE) as usize;
    let co = ru32(raw, H_CLASS_DEFS_OFF) as usize;
    let mut classes = Vec::with_capacity(cs);
    let mut metas = Vec::new();
    let mut code_meta: HashMap<u32, usize> = HashMap::new();
    for ci in 0..cs {
        let o = co + ci * 32;
        let class_idx = ru32(raw, o);
        let descriptor = types.get(class_idx as usize).cloned().unwrap_or_default();
        let class_data_off = ru32(raw, o + 24);
        let mut data = None;
        if class_data_off != 0 {
            let mut p = class_data_off as usize;
            let (sf, np) = read_uleb(raw, p)?; p = np;
            let (inf, np) = read_uleb(raw, p)?; p = np;
            let (dm, np) = read_uleb(raw, p)?; p = np;
            let (vm, np) = read_uleb(raw, p)?; p = np;
            let mut fields = Vec::with_capacity((sf + inf) as usize);
            for _ in 0..(sf + inf) {
                let (idx, np2) = read_uleb(raw, p)?; p = np2;
                let (acc, np3) = read_uleb(raw, p)?; p = np3;
                fields.push((idx, acc));
            }
            let mut methods = Vec::with_capacity((dm + vm) as usize);
            let mut direct_cum: u32 = 0;
            let mut virtual_cum: u32 = 0;
            for li in 0..(dm + vm) {
                let (idx_diff, np2) = read_uleb(raw, p)?; p = np2;
                let (acc, np3) = read_uleb(raw, p)?; p = np3;
                let (code_off, np4) = read_uleb(raw, p)?; p = np4;
                // 计算绝对 method_idx（direct/virtual 各自从 0 累加）
                let method_idx = if li < dm {
                    direct_cum = direct_cum.wrapping_add(idx_diff); direct_cum
                } else {
                    virtual_cum = virtual_cum.wrapping_add(idx_diff); virtual_cum
                };
                methods.push((idx_diff, acc, code_off));
                if code_off != 0 {
                    let proto_idx = method_proto.get(method_idx as usize).copied().unwrap_or(0) as usize;
                    let slots = if (acc & ACC_STATIC) != 0 { 0usize } else { 1usize }
                        + protos.get(proto_idx).map(|p| p.slots).unwrap_or(0);
                    let name_idx = if (method_idx as usize) < ms {
                        ru32(raw, mo + (method_idx as usize) * 8 + 4) as usize
                    } else { 0 };
                    let name = strings.get(name_idx).cloned().unwrap_or_default();
                    let meta_idx = metas.len();
                    metas.push(MethodMeta {
                        skip_class: skip_class_type(&descriptor),
                        name: name.clone(), slots,
                        class_hash: fnv1a(&descriptor), name_hash: fnv1a(&name),
                    });
                    code_meta.entry(code_off).or_insert(meta_idx);
                }
            }
            data = Some(ClassDataParsed { sf, inf, dm, vm, fields, methods });
        }
        classes.push(ClassInfo { class_data_off, descriptor, data });
    }
    let _ = (strings.len(), types.len());
    Ok(DexCtx { protos, method_proto, classes, metas, code_meta })
}

// ── 指令变换 ──────────────────────────────────────────────────────────
struct TransformOut { words: Vec<u16>, regs: u16, f: u64, d: u64, e: u64, c: u64, c0: u64 }

fn params_invoke<'a>(ctx: &'a DexCtx, it: &Insn) -> Option<&'a [bool]> {
    // 仅 35c/45cc 的 invoke-* 能解析到 method proto；其余保守按 pairs 锁定
    let name = op_name(it.op);
    if !name.starts_with("INVOKE") || it.op == 0xfc || it.op == 0xfd { return None; }
    if !(it.fmt == Fmt::Format35c || it.fmt == Fmt::Format45cc) { return None; }
    if it.words.len() < 2 { return None; }
    let midx = it.words[1] as usize;
    let proto_idx = *ctx.method_proto.get(midx)? as usize;
    ctx.protos.get(proto_idx).map(|p| p.wide.as_slice())
}

fn reg_count_of(regs: u16) -> usize { regs as usize }

fn rewrite_insns(ctx: &DexCtx, meta: &MethodMeta, parsed: &CodeParsed, opts: &Opts) -> Result<TransformOut, String> {
    let mut items = parse_insns(&parsed.insns)?;
    let mut regs = parsed.regs;
    let mut eff_locals = regs as i32 - meta.slots as i32;
    let mut fcount = 0u64; let mut dcount = 0u64; let mut ecount = 0u64; let mut ccount = 0u64; let mut c0count = 0u64;

    // C0
    if opts.enable_c0 && eff_locals < 4 && eff_locals >= 0 {
        let old_locals = eff_locals as usize;
        let delta = 4 - eff_locals as usize;
        let _reg_count = reg_count_of(regs);
        let mut maxlim = vec![65535u32; regs as usize];
        let mut cross_range = false;
        for it in items.iter_mut() {
            if let Some((st, cnt)) = range_start_count(it) {
                if cnt > 0 {
                    let en = st + cnt - 1;
                    if st < old_locals && en >= old_locals { cross_range = true; }
                }
            }
            map_regs(it, |r, max| {
                if r < maxlim.len() { if max < maxlim[r] { maxlim[r] = max; } }
                r
            });
        }
        let mut ok = !cross_range;
        if ok {
            for r in old_locals..old_locals + meta.slots as usize {
                if r < 65536 {
                    let lim = if r < maxlim.len() { maxlim[r] } else { 65535 };
                    if r + delta > lim as usize { ok = false; break; }
                }
            }
        }
        if ok {
            for it in items.iter_mut() {
                map_regs(it, |r, _max| if r >= old_locals { r + delta } else { r });
            }
            regs += delta as u16;
            eff_locals += delta as i32;
            c0count += 1;
        }
    }

    // D
    if opts.enable_d {
        let n_locals = regs as i32 - meta.slots as i32;
        if n_locals >= 2 {
            let reg_len = regs as usize;
            let mut locked = vec![false; reg_len.max(1)];
            let mut maxlim = vec![65535u32; reg_len.max(1)];
            for it in items.iter_mut() {
                if let Some((st, cnt)) = range_start_count(it) {
                    for k in st..st + cnt {
                        if k < locked.len() { locked[k] = true; }
                    }
                }
                if op_name_contains_wide(it.op) {
                    map_regs(it, |r, _| {
                        if r < locked.len() { locked[r] = true; }
                        if r + 1 < locked.len() { locked[r + 1] = true; }
                        r
                    });
                }
                if matches!(it.fmt, Fmt::Format35c | Fmt::Format35mi | Fmt::Format35ms | Fmt::Format45cc) {
                    let (cnt, regs5) = regs_35(it);
                    let is_plain_35c_invoke = it.fmt == Fmt::Format35c
                        && it.op != 0xfc && it.op != 0xfd && it.op != 0xfa && it.op != 0xfb;
                    if is_plain_35c_invoke {
                        if let Some(wide_params) = params_invoke(ctx, it) {
                            // 非 invoke-static 时寄存器列表第 0 位是 receiver，参数从 1 开始；
                            // wide 参数在列表里占两个连续寄存器，两个都必须锁定。
                            let mut pos = if it.op == 0x71 { 0usize } else { 1usize };
                            for &wide in wide_params {
                                if wide {
                                    if pos < cnt && pos < 5 {
                                        let r0 = regs5[pos];
                                        if r0 < locked.len() { locked[r0] = true; }
                                        if r0 + 1 < locked.len() { locked[r0 + 1] = true; }
                                        if pos + 1 < cnt && pos + 1 < 5 {
                                            let r1 = regs5[pos + 1];
                                            if r1 < locked.len() { locked[r1] = true; }
                                            if r1 + 1 < locked.len() { locked[r1 + 1] = true; }
                                        }
                                    }
                                    pos += 2;
                                } else { pos += 1; }
                            }
                        } else {
                            for k in 0..cnt.min(5) {
                                let r = regs5[k];
                                if r < locked.len() { locked[r] = true; }
                            }
                        }
                    } else {
                        // 45cc / 35mi / 35ms / invoke-custom：寄存器列表布局特殊，保守全锁
                        for k in 0..cnt.min(5) {
                            let r = regs5[k];
                            if r < locked.len() { locked[r] = true; }
                        }
                    }
                }
            }
            for it in items.iter_mut() {
                map_regs(it, |r, max| {
                    if r < maxlim.len() && max < maxlim[r] { maxlim[r] = max; }
                    r
                });
            }
            let mut pools: [Vec<usize>; 3] = [Vec::new(), Vec::new(), Vec::new()];
            for r in 0..(n_locals as usize) {
                if r < locked.len() && locked[r] { continue; }
                let lim = if r < maxlim.len() { maxlim[r] } else { 65535 };
                if lim <= 15 { pools[0].push(r); }
                else if lim <= 255 { pools[1].push(r); }
                else { pools[2].push(r); }
            }
            let mut rng = Rng::new(opts.seed ^ meta.class_hash ^ meta.name_hash);
            let mut dmap: Vec<Option<usize>> = vec![None; reg_len.max(1)];
            let mut any = false;
            for pool in pools.iter_mut() {
                let src = pool.clone();
                rng.shuffle(pool);
                for (i, &s) in src.iter().enumerate() {
                    let t = pool[i];
                    if s != t { dmap[s] = Some(t); any = true; }
                }
            }
            if any {
                for it in items.iter_mut() {
                    let touched = map_regs(it, |r, _max| {
                        if let Some(Some(t)) = dmap.get(r) { *t } else { r }
                    });
                    if touched { dcount += 1; }
                }
            }
        }
    }

    // F
    if opts.enable_f {
        for it in items.iter_mut() {
            if it.fmt == Fmt::Format22b && it.op == 0xe0 {
                let k = ((it.words[1] >> 8) & 0xff) as u8 as i8 as i32;
                if (1..=6).contains(&k) {
                    it.op = 0xda;
                    it.words[0] = (it.words[0] & 0xff00) | 0xda;
                    it.words[1] = (it.words[1] & 0x00ff) | (((1u16 << k) & 0xff) << 8);
                    fcount += 1;
                }
            }
        }
    }

    // E
    if opts.enable_e && opts.max_cond_flip > 0 {
        let mut cands: Vec<(usize, usize, usize)> = Vec::new(); // (idx, target_old, next_old)
        for i in 0..items.len() {
            if i + 1 >= items.len() { break; }
            let it = &items[i];
            if !(it.fmt == Fmt::Format21t || it.fmt == Fmt::Format22t) { continue; }
            if inv_cond(it.op).is_none() { continue; }
            let Some(t) = it.target_old else { continue };
            let Some(next_pc) = items[i + 1].old_pc else { continue };
            if t == next_pc { continue; }
            cands.push((i, t, next_pc));
        }
        if !cands.is_empty() {
            let mut rng = Rng::new(opts.seed ^ (31u64.wrapping_mul(meta.class_hash)) ^ meta.name_hash);
            let n_flip = 1 + rng.next_mod(opts.max_cond_flip as usize);
            let n_flip = n_flip.min(cands.len());
            let mut picks: Vec<usize> = (0..cands.len()).collect();
            rng.shuffle(&mut picks);
            picks.truncate(n_flip);
            picks.sort_by(|&a, &b| cands[b].0.cmp(&cands[a].0));
            for pi in picks {
                let (idx, old_target, next_pc) = cands[pi];
                if idx >= items.len() || idx + 1 >= items.len() { continue; }
                let inv = match inv_cond(items[idx].op) { Some(v) => v, None => continue };
                items[idx].op = inv;
                items[idx].words[0] = (items[idx].words[0] & 0xff00) | inv as u16;
                items[idx].target_old = Some(next_pc);
                let mut g = Insn::new_simple(Fmt::Format10t, 0x28, vec![0x28, 0, 0], 1);
                g.target_old = Some(old_target);
                items.insert(idx + 1, g);
                ecount += 1;
            }
        }
    }

    // C+
    if eff_locals >= 4 {
        let mut rets: Vec<usize> = Vec::new();
        for (i, it) in items.iter().enumerate() {
            if matches!(it.op, 0x0e | 0x0f | 0x10 | 0x11) && it.payload_kind == 0 { rets.push(i); }
        }
        for &idx in rets.iter().rev() {
            if idx >= items.len() { continue; }
            let op = items[idx].op;
            let banned = if matches!(op, 0x0f | 0x10 | 0x11) && items[idx].fmt == Fmt::Format11x {
                ((items[idx].words[0] >> 8) & 0xff) as i32
            } else { -1 };
            let banned2 = if op == 0x10 { banned + 1 } else { -1 };
            let mut chosen = -1i32;
            for r in 0..4 { if r != banned && r != banned2 { chosen = r; break; } }
            if chosen < 0 { continue; }
            if idx > 0 {
                let prev = &items[idx - 1];
                if prev.fmt == Fmt::Format11n && prev.op == 0x12 {
                    let pr = ((prev.words[0] >> 8) & 0xf) as i32;
                    let pl = ((prev.words[0] >> 12) & 0xf) as i32;
                    if (0..=3).contains(&pr) && (pl == 0 || pl == 1) { continue; }
                }
            }
            let lit = ((ccount as usize + idx) & 1) as u16;
            let w0 = 0x12u16 | ((chosen as u16 & 0xf) << 8) | (lit << 12);
            let ins = Insn::new_simple(Fmt::Format11n, 0x12, vec![w0], 1);
            items.insert(idx, ins);
            ccount += 1;
        }
    }

    let any = fcount + dcount + ecount + ccount + c0count > 0;
    if !any {
        return Ok(TransformOut { words: parsed.insns.clone(), regs: parsed.regs, f: 0, d: 0, e: 0, c: 0, c0: 0 });
    }
    let words = finalize_branches(&mut items)?;
    Ok(TransformOut { words, regs, f: fcount, d: dcount, e: ecount, c: ccount, c0: c0count })
}

fn make_code_bytes(parsed: &CodeParsed, out: &TransformOut) -> Vec<u8> {
    let insns_size = out.words.len() as u32;
    let mut v = Vec::with_capacity(16 + out.words.len() * 2);
    v.extend_from_slice(&out.regs.to_le_bytes());
    v.extend_from_slice(&parsed.ins.to_le_bytes());
    v.extend_from_slice(&parsed.outs.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&insns_size.to_le_bytes());
    for w in &out.words { v.extend_from_slice(&w.to_le_bytes()); }
    v
}

// ── SHA-1 / Adler32 ──────────────────────────────────────────────────
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 { w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1); }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(w[i]);
            e = d; d = c; c = b.rotate_left(30); b = a; a = temp;
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b); h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d); h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for i in 0..5 { out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}
fn adler32(data: &[u8]) -> u32 {
    let mut a = 1u32; let mut b = 0u32;
    for &x in data { a = (a + x as u32) % 65521; b = (b + a) % 65521; }
    (b << 16) | a
}

fn patch_offsets(output: &mut [u8], raw: &[u8], map: &[MapEntry], new_offsets: &HashMap<u16, u32>,
                 class_data_new: &HashMap<u32, u32>) -> Result<(), String> {
    let delta = |t: u16| -> i64 {
        if let Some(&newo) = new_offsets.get(&t) {
            let old = map.iter().find(|m| m.typ == t).map(|m| m.off as i64).unwrap_or(newo as i64);
            newo as i64 - old
        } else { 0 }
    };
    let adjust = |v: u32, t: u16| -> Result<u32, String> {
        if v == 0 { return Ok(0); }
        let d = delta(t);
        let nv = v as i64 + d;
        if nv < 0 || nv > u32::MAX as i64 { return Err(format!("偏移调整越界 type=0x{t:04x} v={v} d={d}")); }
        Ok(nv as u32)
    };
    // string_ids
    let sso = ru32(raw, H_STRING_IDS_OFF) as usize;
    let sss = ru32(raw, H_STRING_IDS_SIZE) as usize;
    for i in 0..sss {
        let p = sso + i * 4;
        let v = ru32(output, p);
        let nv = adjust(v, T_STRING_DATA)?;
        wu32(&mut output[p..], 0, nv);
    }
    // proto_ids.parameters_off
    let po = ru32(raw, H_PROTO_IDS_OFF) as usize;
    let ps = ru32(raw, H_PROTO_IDS_SIZE) as usize;
    for i in 0..ps {
        let p = po + i * 12 + 8;
        let v = ru32(output, p);
        let nv = adjust(v, T_TYPE_LIST)?;
        wu32(&mut output[p..], 0, nv);
    }
    // class_defs
    let co = ru32(raw, H_CLASS_DEFS_OFF) as usize;
    let cs = ru32(raw, H_CLASS_DEFS_SIZE) as usize;
    for i in 0..cs {
        let base = co + i * 32;
        // interfaces_off
        let v = ru32(output, base + 12);
        let nv = adjust(v, T_TYPE_LIST)?; wu32(&mut output[base + 12..], 0, nv);
        // annotations_off
        let v = ru32(output, base + 20);
        let nv = adjust(v, T_ANNOTATIONS_DIRECTORY)?; wu32(&mut output[base + 20..], 0, nv);
        // class_data_off
        let v = ru32(output, base + 24);
        let nv = if v == 0 { 0 } else {
            *class_data_new.get(&v).ok_or_else(|| format!("class_data_off {v} 未找到"))?
        };
        wu32(&mut output[base + 24..], 0, nv);
        // static_values_off
        let v = ru32(output, base + 28);
        let nv = adjust(v, T_ENCODED_ARRAY)?; wu32(&mut output[base + 28..], 0, nv);
    }
    // annotation_set items
    if let Some(&newo) = new_offsets.get(&T_ANNOTATION_SET_ITEM) {
        let oldo = map.iter().find(|m| m.typ == T_ANNOTATION_SET_ITEM).map(|m| m.off as usize).unwrap_or(0);
        let count = map.iter().find(|m| m.typ == T_ANNOTATION_SET_ITEM).map(|m| m.count).unwrap_or(0);
        let mut oldp = oldo; let mut newp = newo as usize;
        for _ in 0..count {
            let n = ru32(raw, oldp) as usize;
            let len = 4 + n * 4;
            wu32(&mut output[newp..], 0, n as u32);
            for k in 0..n {
                let v = ru32(raw, oldp + 4 + k * 4);
                let nv = adjust(v, T_ANNOTATION_ITEM)?;
                wu32(&mut output[newp + 4 + k * 4..], 0, nv);
            }
            oldp += len; newp += len;
        }
    }
    // annotation_set_ref_list items
    if let Some(&newo) = new_offsets.get(&T_ANNOTATION_SET_REF_LIST) {
        let oldo = map.iter().find(|m| m.typ == T_ANNOTATION_SET_REF_LIST).map(|m| m.off as usize).unwrap_or(0);
        let count = map.iter().find(|m| m.typ == T_ANNOTATION_SET_REF_LIST).map(|m| m.count).unwrap_or(0);
        let mut oldp = oldo; let mut newp = newo as usize;
        for _ in 0..count {
            let n = ru32(raw, oldp) as usize;
            let len = 4 + n * 4;
            wu32(&mut output[newp..], 0, n as u32);
            for k in 0..n {
                let v = ru32(raw, oldp + 4 + k * 4);
                let nv = adjust(v, T_ANNOTATION_SET_ITEM)?;
                wu32(&mut output[newp + 4 + k * 4..], 0, nv);
            }
            oldp += len; newp += len;
        }
    }
    // annotations_directory items
    if let Some(&newo) = new_offsets.get(&T_ANNOTATIONS_DIRECTORY) {
        let oldo = map.iter().find(|m| m.typ == T_ANNOTATIONS_DIRECTORY).map(|m| m.off as usize).unwrap_or(0);
        let count = map.iter().find(|m| m.typ == T_ANNOTATIONS_DIRECTORY).map(|m| m.count).unwrap_or(0);
        let mut oldp = oldo; let mut newp = newo as usize;
        for _ in 0..count {
            let fs = ru32(raw, oldp + 4); let ms = ru32(raw, oldp + 8); let ps = ru32(raw, oldp + 12);
            let len = 16 + 8 * (fs + ms + ps) as usize;
            let v0 = ru32(raw, oldp);
            let nv0 = adjust(v0, T_ANNOTATION_SET_ITEM)?;
            wu32(&mut output[newp..], 0, nv0);
            output[newp + 4..newp + 16].copy_from_slice(&raw[oldp + 4..oldp + 16]);
            for k in 0..(fs + ms + ps) as usize {
                let p_old = oldp + 16 + k * 8;
                let p_new = newp + 16 + k * 8;
                output[p_new..p_new + 4].copy_from_slice(&raw[p_old..p_old + 4]);
                let v = ru32(raw, p_old + 4);
                let nv = adjust(v, T_ANNOTATION_SET_ITEM)?;
                wu32(&mut output[p_new + 4..], 0, nv);
            }
            oldp += len; newp += len;
        }
    }
    Ok(())
}

fn process_dex(raw: &[u8], opts: &Opts) -> Result<(Vec<u8>, Stats), String> {
    if raw.len() < 112 || &raw[0..4] != b"dex\n" {
        return Err("不是合法 dex".into());
    }
    let ver = &raw[4..8];
    if !matches!(ver, b"035\0" | b"037\0" | b"038\0" | b"039\0") {
        return Err(format!("暂不支持 dex 版本头 {:?}（仅 035/037/038/039；其余交 Java fallback）", String::from_utf8_lossy(ver)));
    }
    let ctx = parse_dex_context(raw)?;
    let data_off = ru32(raw, H_DATA_OFF) as usize;
    let map_off = ru32(raw, H_MAP_OFF) as usize;
    let map_count = ru32(raw, map_off) as usize;
    let mut map: Vec<MapEntry> = Vec::with_capacity(map_count);
    for i in 0..map_count {
        let o = map_off + 4 + i * 12;
        map.push(MapEntry { typ: ru16(raw, o), count: ru32(raw, o + 4), off: ru32(raw, o + 8) });
    }
    // 未知 section / 非常规布局：交给 Java fallback，避免丢段或错算偏移
    const KNOWN_TYPES: &[u16] = &[
        T_HEADER, T_STRING_ID, T_TYPE_ID, T_PROTO_ID, T_FIELD_ID, T_METHOD_ID, T_CLASS_DEF,
        T_MAP_LIST, T_TYPE_LIST, T_ANNOTATION_SET_REF_LIST, T_ANNOTATION_SET_ITEM,
        T_CLASS_DATA, T_CODE_ITEM, T_STRING_DATA, T_DEBUG_INFO, T_ANNOTATION_ITEM,
        T_ENCODED_ARRAY, T_ANNOTATIONS_DIRECTORY,
    ];
    for m in &map {
        if !KNOWN_TYPES.contains(&m.typ) {
            return Err(format!("未知 map section type=0x{:04x}，交 Java fallback", m.typ));
        }
    }
    let class_data_count_map = map.iter().find(|m| m.typ == T_CLASS_DATA).map(|m| m.count).unwrap_or(0);
    let classes_with_data = ctx.classes.iter().filter(|c| c.class_data_off != 0).count() as u32;
    if classes_with_data != class_data_count_map {
        return Err(format!("class_data 计数不一致: class_defs={} map={}，交 Java fallback", classes_with_data, class_data_count_map));
    }
    let mut sorted_map = map.clone();
    sorted_map.sort_by_key(|m| m.off);
    let map_range_end: HashMap<u16, u32> = {
        let mut h = HashMap::new();
        for i in 0..sorted_map.len() {
            let end = if i + 1 < sorted_map.len() { sorted_map[i + 1].off } else { map_off as u32 };
            h.insert(sorted_map[i].typ, end);
        }
        h
    };

    let mut out: Vec<u8> = raw[..data_off].to_vec();
    let mut new_offsets: HashMap<u16, u32> = HashMap::new();
    let mut stats = Stats::default();
    let mut code_abs: HashMap<u32, u32> = HashMap::new();
    let mut class_data_new: HashMap<u32, u32> = HashMap::new();
    let mut first_data_new_off: Option<u32> = None;

    // 按物理顺序处理 map 的 data 段（ID 表在 data_off 之前，原样保留）
    let data_map: Vec<MapEntry> = sorted_map.iter().filter(|m| m.typ != T_HEADER && m.typ != T_MAP_LIST
        && (m.off as usize) >= data_off && is_data_type(m.typ)).cloned().collect();
    let code_pos = data_map.iter().position(|m| m.typ == T_CODE_ITEM);
    let cd_pos = data_map.iter().position(|m| m.typ == T_CLASS_DATA);
    if let (Some(cp), Some(dp)) = (code_pos, cd_pos) {
        if dp < cp {
            return Err("class_data 段位于 code_item 段之前（当前 writer 需 code 在前），交 Java fallback".into());
        }
    }

    for (_idx, me) in data_map.iter().enumerate() {
        let typ = me.typ;
        if typ == T_DEBUG_INFO { continue; } // 统一剥 debug_info
        let align = section_align(typ);
        let pad = (align - out.len() % align) % align;
        if pad > 0 { out.extend(std::iter::repeat(0u8).take(pad)); }
        let new_off = out.len() as u32;
        if is_data_type(typ) && first_data_new_off.is_none() { first_data_new_off = Some(new_off); }
        new_offsets.insert(typ, new_off);
        let old_start = me.off as usize;
        let old_end = *map_range_end.get(&typ).unwrap_or(&(map_off as u32)) as usize;
        let old_end = old_end.min(raw.len());
        match typ {
            T_CODE_ITEM => {
                let mut sec: Vec<u8> = Vec::new();
                let mut pos = old_start;
                for _ in 0..me.count {
                    pos = align_up(pos, 4);
                    if pos + 16 > raw.len() { return Err("code_item 段越界".into()); }
                    let parsed = parse_code_item(raw, pos)?;
                    let rel_off = align_up(sec.len(), 4);
                    if rel_off > sec.len() { sec.resize(rel_off, 0); }
                    let rel_off_u32 = rel_off as u32;
                    let old_code_off = pos as u32;
                    let bytes: Vec<u8> = if let Some(&mi) = ctx.code_meta.get(&old_code_off) {
                        let meta = &ctx.metas[mi];
                        if meta.skip_class || meta.name == "<init>" || meta.name == "<clinit>" || parsed.tries > 0 {
                            let mut b = raw[pos..pos + parsed.total_len].to_vec();
                            b[8..12].fill(0);
                            b
                        } else {
                            stats.methods += 1;
                            match rewrite_insns(&ctx, meta, &parsed, opts) {
                                Ok(t) => {
                                    if t.f + t.d + t.e + t.c + t.c0 == 0 {
                                        let mut b = raw[pos..pos + parsed.total_len].to_vec();
                                        b[8..12].fill(0);
                                        b
                                    } else {
                                        stats.f += t.f; stats.d += t.d; stats.e += t.e; stats.c += t.c; stats.c0 += t.c0;
                                        stats.classes += 0;
                                        make_code_bytes(&parsed, &t)
                                    }
                                }
                                Err(e) => {
                                    stats.errors += 1;
                                    eprintln!("  ⚠️ 方法改写出错，保留原字节: {e}");
                                    let mut b = raw[pos..pos + parsed.total_len].to_vec();
                                    b[8..12].fill(0);
                                    b
                                }
                            }
                        }
                    } else {
                        let mut b = raw[pos..pos + parsed.total_len].to_vec();
                        b[8..12].fill(0);
                        b
                    };
                    sec.extend_from_slice(&bytes);
                    code_abs.insert(old_code_off, new_off + rel_off_u32);
                    pos += parsed.total_len;
                }
                out.extend_from_slice(&sec);
            }
            T_CLASS_DATA => {
                let mut sec: Vec<u8> = Vec::new();
                for ci in &ctx.classes {
                    if ci.class_data_off == 0 { continue; }
                    let Some(cd) = &ci.data else { continue };
                    let rel = sec.len() as u32;
                    let mut b: Vec<u8> = Vec::new();
                    write_uleb(&mut b, cd.sf); write_uleb(&mut b, cd.inf);
                    write_uleb(&mut b, cd.dm); write_uleb(&mut b, cd.vm);
                    for &(idx_diff, acc) in &cd.fields {
                        write_uleb(&mut b, idx_diff); write_uleb(&mut b, acc);
                    }
                    for &(idx_diff, acc, old_code) in &cd.methods {
                        write_uleb(&mut b, idx_diff); write_uleb(&mut b, acc);
                        let new_code = if old_code == 0 { 0 } else {
                            *code_abs.get(&old_code).ok_or_else(|| format!("code_off {old_code} 未映射"))?
                        };
                        write_uleb(&mut b, new_code);
                    }
                    class_data_new.insert(ci.class_data_off, new_off + rel);
                    sec.extend_from_slice(&b);
                }
                out.extend_from_slice(&sec);
            }
            _ => {
                if old_start < old_end && old_end <= raw.len() {
                    out.extend_from_slice(&raw[old_start..old_end]);
                }
            }
        }
    }
    let map_off_new = align_up(out.len(), 4);
    out.resize(map_off_new, 0);
    // 生成新 map（保留原 map 项顺序中除 debug/map 的组合，按 offset 排序）
    let mut entries: Vec<(u16, u32, u32)> = Vec::new();
    for m in map.iter() {
        if m.typ == T_MAP_LIST || m.typ == T_DEBUG_INFO { continue; }
        if m.typ == T_HEADER {
            entries.push((T_HEADER, m.count, 0));
        } else if is_data_type(m.typ) && (m.off as usize) >= data_off {
            if let Some(&no) = new_offsets.get(&m.typ) { entries.push((m.typ, m.count, no)); }
        } else {
            entries.push((m.typ, m.count, m.off));
        }
    }
    entries.push((T_MAP_LIST, 1, map_off_new as u32));
    entries.sort_by_key(|e| e.2);
    let mut mapbuf: Vec<u8> = Vec::with_capacity(4 + entries.len() * 12);
    mapbuf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (typ, cnt, off) in &entries {
        mapbuf.extend_from_slice(&typ.to_le_bytes());
        mapbuf.extend_from_slice(&0u16.to_le_bytes());
        mapbuf.extend_from_slice(&cnt.to_le_bytes());
        mapbuf.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(&mapbuf);

    // patch header / 偏移字段
    let new_data_off = first_data_new_off.unwrap_or(data_off as u32);
    let data_size = map_off_new as u32 - new_data_off;
    let final_len = out.len() as u32;
    wu32(&mut out, H_FILE_SIZE, final_len);
    wu32(&mut out, H_MAP_OFF, map_off_new as u32);
    wu32(&mut out, H_DATA_OFF, new_data_off);
    wu32(&mut out, H_DATA_SIZE, data_size);
    patch_offsets(&mut out, raw, &map, &new_offsets, &class_data_new)?;
    // checksum/signature
    let sig = sha1(&out[32..]);
    out[12..32].copy_from_slice(&sig);
    let sum = adler32(&out[12..]);
    wu32(&mut out, 8, sum);
    stats.classes = ctx.classes.iter().filter(|c| !skip_class_type(&c.descriptor)).count() as u64;
    Ok((out, stats))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut dir: Option<PathBuf> = None;
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut opts = Opts { seed: 0, max_cond_flip: 3, enable_f: true, enable_d: true, enable_c0: true, enable_e: true };
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => { i += 1; dir = Some(PathBuf::from(&args[i])); }
            "--in" => { i += 1; input = Some(PathBuf::from(&args[i])); }
            "--out" => { i += 1; output = Some(PathBuf::from(&args[i])); }
            "--seed" => { i += 1; opts.seed = args[i].parse().unwrap_or(0); }
            "--max-cond-flip" => { i += 1; opts.max_cond_flip = args[i].parse().unwrap_or(3); }
            "--no-f" => opts.enable_f = false,
            "--no-d" => opts.enable_d = false,
            "--no-c0" => opts.enable_c0 = false,
            "--no-e" => opts.enable_e = false,
            _ => { eprintln!("未知参数: {}", args[i]); std::process::exit(2); }
        }
        i += 1;
    }
    let t0 = Instant::now();
    let mut total = Stats::default();
    if let (Some(inp), Some(outp)) = (input, output) {
        let raw = fs::read(&inp).expect("读输入失败");
        match process_dex(&raw, &opts) {
            Ok((out, st)) => {
                fs::write(&outp, &out).expect("写输出失败");
                println!("✅ {} → {}: {} 类 / {} 方法 C0={} D={} F={} E={} C+={} errors={} ({}ms, {} → {} B)",
                    inp.display(), outp.display(), st.classes, st.methods, st.c0, st.d, st.f, st.e, st.c,
                    st.errors, t0.elapsed().as_millis(), raw.len(), out.len());
                return;
            }
            Err(e) => { eprintln!("❌ 处理失败: {e}"); std::process::exit(1); }
        }
    }
    let Some(d) = dir else { eprintln!("用法: --dir <目录> 或 --in <dex> --out <dex>"); std::process::exit(2); };
    let mut files: Vec<PathBuf> = fs::read_dir(&d).expect("读目录失败").filter_map(|e| e.ok())
        .map(|e| e.path()).filter(|p| {
            let n = p.file_name().and_then(|x| x.to_str()).unwrap_or("");
            p.is_file() && n.starts_with("classes") && n.ends_with(".dex")
        }).collect();
    files.sort_by(|a, b| {
        let na = a.file_name().unwrap().to_str().unwrap();
        let nb = b.file_name().unwrap().to_str().unwrap();
        let num = |s: &str| -> u32 {
            let mid = &s[7..s.len() - 4];
            if mid.is_empty() { 1 } else { mid.parse().unwrap_or(999999) }
        };
        num(na).cmp(&num(nb))
    });
    // 先把所有输出写 .tmp；全部成功后才统一替换，失败清 tmp（避免半处理目录再被 Java fallback 二次变换）
    let mut pending: Vec<(PathBuf, PathBuf, Stats, usize, usize)> = Vec::new();
    for p in files {
        let raw = fs::read(&p).expect("读 dex 失败");
        match process_dex(&raw, &opts) {
            Ok((out, st)) => {
                let tmp = p.with_extension("dex.antidiff.tmp");
                fs::write(&tmp, &out).expect("写 tmp 失败");
                pending.push((p, tmp, st, raw.len(), out.len()));
            }
            Err(e) => {
                for (_, tmp, _, _, _) in &pending { let _ = fs::remove_file(tmp); }
                eprintln!("❌ {}: {e}", p.display());
                std::process::exit(1);
            }
        }
    }
    for (p, tmp, st, raw_len, out_len) in pending {
        fs::rename(&tmp, &p).expect("替换 dex 失败");
        total.classes += st.classes; total.methods += st.methods;
        total.c0 += st.c0; total.d += st.d; total.f += st.f; total.e += st.e; total.c += st.c; total.errors += st.errors;
        println!("  {}: {} 类 / {} 方法 C0={} D={} F={} E={} C+={} ({} → {} B)",
            p.file_name().unwrap().to_string_lossy(), st.classes, st.methods, st.c0, st.d, st.f, st.e, st.c, raw_len, out_len);
    }
    println!("✅ anti-diff(rust) 完成: 处理 {} 类 / {} 方法, C0={} D={} F={} E={} C+={} errors={} ({}ms)",
        total.classes, total.methods, total.c0, total.d, total.f, total.e, total.c, total.errors, t0.elapsed().as_millis());
}
