//! DEX 二进制解析 / 段重排 / class_data 重建 / 偏移修补 / 校验和。

use std::collections::HashMap;

use crate::transform::{make_code_bytes, rewrite_insns, Opts, Stats};
use crate::util::*;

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


#[derive(Clone)]
struct MapEntry { typ: u16, count: u32, off: u32 }

#[derive(Clone)]
pub(crate) struct ProtoInfo {
    pub(crate) wide: Vec<bool>,
    pub(crate) slots: usize,
}

#[derive(Clone)]
pub(crate) struct MethodMeta {
    pub(crate) skip_class: bool,
    pub(crate) name: String,
    pub(crate) slots: usize,
    pub(crate) class_hash: u64,
    pub(crate) name_hash: u64,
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
pub(crate) struct CodeParsed {
    pub(crate) regs: u16,
    pub(crate) ins: u16,
    pub(crate) outs: u16,
    pub(crate) tries: u16,
    pub(crate) insns: Vec<u16>,
    pub(crate) total_len: usize,
}

fn checked_table(raw: &[u8], off: u32, count: u32, item_size: usize, what: &str) -> Result<(), String> {
    let end = (off as u64).checked_add((count as u64).checked_mul(item_size as u64).ok_or("表数量溢出")?);
    if end.is_none_or(|e| e > raw.len() as u64) {
        return Err(format!("{what} 越界/数量异常: off={off} count={count} item={item_size} file={}", raw.len()));
    }
    Ok(())
}

pub(crate) fn parse_code_item(raw: &[u8], off: usize) -> Result<CodeParsed, String> {
    if off + 16 > raw.len() { return Err("code_item 越界".into()); }
    let regs = ru16(raw, off);
    let ins = ru16(raw, off + 2);
    let outs = ru16(raw, off + 4);
    let tries = ru16(raw, off + 6);
    let _debug = ru32(raw, off + 8);
    let insns_size = ru32(raw, off + 12);
    let insns_start = off + 16;
    let insns_bytes_u64 = (insns_size as u64) * 2;
    if (insns_start as u64) + insns_bytes_u64 > raw.len() as u64 {
        return Err("code_item insns 越界".into());
    }
    let insns_bytes = insns_bytes_u64 as usize;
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

pub(crate) struct DexCtx {
    pub(crate) protos: Vec<ProtoInfo>,
    pub(crate) method_proto: Vec<u16>,
    classes: Vec<ClassInfo>,
    metas: Vec<MethodMeta>,
    code_meta: HashMap<u32, usize>,
}

fn parse_dex_context(raw: &[u8]) -> Result<DexCtx, String> {
    if raw.len() < 112 || &raw[0..4] != b"dex\n" { return Err("不是 dex".into()); }
    let ss_u = ru32(raw, H_STRING_IDS_SIZE);
    let so_u = ru32(raw, H_STRING_IDS_OFF);
    checked_table(raw, so_u, ss_u, 4, "string_ids")?;
    let ss = ss_u as usize;
    let so = so_u as usize;
    let mut strings = Vec::with_capacity(ss);
    for i in 0..ss {
        let sd = ru32(raw, so + i * 4) as usize;
        if sd >= raw.len() { return Err(format!("string_ids[{i}] 偏移越界: {sd}")); }
        let (_, mut p) = read_uleb(raw, sd)?;
        let start = p;
        while p < raw.len() && raw[p] != 0 { p += 1; }
        if p >= raw.len() { return Err(format!("string_data@{sd} 缺少结尾 00")); }
        strings.push(decode_mutf8(&raw[start..p]));
    }
    let ts_u = ru32(raw, H_TYPE_IDS_SIZE);
    let to_u = ru32(raw, H_TYPE_IDS_OFF);
    checked_table(raw, to_u, ts_u, 4, "type_ids")?;
    let ts = ts_u as usize;
    let to = to_u as usize;
    let mut types = Vec::with_capacity(ts);
    for i in 0..ts {
        let si = ru32(raw, to + i * 4) as usize;
        if si >= strings.len() { return Err(format!("type_ids[{i}] 字符串下标越界: {si}/{}", strings.len())); }
        types.push(strings[si].clone());
    }
    let ps_u = ru32(raw, H_PROTO_IDS_SIZE);
    let po_u = ru32(raw, H_PROTO_IDS_OFF);
    checked_table(raw, po_u, ps_u, 12, "proto_ids")?;
    let ps = ps_u as usize;
    let po = po_u as usize;
    let mut protos = Vec::with_capacity(ps);
    for i in 0..ps {
        let params_off = ru32(raw, po + i * 12 + 8) as usize;
        let mut wide = Vec::new();
        if params_off != 0 {
            if params_off < raw.len() && params_off + 4 <= raw.len() {
                let n = ru32(raw, params_off) as usize;
                if (params_off as u64) + 4 + (n as u64) * 2 > raw.len() as u64 {
                    return Err(format!("proto[{i}] type_list 越界: off={params_off} n={n}"));
                }
                for k in 0..n {
                    let ti = ru16(raw, params_off + 4 + k * 2) as usize;
                    if ti >= types.len() { return Err(format!("proto[{i}] 参数类型下标越界: {ti}/{}", types.len())); }
                    let d = types[ti].as_str();
                    wide.push(d == "J" || d == "D");
                }
            } else {
                return Err(format!("proto[{i}] parameters_off 越界: {params_off}"));
            }
        }
        let slots: usize = wide.iter().map(|&w| if w { 2 } else { 1 }).sum();
        protos.push(ProtoInfo { wide, slots });
    }
    let ms_u = ru32(raw, H_METHOD_IDS_SIZE);
    let mo_u = ru32(raw, H_METHOD_IDS_OFF);
    checked_table(raw, mo_u, ms_u, 8, "method_ids")?;
    let ms = ms_u as usize;
    let mo = mo_u as usize;
    let mut method_proto = Vec::with_capacity(ms);
    for i in 0..ms { method_proto.push(ru16(raw, mo + i * 8 + 2)); }

    let cs_u = ru32(raw, H_CLASS_DEFS_SIZE);
    let co_u = ru32(raw, H_CLASS_DEFS_OFF);
    checked_table(raw, co_u, cs_u, 32, "class_defs")?;
    let cs = cs_u as usize;
    let co = co_u as usize;
    let mut classes = Vec::with_capacity(cs);
    let mut metas = Vec::new();
    let mut code_meta: HashMap<u32, usize> = HashMap::new();
    for ci in 0..cs {
        let o = co + ci * 32;
        let class_idx = ru32(raw, o) as usize;
        if class_idx >= types.len() { return Err(format!("class_defs[{ci}] type_idx 越界: {class_idx}/{}", types.len())); }
        let descriptor = types[class_idx].clone();
        let class_data_off = ru32(raw, o + 24);
        let mut data = None;
        if class_data_off != 0 {
            let mut p = class_data_off as usize;
            if p >= raw.len() { return Err(format!("class_defs[{ci}] class_data_off 越界: {p}")); }
            let (sf, np) = read_uleb(raw, p)?; p = np;
            let (inf, np) = read_uleb(raw, p)?; p = np;
            let (dm, np) = read_uleb(raw, p)?; p = np;
            let (vm, np) = read_uleb(raw, p)?; p = np;
            let nf = sf.checked_add(inf).ok_or("class_data 字段数溢出")?;
            let nm = dm.checked_add(vm).ok_or("class_data 方法数溢出")?;
            if (nf as u64) + (nm as u64) > raw.len() as u64 {
                return Err(format!("class_data@{class_data_off} 计数异常: fields={nf} methods={nm}"));
            }
            let mut fields = Vec::with_capacity(nf as usize);
            for _ in 0..nf {
                let (idx, np2) = read_uleb(raw, p)?; p = np2;
                let (acc, np3) = read_uleb(raw, p)?; p = np3;
                fields.push((idx, acc));
            }
            let mut methods = Vec::with_capacity(nm as usize);
            let mut direct_cum: u32 = 0;
            let mut virtual_cum: u32 = 0;
            for li in 0..nm {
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
                    if code_off as usize >= raw.len() { return Err(format!("class_data code_off 越界: {code_off}")); }
                    if (method_idx as usize) >= ms { return Err(format!("class_data method_idx 越界: {method_idx}/{ms}")); }
                    let proto_idx = method_proto[method_idx as usize] as usize;
                    if proto_idx >= protos.len() { return Err(format!("method proto_idx 越界: {proto_idx}/{}", protos.len())); }
                    let slots = if (acc & ACC_STATIC) != 0 { 0usize } else { 1usize } + protos[proto_idx].slots;
                    let name_idx = ru32(raw, mo + (method_idx as usize) * 8 + 4) as usize;
                    if name_idx >= strings.len() { return Err(format!("method name_idx 越界: {name_idx}/{}", strings.len())); }
                    let name = strings[name_idx].clone();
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
    Ok(DexCtx { protos, method_proto, classes, metas, code_meta })
}

// ── 指令变换 ──────────────────────────────────────────────────────────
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

pub(crate) fn process_dex(raw: &[u8], opts: &Opts) -> Result<(Vec<u8>, Stats), String> {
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
    if data_off > raw.len() { return Err(format!("data_off 越界: {data_off}/{}", raw.len())); }
    if map_off >= raw.len() { return Err(format!("map_off 越界: {map_off}/{}", raw.len())); }
    let map_count = ru32(raw, map_off) as usize;
    if (map_off as u64) + 4 + (map_count as u64) * 12 > raw.len() as u64 {
        return Err(format!("map_list 越界: off={map_off} count={map_count}"));
    }
    let mut map: Vec<MapEntry> = Vec::with_capacity(map_count);
    for i in 0..map_count {
        let o = map_off + 4 + i * 12;
        let typ = ru16(raw, o);
        let count = ru32(raw, o + 4);
        let off = ru32(raw, o + 8);
        if off as usize > raw.len() || count as usize > raw.len() {
            return Err(format!("map[{i}] 越界: type=0x{typ:04x} count={count} off={off}"));
        }
        map.push(MapEntry { typ, count, off });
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

    for me in data_map.iter() {
        let typ = me.typ;
        if typ == T_DEBUG_INFO { continue; } // 统一剥 debug_info
        let align = section_align(typ);
        let pad = (align - out.len() % align) % align;
        if pad > 0 { out.resize(out.len() + pad, 0u8); }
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

