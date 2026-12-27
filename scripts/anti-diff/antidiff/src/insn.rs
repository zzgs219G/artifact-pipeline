use std::collections::HashMap;
use crate::opcode_table::{Fmt, OP_FMTS, OP_NAMES};

#[derive(Clone, Debug)]
pub struct SwitchTargets {
    pub switch_old: usize,
    pub word_start: usize,
    pub targets_old: Vec<usize>,
}

#[derive(Clone, Debug)]
pub struct Insn {
    pub fmt: Fmt,
    pub op: u8,
    pub words: Vec<u16>,
    pub len: usize,
    pub old_pc: Option<usize>,
    pub target_old: Option<usize>,
    pub payload_kind: u8, // 0 normal, 1 packed, 2 sparse, 3 array
    pub switch_meta: Option<SwitchTargets>,
}

impl Insn {
    pub fn new_simple(fmt: Fmt, op: u8, words: Vec<u16>, len: usize) -> Self {
        Insn { fmt, op, words, len, old_pc: None, target_old: None, payload_kind: 0, switch_meta: None }
    }
}

pub fn op_name(op: u8) -> &'static str { OP_NAMES[op as usize] }

fn s16(w: u16) -> i32 { (w as i16) as i32 }
fn s32(w0: u16, w1: u16) -> i32 { ((w0 as u32) | ((w1 as u32) << 16)) as i32 }
pub fn read_i32_at(words: &[u16], p: usize) -> i32 {
    ((words[p] as u32) | ((words[p + 1] as u32) << 16)) as i32
}
pub fn write_i32_at(words: &mut [u16], p: usize, v: i32) {
    let u = v as u32;
    words[p] = (u & 0xffff) as u16;
    words[p + 1] = ((u >> 16) & 0xffff) as u16;
}

pub fn parse_insns(insns: &[u16]) -> Result<Vec<Insn>, String> {
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < insns.len() {
        let u0 = insns[pc];
        let low = (u0 & 0xff) as u8;
        if low == 0 && (u0 == 0x0100 || u0 == 0x0200 || u0 == 0x0300) {
            let size = *insns.get(pc + 1).ok_or("payload 越界")? as usize;
            let (kind, len) = match u0 {
                0x0100 => (1u8, 4usize + size * 2),
                0x0200 => (2u8, 2usize + size * 4),
                _ => {
                    if pc + 3 >= insns.len() { return Err("array payload 越界".into()); }
                    let width = size;
                    if width == 0 { return Err("array payload width=0".into()); }
                    let count = ((insns[pc + 2] as u32) | ((insns[pc + 3] as u32) << 16)) as usize;
                    (3u8, 4usize + (width * count).div_ceil(2))
                }
            };
            if pc + len > insns.len() { return Err("payload 超长".into()); }
            let fmt = match kind { 1 => Fmt::PackedSwitchPayload, 2 => Fmt::SparseSwitchPayload, _ => Fmt::ArrayPayload };
            out.push(Insn {
                fmt, op: 0, words: insns[pc..pc + len].to_vec(), len,
                old_pc: Some(pc), target_old: None, payload_kind: kind, switch_meta: None,
            });
            pc += len;
            continue;
        }
        if low as usize >= OP_FMTS.len() || OP_FMTS[low as usize] == Fmt::Invalid {
            return Err(format!("未知 opcode 0x{low:02x} @pc {pc}"));
        }
        let fmt = OP_FMTS[low as usize];
        let len = fmt.size();
        if len == 0 || pc + len > insns.len() {
            return Err(format!("指令越界 op=0x{low:02x} @pc {pc}"));
        }
        let words = insns[pc..pc + len].to_vec();
        let mut target_old = None;
        // 分支目标（按原 pc 计算）
        match fmt {
            Fmt::Format10t => {
                let off = (((u0 >> 8) & 0xff) as u8 as i8) as i32;
                let t = pc as i64 + off as i64;
                if t < 0 { return Err("10t 目标越界".into()); }
                target_old = Some(t as usize);
            }
            Fmt::Format20t => {
                let off = s16(words[1]);
                let t = pc as i64 + off as i64;
                if t < 0 { return Err("20t 目标越界".into()); }
                target_old = Some(t as usize);
            }
            Fmt::Format30t => {
                let off = s32(words[1], words[2]);
                let t = pc as i64 + off as i64;
                if t < 0 { return Err("30t 目标越界".into()); }
                target_old = Some(t as usize);
            }
            Fmt::Format21t | Fmt::Format22t => {
                let off = s16(words[1]);
                let t = pc as i64 + off as i64;
                if t < 0 { return Err("if 目标越界".into()); }
                target_old = Some(t as usize);
            }
            Fmt::Format31t => {
                let off = s32(words[1], words[2]);
                let t = pc as i64 + off as i64;
                if t < 0 { return Err("31t 目标越界".into()); }
                target_old = Some(t as usize);
            }
            _ => {}
        }
        out.push(Insn {
            fmt, op: low, words: words.clone(), len, old_pc: Some(pc),
            target_old, payload_kind: 0, switch_meta: None,
        });
        pc += len;
    }
    // 关联 switch 指令与 payload，记录旧目标
    let mut payload_idx_by_old: HashMap<usize, usize> = HashMap::new();
    for (i, it) in out.iter().enumerate() {
        if let Some(pc) = it.old_pc { if it.payload_kind != 0 { payload_idx_by_old.insert(pc, i); } }
    }
    let mut refs: Vec<(usize, usize, u8)> = Vec::new(); // payload_old, switch_old, kind
    let mut seen_payload: HashMap<usize, usize> = HashMap::new();
    for it in out.iter() {
        if it.payload_kind != 0 { continue; }
        if let Some(t) = it.target_old {
            if it.fmt == Fmt::Format31t && (it.op == 0x2b || it.op == 0x2c) {
                if let Some(prev) = seen_payload.get(&t) {
                    return Err(format!("多个 switch 共享同一 payload @{t}（switch @{prev} 与 @{}），暂不支持", it.old_pc.unwrap_or(0)));
                }
                seen_payload.insert(t, it.old_pc.unwrap_or(0));
                refs.push((t, it.old_pc.unwrap_or(usize::MAX), it.op));
            }
        }
    }
    for (payload_old, switch_old, _sw_op) in refs {
        if let Some(&pi) = payload_idx_by_old.get(&payload_old) {
            let kind = out[pi].payload_kind;
            let size = if out[pi].words.len() > 1 { out[pi].words[1] as usize } else { 0 };
            let word_start = if kind == 1 { 4 } else { 2 + size * 2 };
            let mut targets = Vec::with_capacity(size);
            let words_snapshot = out[pi].words.clone();
            for k in 0..size {
                if word_start + 2 * k + 1 < words_snapshot.len() {
                    let rel = read_i32_at(&words_snapshot, word_start + 2 * k);
                    let t = switch_old as i64 + rel as i64;
                    if t < 0 { return Err("switch target 越界".into()); }
                    targets.push(t as usize);
                }
            }
            out[pi].switch_meta = Some(SwitchTargets { switch_old, word_start, targets_old: targets });
        } else {
            return Err(format!("31t 指向的 payload 不存在: pc={payload_old}"));
        }
    }
    Ok(out)
}

/// 寄存器字段枚举：对每个出现位置调用回调（formats 对齐 dexlib2 applyRegMap）。
/// 返回 false 表示该格式没有可改的寄存器（无寄存器 / payload）。
pub fn map_regs<F: FnMut(usize, u32) -> usize>(ins: &mut Insn, mut f: F) -> bool {
    let fmt = ins.fmt;
    let w = &mut ins.words;
    match fmt {
        Fmt::Format11n => {
            let a = ((w[0] >> 8) & 0xf) as usize;
            let na = f(a, 15) as u16;
            w[0] = (w[0] & 0xf000) | ((na & 0xf) << 8) | (w[0] & 0xff);
            true
        }
        Fmt::Format11x => {
            let a = ((w[0] >> 8) & 0xff) as usize;
            let na = f(a, 255) as u16;
            w[0] = (w[0] & 0xff) | ((na & 0xff) << 8);
            true
        }
        Fmt::Format12x => {
            let a = ((w[0] >> 8) & 0xf) as usize;
            let b = ((w[0] >> 12) & 0xf) as usize;
            let na = f(a, 15) as u16;
            let nb = f(b, 15) as u16;
            w[0] = (w[0] & 0xff) | ((na & 0xf) << 8) | ((nb & 0xf) << 12);
            true
        }
        Fmt::Format21c | Fmt::Format21ih | Fmt::Format21lh | Fmt::Format21s
        | Fmt::Format21t | Fmt::Format31i | Fmt::Format31t | Fmt::Format31c
        | Fmt::Format51l => {
            let a = ((w[0] >> 8) & 0xff) as usize;
            let na = f(a, 255) as u16;
            w[0] = (w[0] & 0xff) | ((na & 0xff) << 8);
            true
        }
        Fmt::Format22b => {
            let a = ((w[0] >> 8) & 0xff) as usize;
            let b = (w[1] & 0xff) as usize;
            let na = f(a, 255) as u16;
            let nb = f(b, 255) as u16;
            w[0] = (w[0] & 0xff) | ((na & 0xff) << 8);
            w[1] = (w[1] & 0xff00) | (nb & 0xff);
            true
        }
        Fmt::Format22t | Fmt::Format22s | Fmt::Format22c | Fmt::Format22cs => {
            let a = ((w[0] >> 8) & 0xf) as usize;
            let b = ((w[0] >> 12) & 0xf) as usize;
            let na = f(a, 15) as u16;
            let nb = f(b, 15) as u16;
            w[0] = (w[0] & 0xff) | ((na & 0xf) << 8) | ((nb & 0xf) << 12);
            true
        }
        Fmt::Format22x => {
            let a = ((w[0] >> 8) & 0xff) as usize;
            let b = w[1] as usize;
            let na = f(a, 255) as u16;
            let nb = f(b, 65535) as u16;
            w[0] = (w[0] & 0xff) | ((na & 0xff) << 8);
            w[1] = nb;
            true
        }
        Fmt::Format23x => {
            let a = ((w[0] >> 8) & 0xff) as usize;
            let b = (w[1] & 0xff) as usize;
            let c = ((w[1] >> 8) & 0xff) as usize;
            let na = f(a, 255) as u16;
            let nb = f(b, 255) as u16;
            let nc = f(c, 255) as u16;
            w[0] = (w[0] & 0xff) | ((na & 0xff) << 8);
            w[1] = (nb & 0xff) | ((nc & 0xff) << 8);
            true
        }
        Fmt::Format32x => {
            let a = w[1] as usize;
            let b = w[2] as usize;
            w[1] = (f(a, 65535) & 0xffff) as u16;
            w[2] = (f(b, 65535) & 0xffff) as u16;
            true
        }
        Fmt::Format35c | Fmt::Format35mi | Fmt::Format35ms => {
            let cnt = ((w[0] >> 12) & 0xf) as usize;
            let g = ((w[0] >> 8) & 0xf) as usize;
            let c = (w[2] & 0xf) as usize;
            let d = ((w[2] >> 4) & 0xf) as usize;
            let e = ((w[2] >> 8) & 0xf) as usize;
            let f5 = ((w[2] >> 12) & 0xf) as usize;
            let ng = if cnt > 4 { f(g, 15) as u16 } else { g as u16 };
            let nc = if cnt > 0 { f(c, 15) as u16 } else { c as u16 };
            let nd = if cnt > 1 { f(d, 15) as u16 } else { d as u16 };
            let ne = if cnt > 2 { f(e, 15) as u16 } else { e as u16 };
            let nf = if cnt > 3 { f(f5, 15) as u16 } else { f5 as u16 };
            w[0] = (w[0] & 0xf000) | ((ng & 0xf) << 8) | (w[0] & 0xff);
            w[2] = (nc & 0xf) | ((nd & 0xf) << 4) | ((ne & 0xf) << 8) | ((nf & 0xf) << 12);
            true
        }
        Fmt::Format3rc | Fmt::Format3rmi | Fmt::Format3rms => {
            let st = w[2] as usize;
            w[2] = (f(st, 65535) & 0xffff) as u16;
            true
        }
        Fmt::Format45cc => {
            let cnt = ((w[0] >> 12) & 0xf) as usize;
            let g = ((w[0] >> 8) & 0xf) as usize;
            let c = (w[2] & 0xf) as usize;
            let d = ((w[2] >> 4) & 0xf) as usize;
            let e = ((w[2] >> 8) & 0xf) as usize;
            let f5 = ((w[2] >> 12) & 0xf) as usize;
            let ng = if cnt > 4 { f(g, 15) as u16 } else { g as u16 };
            let nc = if cnt > 0 { f(c, 15) as u16 } else { c as u16 };
            let nd = if cnt > 1 { f(d, 15) as u16 } else { d as u16 };
            let ne = if cnt > 2 { f(e, 15) as u16 } else { e as u16 };
            let nf = if cnt > 3 { f(f5, 15) as u16 } else { f5 as u16 };
            w[0] = (w[0] & 0xf000) | ((ng & 0xf) << 8) | (w[0] & 0xff);
            w[2] = (nc & 0xf) | ((nd & 0xf) << 4) | ((ne & 0xf) << 8) | ((nf & 0xf) << 12);
            true
        }
        Fmt::Format4rcc => {
            let st = w[2] as usize;
            w[2] = (f(st, 65535) & 0xffff) as u16;
            true
        }
        _ => false,
    }
}

pub fn regs_35(ins: &Insn) -> (usize, [usize; 5]) {
    let w0 = ins.words[0];
    let cnt = ((w0 >> 12) & 0xf) as usize;
    let g = ((w0 >> 8) & 0xf) as usize;
    let w2 = if ins.words.len() > 2 { ins.words[2] } else { 0 };
    let c = (w2 & 0xf) as usize;
    let d = ((w2 >> 4) & 0xf) as usize;
    let e = ((w2 >> 8) & 0xf) as usize;
    let f = ((w2 >> 12) & 0xf) as usize;
    (cnt, [c, d, e, f, g])
}

pub fn range_start_count(ins: &Insn) -> Option<(usize, usize)> {
    match ins.fmt {
        Fmt::Format3rc | Fmt::Format3rmi | Fmt::Format3rms | Fmt::Format4rcc => {
            let st = ins.words[2] as usize;
            let cnt = ((ins.words[0] >> 8) & 0xff) as usize;
            Some((st, cnt))
        }
        _ => None,
    }
}


/// 先迭代升级 goto 宽度，再编码所有分支和 switch target。
pub fn finalize_branches(items: &mut Vec<Insn>) -> Result<Vec<u16>, String> {
    // 迭代布局：处理 goto 升级 + payload 前补 NOP 对齐（payload 必须 4 字节/偶数 code unit）
    for _ in 0..256 {
        let mut newpcs: Vec<usize> = Vec::with_capacity(items.len());
        let mut p = 0usize;
        for it in items.iter() {
            newpcs.push(p);
            p += it.len;
        }
        let mut old_map: HashMap<usize, usize> = HashMap::with_capacity(items.len());
        for (it, &np) in items.iter().zip(newpcs.iter()) {
            if let Some(opc) = it.old_pc { old_map.insert(opc, np); }
        }
        let mut changed = false;
        // 1) payload 对齐：奇数 code unit 前插 NOP，然后重算布局
        if let Some(i) = items.iter().enumerate().find_map(|(i, it)| {
            if it.payload_kind != 0 && newpcs[i] % 2 != 0 { Some(i) } else { None }
        }) {
            let nop = Insn::new_simple(Fmt::Format10x, 0x00, vec![0x00], 1);
            items.insert(i, nop);
            continue;
        }
        // 2) goto 宽度升级
        for (i, it) in items.iter_mut().enumerate() {
            if it.payload_kind != 0 { continue; }
            let Some(tgt_old) = it.target_old else { continue };
            let Some(&tgt_new) = old_map.get(&tgt_old) else {
                return Err(format!("分支目标 pc={tgt_old} 不存在"));
            };
            let off = tgt_new as i64 - newpcs[i] as i64;
            match it.fmt {
                Fmt::Format10t | Fmt::Format20t | Fmt::Format30t => {
                    if it.op == 0x28 || it.op == 0x29 || it.op == 0x2a {
                        let need_fmt = if (-128..=127).contains(&off) { Fmt::Format10t }
                            else if (-32768..=32767).contains(&off) { Fmt::Format20t }
                            else { Fmt::Format30t };
                        if need_fmt != it.fmt {
                            it.fmt = need_fmt;
                            let new_op = match need_fmt { Fmt::Format10t => 0x28u8, Fmt::Format20t => 0x29, _ => 0x2a };
                            it.op = new_op;
                            it.words[0] = (it.words[0] & 0xff00) | new_op as u16;
                            it.len = need_fmt.size();
                            if it.words.len() < it.len { it.words.resize(it.len, 0); }
                            changed = true;
                        }
                    }
                }
                Fmt::Format21t | Fmt::Format22t => {
                    if !(-32768..=32767).contains(&off) {
                        return Err("条件分支目标超出 16 位".into());
                    }
                }
                Fmt::Format31t => {}
                _ => {}
            }
        }
        if !changed { break; }
    }
    // 最终布局
    let mut newpcs: Vec<usize> = Vec::with_capacity(items.len());
    let mut p = 0usize;
    for it in items.iter() { newpcs.push(p); p += it.len; }
    let mut old_map: HashMap<usize, usize> = HashMap::with_capacity(items.len());
    for (it, &np) in items.iter().zip(newpcs.iter()) {
        if let Some(opc) = it.old_pc { old_map.insert(opc, np); }
    }
    // 编码分支 + switch payload
    for i in 0..items.len() {
        if items[i].payload_kind != 0 {
            if let Some(meta) = items[i].switch_meta.clone() {
                let Some(&sw_new) = old_map.get(&meta.switch_old) else {
                    return Err("switch 指令位置丢失".into());
                };
                for (k, &t_old) in meta.targets_old.iter().enumerate() {
                    let Some(&t_new) = old_map.get(&t_old) else {
                        return Err(format!("switch 目标 pc={t_old} 不存在"));
                    };
                    let rel = t_new as i64 - sw_new as i64;
                    if rel < i32::MIN as i64 || rel > i32::MAX as i64 {
                        return Err("switch target 溢出".into());
                    }
                    write_i32_at(&mut items[i].words, meta.word_start + 2 * k, rel as i32);
                }
            }
            continue;
        }
        let Some(tgt_old) = items[i].target_old else { continue };
        let Some(&tgt_new) = old_map.get(&tgt_old) else {
            return Err(format!("分支目标 pc={tgt_old} 不存在"));
        };
        let off = tgt_new as i64 - newpcs[i] as i64;
        match items[i].fmt {
            Fmt::Format10t => {
                if !(-128..=127).contains(&off) { return Err("10t 偏移溢出".into()); }
                let w = &mut items[i].words;
                w[0] = (w[0] & 0xff) | ((((off as i8) as u8) as u16) << 8);
            }
            Fmt::Format20t => {
                if !(-32768..=32767).contains(&off) { return Err("20t 偏移溢出".into()); }
                items[i].words[1] = (off as i16) as u16;
            }
            Fmt::Format30t => {
                if off < i32::MIN as i64 || off > i32::MAX as i64 { return Err("30t 偏移溢出".into()); }
                let u = off as i32 as u32;
                items[i].words[1] = (u & 0xffff) as u16;
                items[i].words[2] = ((u >> 16) & 0xffff) as u16;
            }
            Fmt::Format21t | Fmt::Format22t => {
                if !(-32768..=32767).contains(&off) { return Err("if 偏移溢出".into()); }
                items[i].words[1] = (off as i16) as u16;
            }
            Fmt::Format31t => {
                if off < i32::MIN as i64 || off > i32::MAX as i64 { return Err("31t 偏移溢出".into()); }
                let u = off as i32 as u32;
                items[i].words[1] = (u & 0xffff) as u16;
                items[i].words[2] = ((u >> 16) & 0xffff) as u16;
            }
            _ => {}
        }
    }
    let mut result = Vec::with_capacity(p);
    for it in items.iter() {
        if it.words.len() < it.len {
            return Err(format!("指令实际长度不足 op=0x{:02x} fmt={:?}", it.op, it.fmt));
        }
        result.extend_from_slice(&it.words[..it.len]);
    }
    Ok(result)
}

// ── 随机数（确定性 xorshift/splitmix 风格） ────────────────────────────
#[derive(Clone)]
pub struct Rng(pub u64);
impl Rng {
    pub fn new(seed: u64) -> Self { Rng(seed ^ 0x9e3779b97f4a7c15) }
    pub fn next_u64(&mut self) -> u64 {
        let mut z = self.0.wrapping_add(0x9e3779b97f4a7c15);
        self.0 = z;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    pub fn next_mod(&mut self, n: usize) -> usize {
        if n <= 1 { return 0; }
        (self.next_u64() % n as u64) as usize
    }
    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.next_mod(i + 1);
            v.swap(i, j);
        }
    }
}

pub fn inv_cond(op: u8) -> Option<u8> {
    Some(match op {
        0x32 => 0x33, 0x33 => 0x32,
        0x34 => 0x35, 0x35 => 0x34,
        0x36 => 0x37, 0x37 => 0x36,
        0x38 => 0x39, 0x39 => 0x38,
        0x3a => 0x3b, 0x3b => 0x3a,
        0x3c => 0x3d, 0x3d => 0x3c,
        _ => return None,
    })
}

pub fn op_name_contains_wide(op: u8) -> bool {
    let n = op_name(op);
    n.contains("WIDE") || n.contains("LONG") || n.contains("DOUBLE")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nop(old_pc: Option<usize>) -> Insn {
        let mut it = Insn::new_simple(Fmt::Format10x, 0x00, vec![0x0000], 1);
        it.old_pc = old_pc;
        it
    }

    #[test]
    fn payload_odd_offset_gets_nop_aligned() {
        // old: nop@0 + packed-switch-payload@1（人为奇数）；finalize 应插 NOP 把它推到偶数 pc=2
        let mut payload = Insn::new_simple(
            Fmt::PackedSwitchPayload, 0, vec![0x0100, 0, 0, 0], 4);
        payload.old_pc = Some(1);
        payload.payload_kind = 1;
        let mut items = vec![nop(Some(0)), payload];
        let words = finalize_branches(&mut items).expect("finalize 失败");
        assert_eq!(words.len(), 6, "应多插 1 个 NOP：words={words:04x?}");
        assert_eq!(words[0], 0x0000);
        assert_eq!(words[1], 0x0000, "插入的 NOP");
        assert_eq!(words[2], 0x0100, "payload 起点必须在偶数 code unit");
    }

    #[test]
    fn goto_10t_upgrades_to_16t_and_keeps_low_opcode() {
        let mut g = Insn::new_simple(Fmt::Format10t, 0x28, vec![0x0028, 0, 0], 1);
        g.old_pc = Some(0);
        g.target_old = Some(200);
        let mut items = vec![g];
        for i in 1..=200 { items.push(nop(Some(i))); }
        let words = finalize_branches(&mut items).expect("finalize 失败");
        assert_eq!(words[0] & 0xff, 0x29, "应升级为 goto/16 (0x29)，实际 0x{:02x}", words[0] & 0xff);
        // goto 从 1 word 升到 2 word 后，原 old_pc=200 的 NOP 实际落到 pc=201
        assert_eq!(words[1], 201, "goto/16 偏移应指向原目标的新位置");
        assert_eq!(words.len(), 202);
    }

    #[test]
    fn shared_switch_payload_is_rejected() {
        // pc0/pc3 两条 packed-switch 都指向 pc6 的同一个 payload
        let mut words = vec![0u16; 6];
        words[0] = 0x002b; words[1] = 6; words[2] = 0;
        words[3] = 0x002b; words[4] = 3; words[5] = 0; // pc3 + 3 = pc6
        words.extend_from_slice(&[0x0100, 0, 0, 0]);
        let err = parse_insns(&words).unwrap_err();
        assert!(err.contains("共享"), "应拒绝共享 switch payload，实得: {err}");
    }

    #[test]
    fn map_regs_12x_rewrites_both_nibbles() {
        let mut it = Insn::new_simple(Fmt::Format12x, 0x01, vec![0x0001 | (2 << 8) | (3 << 12)], 1);
        let touched = map_regs(&mut it, |r, _max| match r {
            2 => 5,
            3 => 7,
            _ => r,
        });
        assert!(touched);
        assert_eq!(it.words[0] & 0xff, 0x01);
        assert_eq!((it.words[0] >> 8) & 0xf, 5);
        assert_eq!((it.words[0] >> 12) & 0xf, 7);
    }
}
