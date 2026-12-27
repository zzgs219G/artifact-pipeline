//! C0/D/F/E/C+ 指令变换（只操作 code_item 的指令流，不碰 dex 池/段）。

use crate::dex::{CodeParsed, DexCtx, MethodMeta};
use crate::insn::*;
use crate::opcode_table::Fmt;

#[derive(Default, Clone, Copy, Debug)]
pub struct Stats {
    pub classes: u64,
    pub methods: u64,
    pub c0: u64,
    pub d: u64,
    pub f: u64,
    pub e: u64,
    pub c: u64,
    pub errors: u64,
}

#[derive(Clone)]
pub struct Opts {
    pub seed: u64,
    pub max_cond_flip: i32,
    pub enable_f: bool,
    pub enable_d: bool,
    pub enable_c0: bool,
    pub enable_e: bool,
}

pub(crate) struct TransformOut {
    pub(crate) words: Vec<u16>,
    pub(crate) regs: u16,
    pub(crate) f: u64,
    pub(crate) d: u64,
    pub(crate) e: u64,
    pub(crate) c: u64,
    pub(crate) c0: u64,
}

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

/// 普通 35c invoke（排除 invoke-polymorphic/custom 等特殊布局）能否按 method proto 分析参数。
fn is_plain_35c_invoke(fmt: Fmt, op: u8) -> bool {
    fmt == Fmt::Format35c && !(0xfa..=0xfd).contains(&op)
}

/// 锁定 invoke 寄存器表里 wide 参数占用的两个连续寄存器。
///
/// 非 invoke-static 时寄存器表第 0 位是 receiver，参数从 pos=1 开始；
/// wide 参数在 35c 列表里占两个连续位置（低/高半），两半都必须锁定。
/// 拿不到参数表（filled-new-array / 35mi/ms/45cc）时保守全锁实际用到的寄存器。
fn lock_invoke_registers(
    op: u8,
    fmt: Fmt,
    cnt: usize,
    regs5: [usize; 5],
    wide_params: Option<&[bool]>,
    locked: &mut [bool],
) {
    let lock_reg = |r: usize, locked: &mut [bool]| {
        if r < locked.len() { locked[r] = true; }
    };
    if is_plain_35c_invoke(fmt, op) {
        if let Some(wp) = wide_params {
            let mut pos = if op == 0x71 { 0usize } else { 1usize };
            for &wide in wp {
                if wide {
                    if pos < cnt && pos < 5 {
                        let r0 = regs5[pos];
                        lock_reg(r0, locked);
                        lock_reg(r0 + 1, locked);
                        if pos + 1 < cnt && pos + 1 < 5 {
                            let r1 = regs5[pos + 1];
                            lock_reg(r1, locked);
                            lock_reg(r1 + 1, locked);
                        }
                    }
                    pos += 2;
                } else {
                    pos += 1;
                }
            }
            return;
        }
    }
    for &r in regs5.iter().take(cnt.min(5)) {
        lock_reg(r, locked);
    }
}

pub(crate) fn rewrite_insns(ctx: &DexCtx, meta: &MethodMeta, parsed: &CodeParsed, opts: &Opts) -> Result<TransformOut, String> {
    let mut items = parse_insns(&parsed.insns)?;
    let mut regs = parsed.regs;
    let mut eff_locals = regs as i32 - meta.slots as i32;
    let mut fcount = 0u64; let mut dcount = 0u64; let mut ecount = 0u64; let mut ccount = 0u64; let mut c0count = 0u64;

    // C0
    if opts.enable_c0 && (0..4).contains(&eff_locals) {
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
                if r < maxlim.len() && max < maxlim[r] { maxlim[r] = max; }
                r
            });
        }
        let mut ok = !cross_range;
        if ok {
            for r in old_locals..old_locals + meta.slots {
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
                    let wide_params = if is_plain_35c_invoke(it.fmt, it.op) {
                        params_invoke(ctx, it)
                    } else {
                        None
                    };
                    lock_invoke_registers(it.op, it.fmt, cnt, regs5, wide_params, &mut locked);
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
            if (0x0e..=0x11).contains(&it.op) && it.payload_kind == 0 { rets.push(i); }
        }
        for &idx in rets.iter().rev() {
            if idx >= items.len() { continue; }
            let op = items[idx].op;
            let banned = if (0x0f..=0x11).contains(&op) && items[idx].fmt == Fmt::Format11x {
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

pub(crate) fn make_code_bytes(parsed: &CodeParsed, out: &TransformOut) -> Vec<u8> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invoke_virtual_wide_locks_both_halves_with_receiver_offset() {
        // invoke-virtual {v0, v2, v3}, foo(J)V：v0=receiver, v2/v3=wide 两半
        let mut locked = vec![false; 8];
        lock_invoke_registers(0x6e, Fmt::Format35c, 3, [0, 2, 3, 0, 0], Some(&[true]), &mut locked);
        assert!(!locked[0], "receiver 可正常置换，不应被误锁");
        assert!(locked[2], "wide 低半必须锁");
        assert!(locked[3], "wide 高半必须锁");
        assert!(locked[4], "高半的伴生位保守锁住");
    }

    #[test]
    fn invoke_static_wide_starts_at_pos_zero() {
        // invoke-static {v2, v3}, foo(J)V：无 receiver，pos 从 0 开始
        let mut locked = vec![false; 8];
        lock_invoke_registers(0x71, Fmt::Format35c, 2, [2, 3, 0, 0, 0], Some(&[true]), &mut locked);
        assert!(locked[2] && locked[3] && locked[4]);
    }

    #[test]
    fn invoke_virtual_wide_then_narrow_accounts_for_two_slots() {
        // invoke-virtual {v0, v2, v3, v5}, foo(JI)V
        let mut locked = vec![false; 8];
        lock_invoke_registers(
            0x6e, Fmt::Format35c, 4, [0, 2, 3, 5, 0], Some(&[true, false]), &mut locked);
        assert!(locked[2] && locked[3] && locked[4]);
        assert!(!locked[0] && !locked[5]);
    }

    #[test]
    fn invoke_unknown_or_special_layout_locks_all_used_regs() {
        let mut locked = vec![false; 8];
        lock_invoke_registers(0x24, Fmt::Format35c, 3, [0, 2, 3, 0, 0], None, &mut locked);
        assert!(locked[0] && locked[2] && locked[3] && !locked[1]);

        let mut locked2 = vec![false; 8];
        lock_invoke_registers(0xfa, Fmt::Format45cc, 4, [0, 2, 3, 5, 0], Some(&[true]), &mut locked2);
        assert!(locked2[0] && locked2[2] && locked2[3] && locked2[5]);
    }
}
