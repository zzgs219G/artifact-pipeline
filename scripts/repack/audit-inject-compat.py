#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""audit-inject-compat.py — 批量审计 inject-needed.py 对真实 so 的兼容性。

═══ 为什么需要这个工具 ═══

2026-12-11 的教训：单个包真机跑通**不代表兼容**。
`p_align` 越界 8 字节（`pack_into('<QQ', ..., 0x1000, 0x1000)`）把下一个
程序头槽的 `p_type` 覆盖成 0x1000，毁掉 `EH_FRAME`(0x6474e550) ——
而这只在「被牺牲槽的下一槽恰好是 EH_FRAME」的 so 上暴露
（第一个撞到的是 libjnidispatch.so，JNA 的 C++ FFI 库，异常展开表失效
→ dlopen 直接失败）。

所以必须有**批量**审计：拿几百个真实 so 逐字段比对程序头，
任何一个字段意外变化都要报出来。

═══ 审计项（全部基于 ELF 结构，不看日志）═══

① 原有 PT_LOAD 几何（off/va/fsz/msz）—— S6 要求零变化（BSS 零位移）
② 非牺牲槽、非 PT_DYNAMIC 的程序头：type/flags/off/va/pa/fsz/msz/align
   逐字段不变 —— 这条抓的就是 p_align 越界那类 bug
③ EH_FRAME / GNU_STACK / GNU_RELRO / PT_TLS 数量不变 —— 特殊语义段
④ 所有 LOAD：不越文件尾；off ≡ va (mod p_align)
⑤ LOAD 虚拟区间不重叠
⑥ 牺牲槽必须是 PT_NOTE 或 PT_NULL，且被改成 PT_LOAD

═══ 用法 ═══

    python3 scripts/repack/audit-inject-compat.py <原始so目录> <注入后so目录>

退出码 0 = 全部通过。
"""
import os
import struct
import sys

NAMES = {0: 'NULL', 1: 'LOAD', 2: 'DYNAMIC', 3: 'INTERP', 4: 'NOTE',
         6: 'PHDR', 7: 'TLS', 0x6474e550: 'EH_FRAME', 0x6474e551: 'STACK',
         0x6474e552: 'RELRO', 0x6474e553: 'PROPERTY',
         0x6ffffffa: 'RELACOUNT'}
# 必须原样保留的特殊段（数量与内容都不许变）
SPECIAL = (0x6474e550, 0x6474e551, 0x6474e552, 7)


def _segs(path):
    """返回 (bytes, [segment dict]) 或 (bytes, None)（非小端 ELF / 截断）。"""
    with open(path, 'rb') as fp:
        d = fp.read()
    if d[:4] != b'\x7fELF' or d[5] != 1:
        return d, None
    is64 = d[4] == 2

    def w(off, fmt='<Q'):
        return struct.unpack_from(fmt, d, off)[0]

    phoff = w(0x20 if is64 else 0x1c)
    phes = w(0x36 if is64 else 0x2a, '<H')
    phnum = w(0x38 if is64 else 0x2c, '<H')
    if phes == 0 or phoff + phnum * phes > len(d):
        return d, None
    out = []
    for i in range(phnum):
        o = phoff + i * phes
        out.append(dict(
            i=i,
            type=w(o, '<I'),
            flags=w(o + 4, '<I'),
            off=w(o + 8),
            va=w(o + 0x10),
            pa=w(o + 0x18),
            fsz=w(o + 0x20),
            msz=w(o + 0x28),
            align=w(o + 0x30),
        ))
    return d, out


def audit_one(orig_path, out_path, how=''):
    """审计单个 so。返回问题列表 [(kind, detail)]。"""
    problems = []
    do, so = _segs(orig_path)
    dn, sn = _segs(out_path)
    if so is None:
        return [('SKIP', '原始不是小端 ELF')]
    if sn is None:
        return [('ERR', '产物不是小端 ELF')]
    if do == dn:
        return []                    # 未修改（被拒绝注入）→ 不算问题

    # 策略判定：S6 新增 PT_LOAD；S5/S4 扩最后一条 LOAD
    is_s6 = len(sn) > len(so) or any(
        so[i]['type'] in (0, 4) and sn[i]['type'] == 1 for i in range(min(len(so), len(sn))))

    if len(so) > len(sn):
        problems.append(('SIZE', f'段数减少 {len(so)}→{len(sn)}'))

    # ① 原有 PT_LOAD 几何
    lo = [(s['off'], s['va'], s['fsz'], s['msz']) for s in so if s['type'] == 1]
    ln = [(s['off'], s['va'], s['fsz'], s['msz']) for s in sn if s['type'] == 1]
    if is_s6 and lo != ln[:len(lo)]:
        problems.append(('LOAD-GEO', 'S6 下原有 LOAD 几何必须零变化（BSS 零位移）'))

    # ② 程序头逐字段（非牺牲槽、非 DYNAMIC）
    sacrificed = -1
    for i in range(min(len(so), len(sn))):
        if so[i]['type'] != sn[i]['type']:
            if so[i]['type'] in (0, 4) and sn[i]['type'] == 1:
                sacrificed = i
            else:
                problems.append(
                    ('VICTIM', f"槽{i} {NAMES.get(so[i]['type'], hex(so[i]['type']))}"
                               f"→{NAMES.get(sn[i]['type'], hex(sn[i]['type']))}（非法牺牲）"))

    # ⚠️ S5/S4 策略会扩【最后一条 Load】的 p_filesz/p_memsz —— 那是设计行为
    #    （数据追加在文件尾，让 BSS 位移尽量小 / 或把数据放到 BSS 之后）。
    #    这条不放开的话，工具会把正常的 S5 产物误报成问题。
    growable = -1
    if not is_s6:
        idx = [i for i in range(min(len(so), len(sn))) if so[i]['type'] == 1]
        if idx:
            growable = idx[-1]
            # 但要确认它【只】改了 fsz/msz，其它字段没动
            g = growable
            for k in ('type', 'flags', 'off', 'va', 'pa', 'align'):
                if so[g][k] != sn[g][k]:
                    problems.append(('FIELD', f"槽{g}(LOAD).{k} 在 S5/S4 下也不该变"))

    for i in range(min(len(so), len(sn))):
        if i == sacrificed or i == growable or so[i]['type'] == 2:
            continue
        for k in ('type', 'flags', 'off', 'va', 'pa', 'fsz', 'msz', 'align'):
            if so[i][k] != sn[i][k]:
                problems.append(
                    ('FIELD', f"槽{i}({NAMES.get(so[i]['type'], '?')}).{k}: "
                              f"{so[i][k]:#x}→{sn[i][k]:#x}"))
                break

    # ③ 特殊段数量
    for t in SPECIAL:
        a = sum(1 for s in so if s['type'] == t)
        b = sum(1 for s in sn if s['type'] == t)
        if a != b:
            problems.append(('SPECIAL', f'{NAMES[t]} 数量 {a}→{b}'))

    # ④ ~ ⑥ 所有 LOAD 的合法性
    loads = [s for s in sn if s['type'] == 1]
    for L in loads:
        if L['off'] + L['fsz'] > len(dn):
            problems.append(('OOB', f"槽{L['i']} 越文件尾"))
        if L['align'] > 1 and (L['off'] - L['va']) % L['align'] != 0:
            problems.append(('ALIGN', f"槽{L['i']} off≡va (mod {L['align']}) 不成立"))
    vs = sorted(loads, key=lambda x: x['va'])
    for a, b in zip(vs, vs[1:]):
        if a['va'] + a['msz'] > b['va']:
            problems.append(('OVERLAP', f"VA 重叠 槽{a['i']} 与 槽{b['i']}"))
    return problems


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    orig_dir, out_dir = sys.argv[1], sys.argv[2]
    names = sorted(f for f in os.listdir(orig_dir) if f.endswith('.so'))
    total = modified = skipped = 0
    all_bad = []
    for n in names:
        op = os.path.join(orig_dir, n)
        np_ = os.path.join(out_dir, n)
        if not os.path.isfile(np_):
            continue
        total += 1
        probs = audit_one(op, np_)
        if not probs:
            if open(op, 'rb').read() != open(np_, 'rb').read():
                modified += 1
            else:
                skipped += 1
            continue
        if probs and probs[0][0] == 'SKIP':
            continue
        modified += 1
        for k, m in probs:
            all_bad.append((n, k, m))

    print(f'{"─" * 60}')
    print(f'审计 {total} 个 so：修改 {modified}，未改（拒绝注入）{skipped}')
    if all_bad:
        print(f'❌ 发现 {len(all_bad)} 处问题：')
        for n, k, m in all_bad[:40]:
            print(f'   [{k}] {n}: {m}')
        if len(all_bad) > 40:
            print(f'   …还有 {len(all_bad) - 40} 处')
        print(f'{"─" * 60}')
        return 1
    print('✅ 全部通过（程序头逐字段一致、特殊段完好、LOAD 结构合法）')
    print(f'{"─" * 60}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
