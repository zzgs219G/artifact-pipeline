#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""inject-needed.py — 给已编译好的 .so 追加一条 DT_NEEDED（ELF32 / ELF64 通用）

═══════════════════════════════════════════════════════════════════════
为什么不用 patchelf
═══════════════════════════════════════════════════════════════════════
patchelf --add-needed 会把 .dynstr 原地扩容，于是它把后面所有段整体重排、
重新对齐。实测（样本包 6 个 so）：

    libandroidx.graphics.path.so    9,952 → 68,009   +583%
    libxcrash.so                   75,848 → 134,417  +77%
    libxcrash_dumper.so           109,952 → 134,057  +21%

对 10 KB 的小 so 涨 583% 不可接受；更麻烦的是段重排会破坏
extractNativeLibs=false 时的 4 KB 页映射前提。

═══════════════════════════════════════════════════════════════════════
本脚本的做法：只往文件尾追加，原有段一个字节不动
═══════════════════════════════════════════════════════════════════════

  ① 新的 .dynstr = 原内容 + "libnc.so\\0"，追加到文件尾
     → 原内容的字节偏移全部不变，所以 DT_SONAME / DT_RUNPATH /
       DT_VERNEED 里的所有字符串索引继续有效
  ② 新的 .dynamic = 原条目（DT_STRTAB/DT_STRSZ 指向新 .dynstr）
                 + DT_NEEDED(libnc.so) + DT_NULL，追加到文件尾
  ③ 改 PT_DYNAMIC 指向新 .dynamic（linker 读 PT_DYNAMIC，不读段表）
  ④ 扩最后一个 PT_LOAD 覆盖新增区间（保持 p_vaddr-p_offset 不变 → 页对齐成立）
  ⑤ 改 .dynstr / .dynamic 两个段头（只影响 readelf 显示，不影响加载）

实测 .text / .rodata / .dynsym 位置零变化，体积只涨 ~1.5 KB。

═══════════════════════════════════════════════════════════════════════
⚠️ 前提
═══════════════════════════════════════════════════════════════════════
  · 文件尾没有别的东西依赖"文件结束"语义
  · 段头表（section header table）在文件尾也安全：它不被 PT_LOAD 覆盖，
    扩 PT_LOAD 时一并纳入映射，运行期不用它，无害
  · 幂等：已含目标 DT_NEEDED 时直接退出 0（不重复追加）

用法：
    inject-needed.py <so> <needed-name> [更多 so...]
    inject-needed.py --check <so>        只打印当前 NEEDED
"""
import struct
import sys


class Elf:
    """最小 ELF 解析器：只取注入需要的那几个字段。"""

    def __init__(self, data: bytes):
        if data[:4] != b'\x7fELF':
            raise ValueError('不是 ELF')
        self.d = bytearray(data)
        self.is64 = data[4] == 2
        if data[5] != 1:
            raise ValueError('只支持小端 ELF')
        if self.is64:
            (self.phoff, self.shoff) = struct.unpack_from('<QQ', data, 0x20)
            (self.phentsize, self.phnum, self.shentsize,
             self.shnum, self.shstrndx) = struct.unpack_from('<HHHHH', data, 0x36)
        else:
            (self.phoff,) = struct.unpack_from('<I', data, 0x1c)
            (self.shoff,) = struct.unpack_from('<I', data, 0x20)
            (self.phentsize, self.phnum, self.shentsize,
             self.shnum, self.shstrndx) = struct.unpack_from('<HHHHH', data, 0x2a)
        self._read_sections()

    # ── 段头表 ────────────────────────────────────────────────────
    def _read_sections(self):
        d = self.d
        o = self.shoff + self.shstrndx * self.shentsize
        if self.is64:
            shstr_off = struct.unpack_from('<Q', d, o + 0x18)[0]
        else:
            shstr_off = struct.unpack_from('<I', d, o + 0x10)[0]
        self.sec = {}
        for i in range(self.shnum):
            o = self.shoff + i * self.shentsize
            if self.is64:
                nmoff = struct.unpack_from('<I', d, o + 0x00)[0]
                addr = struct.unpack_from('<Q', d, o + 0x10)[0]
                off = struct.unpack_from('<Q', d, o + 0x18)[0]
                size = struct.unpack_from('<Q', d, o + 0x20)[0]
            else:
                nmoff = struct.unpack_from('<I', d, o + 0x00)[0]
                addr = struct.unpack_from('<I', d, o + 0x0c)[0]
                off = struct.unpack_from('<I', d, o + 0x10)[0]
                size = struct.unpack_from('<I', d, o + 0x14)[0]
            end = d.find(b'\0', shstr_off + nmoff)
            nm = d[shstr_off + nmoff:end].decode('ascii', 'replace')
            self.sec[nm] = dict(hdr=o, addr=addr, off=off, size=size)

    # ── 程序头表 ──────────────────────────────────────────────────
    def segments(self):
        out = []
        for i in range(self.phnum):
            o = self.phoff + i * self.phentsize
            if self.is64:
                p_type = struct.unpack_from('<I', self.d, o + 0x00)[0]
                p_off = struct.unpack_from('<Q', self.d, o + 0x08)[0]
                p_va = struct.unpack_from('<Q', self.d, o + 0x10)[0]
                p_fsz = struct.unpack_from('<Q', self.d, o + 0x20)[0]
                p_msz = struct.unpack_from('<Q', self.d, o + 0x28)[0]
            else:
                p_type = struct.unpack_from('<I', self.d, o + 0x00)[0]
                p_off = struct.unpack_from('<I', self.d, o + 0x04)[0]
                p_va = struct.unpack_from('<I', self.d, o + 0x08)[0]
                p_fsz = struct.unpack_from('<I', self.d, o + 0x10)[0]
                p_msz = struct.unpack_from('<I', self.d, o + 0x14)[0]
            out.append(dict(i=i, hdr=o, type=p_type, off=p_off, va=p_va,
                            fsz=p_fsz, msz=p_msz))
        return out

    # ── .dynamic 条目 ─────────────────────────────────────────────
    def dyn_entries(self):
        sec = self.sec['.dynamic']
        esz = 16 if self.is64 else 8
        out = []
        for i in range(sec['size'] // esz):
            o = sec['off'] + i * esz
            if self.is64:
                t, v = struct.unpack_from('<qQ', self.d, o)
            else:
                t, v = struct.unpack_from('<iI', self.d, o)
            out.append((t, v))
        return out

    def dynstr(self):
        sec = self.sec['.dynstr']
        return bytes(self.d[sec['off']:sec['off'] + sec['size']])

    def needed(self):
        ds = self.dynstr()
        names = []
        for t, v in self.dyn_entries():
            if t == 1:                                   # DT_NEEDED
                e = ds.find(b'\0', v)
                names.append(ds[v:e].decode('ascii', 'replace'))
        return names


def inject(data: bytes, name: str) -> bytes:
    e = Elf(data)
    for n in ('dynstr', 'dynamic'):
        if '.' + n not in e.sec:
            raise ValueError(f'缺少 .{n} 段')
    if name in e.needed():
        raise ValueError(f'已含 DT_NEEDED {name}（幂等，不重复加）')

    ds = e.sec['.dynstr']
    dy = e.sec['.dynamic']
    esz = 16 if e.is64 else 8

    # ① 新 .dynstr
    old = e.dynstr()
    add_off = len(old)
    new_str = old + name.encode('ascii') + b'\0'

    # 找最后一个 PT_LOAD —— 新数据挂在它后面
    loads = [s for s in e.segments() if s['type'] == 1]
    if not loads:
        raise ValueError('没有 PT_LOAD')
    last = max(loads, key=lambda s: s['off'] + s['fsz'])
    bias = last['va'] - last['off']          # 新数据用同一 bias → 页对齐自动成立
    dyn = next((s for s in e.segments() if s['type'] == 2), None)
    if dyn is None:
        raise ValueError('没有 PT_DYNAMIC')

    d = e.d
    new_str_off = (len(d) + 7) & ~7
    d.extend(b'\0' * (new_str_off - len(d)))
    d.extend(new_str)

    # ② 新 .dynamic：去掉结尾 DT_NULL，改写 STRTAB/STRSZ，补 DT_NEEDED + DT_NULL
    ents = [x for x in e.dyn_entries() if x[0] != 0]
    if not any(t == 5 for t, _ in ents):
        raise ValueError('没有 DT_STRTAB')
    fixed = []
    for t, v in ents:
        if t == 5:                                   # DT_STRTAB
            v = new_str_off + bias
        elif t == 10:                                # DT_STRSZ
            v = len(new_str)
        fixed.append((t, v))
    fixed.append((1, add_off))                       # DT_NEEDED
    fixed.append((0, 0))                             # DT_NULL

    new_dy_off = (len(d) + 15) & ~15
    d.extend(b'\0' * (new_dy_off - len(d)))
    for t, v in fixed:
        d.extend(struct.pack('<qQ' if e.is64 else '<iI', t, v))
    new_dy_va = new_dy_off + bias
    new_dy_sz = len(fixed) * esz

    # ③ PT_DYNAMIC 指向新表
    fmt = '<Q' if e.is64 else '<I'
    if e.is64:
        struct.pack_into('<Q', d, dyn['hdr'] + 0x08, new_dy_off)
        struct.pack_into('<Q', d, dyn['hdr'] + 0x10, new_dy_va)
        struct.pack_into('<Q', d, dyn['hdr'] + 0x20, new_dy_sz)
        struct.pack_into('<Q', d, dyn['hdr'] + 0x28, new_dy_sz)
    else:
        struct.pack_into('<I', d, dyn['hdr'] + 0x04, new_dy_off)
        struct.pack_into('<I', d, dyn['hdr'] + 0x08, new_dy_va)
        struct.pack_into('<I', d, dyn['hdr'] + 0x10, new_dy_sz)
        struct.pack_into('<I', d, dyn['hdr'] + 0x14, new_dy_sz)

    # ④ 扩最后一个 PT_LOAD 覆盖到文件尾
    end = len(d)
    new_fsz = end - last['off']
    new_msz = max(last['msz'], new_fsz)
    if e.is64:
        struct.pack_into('<Q', d, last['hdr'] + 0x20, new_fsz)
        struct.pack_into('<Q', d, last['hdr'] + 0x28, new_msz)
    else:
        struct.pack_into('<I', d, last['hdr'] + 0x10, new_fsz)
        struct.pack_into('<I', d, last['hdr'] + 0x14, new_msz)

    # ⑤ 段头指向新位置（readelf 用；运行期不读段表）
    if e.is64:
        struct.pack_into('<Q', d, ds['hdr'] + 0x10, new_str_off + bias)
        struct.pack_into('<Q', d, ds['hdr'] + 0x18, new_str_off)
        struct.pack_into('<Q', d, ds['hdr'] + 0x20, len(new_str))
        struct.pack_into('<Q', d, dy['hdr'] + 0x10, new_dy_va)
        struct.pack_into('<Q', d, dy['hdr'] + 0x18, new_dy_off)
        struct.pack_into('<Q', d, dy['hdr'] + 0x20, new_dy_sz)
    else:
        struct.pack_into('<I', d, ds['hdr'] + 0x0c, new_str_off + bias)
        struct.pack_into('<I', d, ds['hdr'] + 0x10, new_str_off)
        struct.pack_into('<I', d, ds['hdr'] + 0x14, len(new_str))
        struct.pack_into('<I', d, dy['hdr'] + 0x0c, new_dy_va)
        struct.pack_into('<I', d, dy['hdr'] + 0x10, new_dy_off)
        struct.pack_into('<I', d, dy['hdr'] + 0x14, new_dy_sz)

    return bytes(d)


def main() -> int:
    argv = sys.argv[1:]
    if not argv:
        print(__doc__, file=sys.stderr)
        return 1
    if argv[0] == '--check':
        for p in argv[1:]:
            e = Elf(open(p, 'rb').read())
            print(f'  {p}: {e.needed()}')
        return 0
    if len(argv) < 2:
        print('用法: inject-needed.py <so> <needed> [更多 so...]', file=sys.stderr)
        return 1
    name = argv[0]
    rc = 0
    for p in argv[1:]:
        raw = open(p, 'rb').read()
        try:
            out = inject(raw, name)
        except ValueError as exc:
            print(f'  ⏭️  {p}: {exc}', file=sys.stderr)
            continue
        open(p, 'wb').write(out)
        print(f'  ✅ {p}: {len(raw)} → {len(out)} B (+{len(out)-len(raw)})  '
              f'DT_NEEDED {name}')
    return rc


if __name__ == '__main__':
    sys.exit(main())
