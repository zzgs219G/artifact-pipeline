#!/usr/bin/env python3
"""test-axml-pool-extend.py — 「字符串池缺属性名」时补池 + 扩 resource map（2026-12-22）

═══════════════════════════════════════════════════════════════════════
这条测试是哪来的
═══════════════════════════════════════════════════════════════════════
云端出包 run 50964535651 的第④层（AXML 注册 ContentProvider）失败：

    ❌ 注入失败: AxmlError: 字符串池缺属性名 'authorities'
    ❌ [protect] NC_PROVIDER_LOAD=1 但注入失败（rc=1）——本组合有 so，构建终止

那个 APK（`com.yanben.App`）**自身能正常安装运行** —— 是我们的实现不够兼容。
实测它的 manifest 字符串池只有 47 条、res map（0x0180）只有 14 项，
`authorities` / `exported` / `provider` 三个字面量**都不在池里**：
它的 manifest 从没写过 <provider>（结构简单），aapt2 就不会把用不到的属性名
放进池。此前验证过的 8 个样本都复杂到自带 provider，于是「aapt 必然进池」
看起来像规律 —— 那是**样本偏差**。

修法（axml_edit.py 的 add_provider，2026-12-22）：
  缺属性名 → 追加到池尾；同时把 rid 写进 resource map 的同一下标，
  数组不够长就扩、中间空位填 0（语义 =「这条池字符串没有 resourceId」）。

═══════════════════════════════════════════════════════════════════════
为什么单独成文件（不放进 test-axml.py）
═══════════════════════════════════════════════════════════════════════
test-axml.py 要 `sys.argv[1]` 一个**真实**二进制 manifest，CI 无样本 →
整份被跳过（workflow 里明说 `⏭️ 跳过`）。若把本组断言塞进去，CI 上就
永远不跑 —— 「skip 的测试 = 没有这个测试」（AGENTS.md §3）。
本文件**自带合成夹具**，任何环境都能跑。

───────────────────────────────────────────────────────────────────────
断言（T1 前提 / T2 成功 / T3 池 / T4 rid / T5 升序 / T6 结构 / T7 幂等 /
      T8 反向：池里有同名串但 rid 冲突 → 仍 fail-closed）
───────────────────────────────────────────────────────────────────────
"""
import importlib.util
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
AXML = os.path.join(os.path.dirname(HERE), 'axml_edit.py')

RES_STRING_POOL = 0x0001
RES_RESOURCE_MAP = 0x0180
RES_START_ELEMENT = 0x0102
RES_END_ELEMENT = 0x0103
NO_INDEX = 0xFFFFFFFF
TYPE_STRING = 0x03
NS_ANDROID = 'http://schemas.android.com/apk/res/android'

PROV_CLASS = 'com.android.support.loader.ProviderInit'
PROV_AUTH = 'com.demo.app.ncinit'

failures = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ✅ {name}")
    else:
        print(f"  ❌ {name}  {detail}")
        failures.append(name)


def _enc_len(v):
    if v < 0x80:
        return bytes([v])
    return bytes([0x80 | (v >> 8), v & 0xFF])


def build_pool(strings):
    """UTF-8 字符串池。"""
    data = b''
    offs = []
    for s in strings:
        offs.append(len(data))
        b = s.encode('utf-8')
        data += _enc_len(len(s)) + _enc_len(len(b)) + b + b'\x00'
    while len(data) % 4:
        data += b'\x00'
    start = 28 + 4 * len(strings)
    size = start + len(data)
    head = struct.pack('<HHIIIIII', RES_STRING_POOL, 28, size,
                       len(strings), 0, 0x100, start, 0)
    return head + b''.join(struct.pack('<I', o) for o in offs) + data


def _node(ntype, payload):
    return (struct.pack('<HHI', ntype, 16, 16 + len(payload))
            + struct.pack('<II', 1, NO_INDEX) + payload)


def _start(idx, elem, attrs):
    p = struct.pack('<II', NO_INDEX, idx[elem])
    p += struct.pack('<HHHHHH', 20, 20, len(attrs), 0, 0, 0)
    return _node(RES_START_ELEMENT, p + b''.join(attrs))


def _end(idx, elem):
    return _node(RES_END_ELEMENT, struct.pack('<II', NO_INDEX, idx[elem]))


def _attr(idx, name, raw=None, dtype=TYPE_STRING, data=0):
    raw_i = idx[raw] if raw is not None else NO_INDEX
    return (struct.pack('<III', idx[NS_ANDROID], idx[name], raw_i)
            + struct.pack('<HBBI', 8, 0, dtype, data))


# ── 夹具：池里【只有 name 一个属性名】、res map 只有 7 项 ──────────────
STRINGS = [
    'manifest',                    # 0
    'package',                     # 1
    'com.demo.app',                # 2
    'android',                     # 3
    NS_ANDROID,                    # 4
    'application',                 # 5
    'name',                        # 6  ← 唯一进 res map 的属性名
    'com.demo.app.App',            # 7
    'activity',                    # 8
    'com.demo.app.MainActivity',   # 9
    'label',                       # 10
    'Demo',                        # 11
]
# res map：下标与池下标一一对应；只有 index 6（name）有 rid，
# 其余为 0（= 「这条字符串没有 resourceId」，aapt 自己也这么做）。
RES_MAP = [0, 0, 0, 0, 0, 0, 0x01010003]


def build_fixture():
    idx = {s: i for i, s in enumerate(STRINGS)}
    pool = build_pool(STRINGS)
    resmap = struct.pack('<HHI', RES_RESOURCE_MAP, 8, 8 + 4 * len(RES_MAP)) \
        + struct.pack(f'<{len(RES_MAP)}I', *RES_MAP)
    body = _node(0x0100, struct.pack('<II', idx['android'], idx[NS_ANDROID]))
    body += _start(idx, 'manifest', [_attr(idx, 'package', 'com.demo.app')])
    body += _start(idx, 'application', [_attr(idx, 'label', 'Demo')])
    body += _start(idx, 'activity', [_attr(idx, 'name', 'com.demo.app.MainActivity')])
    body += _end(idx, 'activity')
    body += _end(idx, 'application')
    body += _end(idx, 'manifest')
    total = 8 + len(pool) + len(resmap) + len(body)
    return struct.pack('<HHI', 0x0003, 8, total) + pool + resmap + body


def chunks(data):
    off = 8
    out = []
    while off + 8 <= len(data):
        t, h, s = struct.unpack_from('<HHI', data, off)
        if s < 8 or off + s > len(data):
            raise ValueError(f"chunk 越界 @{off} size={s}")
        out.append((t, off, h, s))
        off += s
    return out, off


def read_pool(data):
    for (t, off, h, s) in chunks(data)[0]:
        if t != RES_STRING_POOL:
            continue
        n = struct.unpack_from('<I', data, off + 8)[0]
        flags = struct.unpack_from('<I', data, off + 16)[0]
        start = struct.unpack_from('<I', data, off + 20)[0]
        base = off + start
        offs = struct.unpack_from(f'<{n}I', data, off + 28)
        out = []
        for o in offs:
            p = base + o
            if flags & 0x100:      # UTF-8：两个长度前缀
                c = data[p]
                p += 2 if c & 0x80 else 1
                c = data[p]
                if c & 0x80:
                    c = ((c & 0x7F) << 8) | data[p + 1]
                    p += 2
                else:
                    p += 1
                out.append(data[p:p + c].decode('utf-8', 'replace'))
            else:
                c = struct.unpack_from('<H', data, p)[0]
                p += 2
                out.append(data[p:p + c * 2].decode('utf-16-le', 'replace'))
        return out
    raise ValueError("没有字符串池")


def read_res_map(data):
    for (t, off, h, s) in chunks(data)[0]:
        if t == RES_RESOURCE_MAP:
            n = (s - h) // 4
            return list(struct.unpack_from(f'<{n}I', data, off + h))
    return None


def provider_attr_rids(data, pool, rmap):
    """找到 <provider>，返回 [(rid, 属性名)]。"""
    for (t, off, h, s) in chunks(data)[0]:
        if t != RES_START_ELEMENT:
            continue
        _ns, nm = struct.unpack_from('<II', data, off + h)
        if pool[nm] != 'provider':
            continue
        astr, asz, ac = struct.unpack_from('<HHH', data, off + h + 8)
        out = []
        for i in range(ac):
            p = off + h + astr + i * asz
            anm = struct.unpack_from('<I', data, p + 4)[0]
            out.append((rmap[anm] if anm < len(rmap) else 0xFFFFFFFF, pool[anm]))
        return out
    return None


def load_axml():
    spec = importlib.util.spec_from_file_location('_ae', AXML)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def main():
    AE = load_axml()
    raw = build_fixture()

    print("[T1] 前提：夹具池里确实缺 authorities/exported/provider")
    s0 = read_pool(raw)
    check("池里没有 'authorities'", 'authorities' not in s0)
    check("池里没有 'exported'", 'exported' not in s0)
    check("池里没有 'provider'", 'provider' not in s0)
    check("res map 只有 7 项（≈池长 12，短）",
          len(read_res_map(raw)) == 7 and len(s0) == 12,
          f"resmap={len(read_res_map(raw))} pool={len(s0)}")
    check("res map[6] 是 android:name",
          read_res_map(raw)[6] == 0x01010003)
    # ⚠️ 这条是「反向验证」的落点：把 add_provider 退回旧实现（缺属性名就
    #    raise），T2 立刻变红 —— 证明这组断言真的在测生产逻辑。

    print("[T2] add_provider 在「池里缺属性名」时必须成功（旧实现会 raise）")
    import tempfile
    td = tempfile.mkdtemp(prefix='axpool-')
    f = os.path.join(td, 'm.xml')
    open(f, 'wb').write(raw)
    try:
        changed, msg = AE.add_provider(f, PROV_CLASS, PROV_AUTH)
        check("没有抛 AxmlError", True)
        check("changed=True", changed is True, f"changed={changed}")
    except Exception as e:     # noqa: BLE001
        check("没有抛 AxmlError", False, f"{type(e).__name__}: {e}")
        print()
        print(f"失败 {len(failures)} 项: {failures}")
        return 1

    d = open(f, 'rb').read()

    print("[T3] 池里补齐了三个字面量 + 类名/authority")
    s1 = read_pool(d)
    for lit in ('authorities', 'exported', 'provider', PROV_CLASS, PROV_AUTH):
        check(f"池里有 {lit!r}", lit in s1, f"池 {len(s1)} 条")

    print("[T4] resource map 扩到覆盖新下标，且 rid 正确")
    rm1 = read_res_map(d)
    ai = s1.index('authorities')
    ei = s1.index('exported')
    check("res map 长度 > 新下标",
          rm1 is not None and len(rm1) > max(ai, ei),
          f"len={None if rm1 is None else len(rm1)} ai={ai} ei={ei}")
    if rm1 is None or len(rm1) <= max(ai, ei):
        print("  ⏭️ 跳过 T4 余下断言（res map 没扩到，下面的下标读不到）")
    else:
        check("authorities → 0x01010018", rm1[ai] == 0x01010018, hex(rm1[ai]))
        check("exported　　→ 0x01010010", rm1[ei] == 0x01010010, hex(rm1[ei]))
        check("原 name 的 rid 未被动过", rm1[6] == 0x01010003, hex(rm1[6]))
        check("旧条目逐项不变",
              rm1[:len(RES_MAP)] == RES_MAP,
              f"{[hex(x) for x in rm1[:len(RES_MAP)]]}")
        check("中间空位是 0（语义：无 resourceId）",
              all(x == 0 for x in rm1[len(RES_MAP):ai]),
              f"{[hex(x) for x in rm1[len(RES_MAP):ai]]}")

    print("[T5] <provider> 属性按 resourceId 严格升序（否则系统静默丢弃）")
    rid_pairs = provider_attr_rids(d, s1, rm1)
    check("找到 <provider>", rid_pairs is not None)
    if rid_pairs:
        ids = [x[0] for x in rid_pairs]
        check("严格升序", all(a < b for a, b in zip(ids, ids[1:])),
              f"{[hex(x) for x in ids]}")
        check("顺序是 name → exported → authorities",
              [x[1] for x in rid_pairs] == ['name', 'exported', 'authorities'],
              str([x[1] for x in rid_pairs]))

    print("[T6] 结构自洽（chunk 链 / 文件头 size）")
    try:
        _cs, end = chunks(d)
        check("chunk 链走到文件末尾", end == len(d), f"停在 {end}/{len(d)}")
    except ValueError as e:
        check("chunk 链走到文件末尾", False, str(e))
    check("文件头 size == 实际长度",
          struct.unpack_from('<I', d, 4)[0] == len(d))

    print("[T7] 幂等")
    try:
        ch2, _ = AE.add_provider(f, PROV_CLASS, PROV_AUTH)
        check("第二次返回 changed=False", ch2 is False)
        check("内容不变", open(f, 'rb').read() == d)
    except Exception as e:     # noqa: BLE001
        check("第二次返回 changed=False", False, f"{type(e).__name__}: {e}")

    print("[T8] 真冲突仍 fail-closed（同名串已被映射到别的 rid）")
    # 池里 'name' → 被 aapt 映射成 0x01010003（本来对）。
    # 构造冲突：把 res map[6] 改成 0x01019999（别的属性），再调 add_provider
    # → 必须报错，不能擅改已有映射。
    raw2 = bytearray(raw)
    rmoff = None
    for (t, off, h, s) in chunks(bytes(raw2))[0]:
        if t == RES_RESOURCE_MAP:
            rmoff = off
            break
    struct.pack_into('<I', raw2, rmoff + 8 + 6 * 4, 0x01019999)
    f2 = os.path.join(td, 'conflict.xml')
    open(f2, 'wb').write(bytes(raw2))
    try:
        AE.add_provider(f2, PROV_CLASS, PROV_AUTH)
        check("冲突时报错", False, "竟然成功了 —— 已有 rid 被擅改")
    except Exception as e:     # noqa: BLE001
        check("冲突时报错", 'name' in str(e) or '冲突' in str(e), str(e))
        check("冲突时不动文件", open(f2, 'rb').read() == bytes(raw2))

    print("[T9] Rust 后端与纯 Python 后端逐字节一致")
    AC = getattr(AE, '_AC', None)
    if AC is None or getattr(AC, 'BACKEND', None) != 'rust':
        print("  ⏭️ 跳过 T9：libaxmlcore.so 未编出（走纯 Python）—— "
              "跑 bash scripts/uncheck/build-axmlcore.sh")
    else:
        fa = os.path.join(td, 'ra.xml')
        fb = os.path.join(td, 'rb.xml')
        open(fa, 'wb').write(raw)
        open(fb, 'wb').write(raw)
        AE.add_provider(fa, PROV_CLASS, PROV_AUTH)
        keep = AE._AC
        AE._AC = None
        AE.add_provider(fb, PROV_CLASS, PROV_AUTH)
        AE._AC = keep
        check("Rust↔Python 逐字节一致",
              open(fa, 'rb').read() == open(fb, 'rb').read())

    print("[T10] 同构缺陷：set_app_name 在「池里缺 name」时也要登记 rid")
    # 这是同一个 bug 的第二份实现（AGENTS §0 铁律 7「改完某处 → grep 同构实现」）：
    # set_app_name 缺 'name' 时会 pool.add("name")，但从不写 resource map
    # → 系统按 rid 匹配 attribute 时认不出 → 静默丢弃 → App 照旧跑原类。
    # 用另一份夹具：池里没有 'name'（那一位换成 'zzz'）。
    strs2 = list(STRINGS)
    strs2[6] = 'zzz'
    idx2 = {s: i for i, s in enumerate(strs2)}
    pool2 = build_pool(strs2)
    res2 = struct.pack('<HHI', RES_RESOURCE_MAP, 8, 8 + 4 * 7) \
        + struct.pack('<7I', 0, 0, 0, 0, 0, 0, 0)

    def _a2(nm, raw_=None, dt=TYPE_STRING, d=0):
        return (struct.pack('<III', idx2[NS_ANDROID], idx2[nm],
                            idx2[raw_] if raw_ else NO_INDEX)
                + struct.pack('<HBBI', 8, 0, dt, d))
    b2 = _node(0x0100, struct.pack('<II', idx2['android'], idx2[NS_ANDROID]))
    b2 += _start(idx2, 'manifest', [_a2('package', 'com.demo.app')])
    b2 += _start(idx2, 'application', [_a2('label', 'Demo')])
    b2 += _end(idx2, 'application')
    b2 += _end(idx2, 'manifest')
    f3 = os.path.join(td, 'noname.xml')
    open(f3, 'wb').write(
        struct.pack('<HHI', 0x0003, 8, 8 + len(pool2) + len(res2) + len(b2))
        + pool2 + res2 + b2)
    s_fe = read_pool(open(f3, 'rb').read())
    check("夹具池里确实没有 'name'", 'name' not in s_fe)
    try:
        AE.set_app_name(f3, 'com.demo.MyApp')
        d3 = open(f3, 'rb').read()
        s3 = read_pool(d3)
        rm3 = read_res_map(d3)
        ni = s3.index('name')
        check("池里有 'name' 了", ni >= 0)
        check("res map 覆盖到该下标且 rid = 0x01010003",
              rm3 is not None and len(rm3) > ni
              and rm3[ni] == 0x01010003,
              f"len={None if rm3 is None else len(rm3)} ni={ni}")
    except Exception as e:     # noqa: BLE001
        check("池里有 'name' 了", False, f"{type(e).__name__}: {e}")

    print()
    if failures:
        print(f"失败 {len(failures)} 项: {failures}")
        return 1
    print("全部通过")
    return 0


if __name__ == '__main__':
    sys.exit(main())
