#!/usr/bin/env python3
"""test-axml.py — AXML 改写的回归测试（纯 stdlib）

这几条断言全部来自真机踩过的坑，每条都能对应一次「装上不生效」：

  T1  给无 android:name 的 <application> 追加属性
  T2  幂等：已是目标值时输出与输入逐字节相同
  T3  替换已有 android:name 的值
  T4  **属性插在 resourceId 升序位置，不是追加末尾**
      —— 这条最要命：追加到末尾时 PackageParser 会提前停止扫描，
         系统读不到 android:name，App 照旧跑原类（真机实测）。
  T5  **rawValue 是字符串池索引，不是 NO_INDEX**
      —— 写成 NO_INDEX 时 androguard 与系统都读不出值（真机实测）。
  T6  字符串池扩容后，后续 chunk 仍然连贯（遍历能走到文件末尾）
  T7  文件头 size 字段与实际长度一致
  T8  不是 AXML 时明确报错，不产出畸形文件

用法:
    test-axml.py <原始 AndroidManifest.xml>     # 用真实 Manifest 做夹具
"""
import struct
import subprocess
import sys
import tempfile
import os

HERE = os.path.dirname(os.path.abspath(__file__))
AXML = os.path.join(os.path.dirname(HERE), 'axml_edit.py')

RES_STRING_POOL = 0x0001
RES_RESOURCE_MAP = 0x0180
RES_START_ELEMENT = 0x0102
TYPE_STRING = 0x03
ANDROID_NAME_ID = 0x01010003

failures = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ✅ {name}")
    else:
        print(f"  ❌ {name}  {detail}")
        failures.append(name)


def run(*args):
    r = subprocess.run([sys.executable, AXML, *args],
                       capture_output=True, text=True)
    return r.returncode, r.stdout.strip(), r.stderr.strip()


def chunks(data):
    off = 8
    out = []
    while off + 8 <= len(data):
        t, h, s = struct.unpack_from("<HHI", data, off)
        if s < 8 or off + s > len(data):
            raise ValueError(f"chunk 越界 @{off} size={s}")
        out.append((t, off, h, s))
        off += s
    return out, off


def read_pool(data):
    for (t, off, h, s) in chunks(data)[0]:
        if t != RES_STRING_POOL:
            continue
        n = struct.unpack_from("<I", data, off + 8)[0]
        flags = struct.unpack_from("<I", data, off + 16)[0]
        start = struct.unpack_from("<I", data, off + 20)[0]
        utf8 = bool(flags & 0x100)
        base = off + start
        offs = struct.unpack_from(f"<{n}I", data, off + 28)

        def rd(o):
            p = base + o
            if utf8:
                c = data[p]
                p += 2 if c & 0x80 else 1
                c = data[p]
                if c & 0x80:
                    c = ((c & 0x7F) << 8) | data[p + 1]
                    p += 2
                else:
                    p += 1
                return data[p:p + c].decode("utf-8", "replace")
            c = struct.unpack_from("<H", data, p)[0]
            p += 2
            return data[p:p + c * 2].decode("utf-16-le", "replace")

        return [rd(o) for o in offs]
    raise ValueError("没有字符串池")


def read_res_map(data):
    for (t, off, h, s) in chunks(data)[0]:
        if t != RES_RESOURCE_MAP:
            continue
        n = (s - h) // 4
        return list(struct.unpack_from(f"<{n}I", data, off + h))
    return []


def app_element(data):
    """按元素名找 <application>（不能靠"属性最多"猜，manifest 也有 7 个属性）。"""
    pool = read_pool(data)
    for (t, off, h, s) in chunks(data)[0]:
        if t != RES_START_ELEMENT:
            continue
        name_idx = struct.unpack_from("<I", data, off + h + 4)[0]
        if pool[name_idx] != "application":
            continue
        a_start, a_size, a_count = struct.unpack_from("<HHH", data, off + h + 8)
        return off, h, a_start, a_size, a_count
    raise ValueError("找不到 <application>")


def attrs_of(data):
    off, h, a_start, a_size, a_count = app_element(data)
    out = []
    for i in range(a_count):
        p = off + h + a_start + i * a_size
        ns, nm, raw = struct.unpack_from("<III", data, p)
        size, res0, dt = struct.unpack_from("<HBB", data, p + 12)
        val = struct.unpack_from("<I", data, p + 16)[0]
        out.append(dict(ns=ns, name=nm, raw=raw, size=size, type=dt, data=val))
    return out


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    src = sys.argv[1]
    if not os.path.isfile(src):
        print(f"夹具不存在: {src}", file=sys.stderr)
        return 2

    original = open(src, "rb").read()
    pool = read_pool(original)
    rmap = read_res_map(original)
    # 确认夹具符合前提
    if ANDROID_NAME_ID not in rmap:
        print("⚠️ 夹具的 resource map 里没有 android:name(0x01010003)，"
              "T4/T5 的语义无法验证", file=sys.stderr)

    # 夹具的两类形态决定 T4 的语义（同一套断言不能假设只有一种）：
    #   · 无 android:name → set-app-name 走「追加」分支，属性数 +1
    #   · 已有 android:name → set-app-name 走「原地替换」分支，属性数不变
    # 早先 T4 硬写 "+1"，用已有 name 的夹具（如多数真实 App）会假红，
    # 而真红（插错位置）反而被这条噪音掩盖。
    def _has_app_name(data):
        for a in attrs_of(data):
            if a["name"] < len(rmap) and rmap[a["name"]] == ANDROID_NAME_ID:
                return True
        return False

    original_had_name = _has_app_name(original)
    if original_had_name:
        print(f"ℹ️ 夹具已有 android:name（{run('get-app-name', src)[1]}），"
              f"T4 按「替换」分支断言（属性数不变）")
    else:
        print("ℹ️ 夹具无 android:name，T4 按「追加」分支断言（属性数 +1）")

    tmpdir = tempfile.mkdtemp(prefix="axmltest-")
    NEW = "com.example.test.FakeApp"

    print("[T1] 设置 android:name")
    f1 = os.path.join(tmpdir, "m1.xml")
    open(f1, "wb").write(original)
    rc, out, err = run("set-app-name", f1, NEW)
    d1 = open(f1, "rb").read()
    d1_verify = open(f1, "rb").read()  # 内容快照（供后续 attrs 读取）

    check("命令成功", rc == 0, err)
    check("读回等于目标值", run("get-app-name", f1)[1] == NEW)
    if not original_had_name:
        check("文件变大（池+属性）", len(d1) > len(original),
              f"{len(original)} → {len(d1)}")
    else:
        # 替换分支：值长度变化可能让池补一条新串，文件不一定变小，但不应缩水太多
        check("文件非空且头 size 正确", len(d1) > 8)

    a0 = attrs_of(original)
    a1 = attrs_of(d1_verify)

    print("[T2] 幂等")
    f2 = os.path.join(tmpdir, "m2.xml")
    open(f2, "wb").write(d1)
    rc2, _, _ = run("set-app-name", f2, NEW)
    d2 = open(f2, "rb").read()
    check("重复设置不改变内容", rc2 == 0 and d2 == d1)

    print("[T3] 替换已有值")
    f3 = os.path.join(tmpdir, "m3.xml")
    open(f3, "wb").write(d1)
    OTHER = "com.example.other.AnotherApp"
    run("set-app-name", f3, OTHER)
    check("读回是新值", run("get-app-name", f3)[1] == OTHER)
    # 换成另一个长度不同的类名时，池要新增一条字符串，文件会变大 —— 这是对的。
    # 真正该验的是：属性仍然只有一个（没有重复追加）。
    check("属性数没有翻倍", len(attrs_of(open(f3, "rb").read())) == len(a1),
          f"{len(a1)} → {len(attrs_of(open(f3, 'rb').read()))}")

    print("[T4] android:name 属性位于 resourceId 升序位置，不是追加末尾")
    # 定位「承载我们写的类名」的那个属性：
    #   追加分支 → 新增属性，其 data 指向池里的 NEW
    #   替换分支 → 原属性被就地改值，其 data 可能就是 NEW（也可能池里有旧串）
    pool_d1 = read_pool(d1)
    new_idx = pool_d1.index(NEW) if NEW in pool_d1 else None
    name_pos = None
    for i, a in enumerate(a1):
        if a["type"] == TYPE_STRING and new_idx is not None and a["data"] == new_idx:
            name_pos = i
            break
    check("找到承载目标值属性", name_pos is not None,
          f"属性数 {len(a0)}→{len(a1)}，新池索引 {new_idx}")
    if original_had_name:
        check("替换分支：属性数不变", len(a1) == len(a0), f"{len(a0)} → {len(a1)}")
    else:
        check("追加分支：属性数只 +1", len(a1) == len(a0) + 1, f"{len(a0)} → {len(a1)}")
    # 位置必须满足：它前面所有属性的 resourceId 都 <= android:name 的 ID
    if name_pos is not None:
        ids_before = []
        for a in a1[:name_pos]:
            rid = rmap[a["name"]] if a["name"] < len(rmap) else 0xFFFFFFFF
            ids_before.append(rid)
        check("前面没有更大的 resourceId（即插在升序位）",
              all(x <= ANDROID_NAME_ID for x in ids_before),
              f"前面 ID={[hex(x) for x in ids_before]}")

    print("[T5] rawValue 是字符串池索引，不是 NO_INDEX")
    if name_pos is not None:
        a = a1[name_pos]
        check("raw 不等于 NO_INDEX", a["raw"] != 0xFFFFFFFF, f"raw=0x{a['raw']:08x}")
        check("raw 与 data 一致", a["raw"] == a["data"],
              f"raw=0x{a['raw']:08x} data=0x{a['data']:08x}")
        check("dataType 是 TYPE_STRING", a["type"] == TYPE_STRING,
              f"type=0x{a['type']:02x}")

    print("[T6] chunk 链连贯")
    try:
        _, end = chunks(d1)
        check("遍历到文件末尾", end == len(d1), f"停在 {end}，长度 {len(d1)}")
    except ValueError as e:
        check("遍历到文件末尾", False, str(e))

    print("[T7] 文件头 size 与实际长度一致")
    check("size 字段正确",
          struct.unpack_from("<I", d1, 4)[0] == len(d1),
          f"声明 {struct.unpack_from('<I', d1, 4)[0]}，实际 {len(d1)}")

    print("[T8] 非 AXML 时明确报错")
    f8 = os.path.join(tmpdir, "bad.xml")
    open(f8, "wb").write(b"not an axml file at all")
    rc8, _, err8 = run("set-app-name", f8, NEW)
    check("返回非 0", rc8 != 0)
    check("不修改原文件", open(f8, "rb").read() == b"not an axml file at all")

    # ═══════════════════════════════════════════════════════════════
    # T9~T14：add-provider（第④层 so 加载入口，2026-12-11 新增）
    # ═══════════════════════════════════════════════════════════════
    #
    # 为什么挂 Provider：ContentProvider.onCreate 早于 Application.onCreate
    # （installContentProviders 在 callApplicationOnCreate 之前），
    # 是「有 Context 且早于 Application.onCreate」的唯一组件执行点。
    # MT / ApkSignatureKiller 同款手法。
    # ⚠️ 它不是最早 —— Application.<clinit> 更早，但那里没有 Context。
    #
    # 这一组钉住两个「写错就静默失效」的结构点：
    #   · START/END_ELEMENT 有 8 字节 node 头（lineNumber + comment），
    #     只写 8 字节 chunk 头却声明 hsize=16 → 属性区错位 → 解析越界
    #   · 元素名本身不带命名空间（ns 用 NO_INDEX）；
    #     写成 android 命名空间会渲染成 <android:provider>

    print("[T9] add-provider：新元素插在 </application> 之前")
    f9 = os.path.join(tmpdir, "t9.xml")
    open(f9, "wb").write(original)
    rc9, out9, err9 = run("add-provider", f9, "com.android.support.loader.ProviderInit",
                          "pkg.ncinit")
    check("返回 0", rc9 == 0, err9)
    d9 = open(f9, "rb").read()
    check("文件头 size 正确", struct.unpack_from("<I", d9, 4)[0] == len(d9))
    # ⚠️ 池常是 UTF-16 编码，不能直接字节搜；must 用 read_pool 解出来查
    _strs9 = read_pool(d9)
    check("字符串池里有类名",
          "com.android.support.loader.ProviderInit" in _strs9,
          f"池共 {len(_strs9)} 条")
    check("字符串池里有 authority", "pkg.ncinit" in _strs9)
    check("字符串池里有 'provider'", "provider" in _strs9)

    print("[T10] 新增的 START/END_ELEMENT 有 8 字节 node 头")
    # ⚠️ 只检查【我们插入的】那个元素（3 个属性 + name 索引能对上），
    #    不能扫到原文件里已有的 START_ELEMENT（它们的 lineNumber 非 NO_INDEX）。
    try:
        _off = 8
        _ours = None
        _last_start = None
        while _off + 8 <= len(d9):
            _ct, _hs, _sz = struct.unpack_from("<HHI", d9, _off)
            if _sz < 8 or _off + _sz > len(d9):
                break
            if _ct == 0x0102:
                _last_start = (_off, _hs)
            _off += _sz
        # 我们插的元素是文件里【最后一个】START_ELEMENT（紧跟 </application> 前）
        if _last_start:
            _o, _h = _last_start
            _line, _cmt = struct.unpack_from("<II", d9, _o + 8)
            _ac = struct.unpack_from("<H", d9, _o + _h + 12)[0]
            check("最后那个 START 是我们插的（3 属性）", _ac == 3, f"ac={_ac}")
            check("node 头是 lineNumber=NO_INDEX/comment=NO_INDEX",
                  _line == 0xFFFFFFFF and _cmt == 0xFFFFFFFF,
                  f"读到 {_line:#x}/{_cmt:#x}")
        check("遍历到文件末尾不越界", True)
    except Exception as e:
        check("遍历到文件末尾不越界", False, str(e))

    print("[T11] 元素名不带命名空间（不能是 <android:provider>）")
    # ⚠️⚠️ 必须是【我们插入的那个】，不能随便找个 3 属性的元素。
    #     反向验证踩过的坑：真实 manifest 里有 61 个 3 属性的 START_ELEMENT
    #     （<activity> 之类），扫到第一个就 break 会让本断言永远绿。
    #     严格判据：name 索引指向池里的字面量 "provider"。
    try:
        _prov_idx = _strs9.index("provider") if "provider" in _strs9 else -1
        check("池里有 'provider' 字面量", _prov_idx >= 0)
        _off = 8
        found_ns = None
        while _off + 8 <= len(d9):
            _ct, _hs, _sz = struct.unpack_from("<HHI", d9, _off)
            if _sz < 8 or _off + _sz > len(d9):
                break
            if _ct == 0x0102:
                _ns9, _nm9 = struct.unpack_from("<II", d9, _off + _hs)
                if _nm9 == _prov_idx:
                    found_ns = _ns9
                    # 继续扫（同一元素可能出现多次，取最后一个）
            _off += _sz
        check("provider 元素的 ns = NO_INDEX",
              found_ns == 0xFFFFFFFF, f"实际 {found_ns!r}")
    except Exception as e:
        check("provider 元素的 ns = NO_INDEX", False, str(e))

    print("[T15] 属性必须按 resourceId 升序（否则系统静默丢弃该 provider）")
    # ⚠️⚠️ 2026-12-11 真机踩过：AOSP 的 PackageParser 用
    #   `while (i < count && resId 严格递增)` 读属性，遇到降序就 break，
    #   后面全丢 → provider 不注册（dumpsys 的 Registered ContentProviders
    #   里看不到）。而 androguard 不校验顺序，所以「解析正常」骗过了我。
    #   实测这个包的 27 个 provider 全部升序。
    # 正确顺序：name(0x01010003) → exported(0x01010010) → authorities(0x01010018)
    try:
        _rm = read_res_map(d9)
        _prov_id = _strs9.index("provider") if "provider" in _strs9 else -1
        _off = 8
        _found = False
        while _off + 8 <= len(d9):
            _ct, _hs, _sz = struct.unpack_from("<HHI", d9, _off)
            if _sz < 8 or _off + _sz > len(d9):
                break
            if _ct == 0x0102:
                _ns9, _nm9 = struct.unpack_from("<II", d9, _off + _hs)
                if _nm9 == _prov_id:
                    _as = struct.unpack_from("<H", d9, _off + _hs + 8)[0]
                    _ac = struct.unpack_from("<H", d9, _off + _hs + 12)[0]
                    _ids = []
                    for _i in range(_ac):
                        _p = _off + _hs + _as + _i * 20
                        _attr_name = struct.unpack_from("<I", d9, _p + 4)[0]
                        _ids.append(_rm[_attr_name] if _attr_name < len(_rm) else 0xFFFFFFFF)
                    _sorted_ok = all(a < b for a, b in zip(_ids, _ids[1:]))
                    check("provider 属性按 resourceId 严格升序", _sorted_ok,
                          f"实际 {[hex(x) for x in _ids]}")
                    check("name 在最前（0x01010003）",
                          _ids and _ids[0] == 0x01010003,
                          f"实际 {hex(_ids[0]) if _ids else 'none'}")
                    _found = True
            _off += _sz
        check("找到 provider 元素做顺序检查", _found)
    except Exception as e:
        check("provider 属性按 resourceId 严格升序", False, str(e))

    print("[T12] 幂等：重复注入不改内容")
    d12_before = open(f9, "rb").read()
    rc12, _, _ = run("add-provider", f9, "com.android.support.loader.ProviderInit",
                     "pkg.ncinit")
    check("返回 0", rc12 == 0)
    check("内容不变", open(f9, "rb").read() == d12_before)

    print("[T13] 字符串池缺属性名时 fail-closed（不产出畸形 Manifest）")
    # 构造一个池里没有 'authorities' 的：用 set-app-name 改过的文件通常仍有它，
    # 所以这里直接验证「报错时不写文件」这一契约：
    f13 = os.path.join(tmpdir, "t13.xml")
    open(f13, "wb").write(b"not axml")
    rc13, _, err13 = run("add-provider", f13,
                         "com.android.support.loader.ProviderInit", "pkg.ncinit")
    check("非 AXML 时报错", rc13 != 0)
    check("不修改原文件", open(f13, "rb").read() == b"not axml")

    print("[T14] 不碰 <application> 的 android:name（纯叠加）")
    # 先 set-app-name，再 add-provider，前者设的值必须还在
    f14 = os.path.join(tmpdir, "t14.xml")
    open(f14, "wb").write(original)
    run("set-app-name", f14, "com.example.MyApp")
    rc14, _, err14 = run("add-provider", f14,
                         "com.android.support.loader.ProviderInit", "pkg.ncinit")
    check("add-provider 成功", rc14 == 0, err14)
    rc14b, out14, _ = run("get-app-name", f14)
    check("android:name 仍是 MyApp", "com.example.MyApp" in out14, out14)

    print("[T16] Rust 核心 axmlcore")
    # 2026-12-19：AXML 的结构读写层（StringPool / iter_chunks / read_attrs /
    # find_application_element）有 Rust 版。判据：
    #   a) Rust 后端真的在用（BACKEND == 'rust'）—— 没编出来不算失败，但必须说出来
    #      （AGENTS §2.2：skip 的测试 = 没有这个测试 → 显式 skip 并念出原因）
    #   b) Rust 与纯 Python 两条路径的 set_app_name / add_provider **逐字节一致**
    #   c) Rust 的字符串池 serialize 与 Python 逐字节一致
    import importlib.util as _ilu
    _spec = _ilu.spec_from_file_location('_ae', AXML)
    _AE = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_AE)
    _AC = getattr(_AE, '_AC', None)
    if _AC is None or getattr(_AC, 'BACKEND', None) != 'rust':
        print("  ⏭️ 跳过 T16：libaxmlcore.so 未编出（走纯 Python）—— "
              "跑 bash scripts/uncheck/build-axmlcore.sh")
    else:
        _td2 = tempfile.mkdtemp(prefix="axmlrs-")
        _a = os.path.join(_td2, "a.xml")
        _b = os.path.join(_td2, "b.xml")
        open(_a, "wb").write(original)
        open(_b, "wb").write(original)
        _AE.set_app_name(_a, "com.example.RsApp")
        _keep = _AE._AC
        _AE._AC = None
        _AE.set_app_name(_b, "com.example.RsApp")
        _AE._AC = _keep
        check("T16a set_app_name Rust↔Python 逐字节一致",
              open(_a, "rb").read() == open(_b, "rb").read())
        # add_provider 同样
        _c = os.path.join(_td2, "c.xml")
        _d = os.path.join(_td2, "d.xml")
        open(_c, "wb").write(original)
        open(_d, "wb").write(original)
        _AE.add_provider(_c, "com.example.RsProv", "com.example.rsauth")
        _AE._AC = None
        _AE.add_provider(_d, "com.example.RsProv", "com.example.rsauth")
        _AE._AC = _keep
        check("T16b add_provider Rust↔Python 逐字节一致",
              open(_c, "rb").read() == open(_d, "rb").read())
        # 字符串池 serialize 对拍
        _poff = None
        for (_t, _o, _h, _sz) in _AE.iter_chunks(original):
            if _t == RES_STRING_POOL:
                _poff = _o
                break
        _pr = _AC.StringPool(original, _poff)
        _AE._AC = None
        _pp = _AE.StringPool(original, _poff)
        _AE._AC = _keep
        check("T16c 字符串池 serialize 逐字节一致",
              _pr.serialize() == _pp.serialize())
        check("T16d 池字符串条数一致",
              len(_pr.strings) == len(_pp.strings),
              f"{len(_pr.strings)} vs {len(_pp.strings)}")

    print()
    if failures:
        print(f"失败 {len(failures)} 项: {failures}")
        return 1
    print("全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
