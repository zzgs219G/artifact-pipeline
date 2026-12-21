#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lib-dex.py — DEX 二进制读取的单一真相

═══════════════════════════════════════════════════════════════════════
为什么需要这个模块（2026-12-12）
═══════════════════════════════════════════════════════════════════════
「读 dex header 的 ID 计数」「读字符串池」这两件事，此前散在至少 3 处
各自手写：

    scripts/repack/dex-capacity.py     header 计数（method/string）
    scripts/repack/dex-rebalance.py    header 计数（method/type/field）
    scripts/pipelines/protect.sh       读字符串池（产物断言用）

它们的魔数偏移（0x38 / 0x40 / 0x50 / 0x58）都是对的，但**读字符串池**那份
有一个真实的解码 bug（见下），而且这类代码的典型失效是「读到错的偏移却
静默返回空结果」—— 不报错，只是结论错，极难发现。

═══════════════════════════════════════════════════════════════════════
⚠️ 那个 bug：ULEB128 读的是「UTF-16 字符数」，不是「字节长度」
═══════════════════════════════════════════════════════════════════════
DEX 的 string_data_item 结构是：

    string_data_item ::= utf16_size uleb128, data MUTF-8 字节序列, 0x00

`utf16_size` 是**字符个数**（UTF-16 code unit 数），而后面跟的是
**MUTF-8 编码的字节**。两者对纯 ASCII 相等，对中文/emoji 就不同：

    "本层正在加载 nc"   utf16_size=9，但 MUTF-8 字节数 = 9*3+3 = 30

旧实现把 utf16_size 当字节长度用：

    out.append(data[p:p + ln])        # ln = 字符数 → 中文被截断

后果（2026-12-12 实际踩到）：产物断言里查中文日志文案，
返回的是 `' 执行时 n'` 这种**截断残片**，于是误判「中文日志没进产物」，
跑去查了半天产物 —— 实际是解码器错。

正确做法：`utf16_size` 只用来**校验**，真正的字符串边界是后面的 0x00 终止符。

═══════════════════════════════════════════════════════════════════════
API
═══════════════════════════════════════════════════════════════════════
    is_dex(data)                    → bool（`dex\n` 魔数）
    header_counts(data)             → dict 或 None
                                        {string_ids_size, type_ids_size,
                                         proto_ids_size, field_ids_size,
                                         method_ids_size, class_defs_size}
    strings_of(data)                → [str] 全部字符串（MUTF-8 解码）
    has_string(data, s)             → bool（找到即返回，不必解全部）
    method_count(data)              → int 或 None（dex-capacity 的常用查询）

所有函数对**非 dex 输入返回 None / False**，不抛异常 —— 解包目录里常有
非 dex 残留，不该因此中断构建（这是沿用 dex-capacity.py 的既有约定）。

⚠️ 只读不写。要**改** dex 仍须手解（androguard 只能读不能写回），
   所以本模块不打算覆盖「写」的场景。

打包注意：`strings_of` 对大型 dex（30k+ 字符串）是 O(n) 次解包，
单次约 0.1~0.3 秒。产物断言里只用 `has_string` 或按需切片，别在循环里反复调。
"""
import re
import struct

# ── dex header 偏移（dex format 035~040 布局一致）─────────────────────
# 位于 header 固定的 112 字节内，全部小端 u32。
OFF_STRING_IDS_SIZE = 0x38   # 56
OFF_STRING_IDS_OFF = 0x3C    # 60  string_ids 表的文件偏移
OFF_TYPE_IDS_SIZE = 0x40     # 64
OFF_TYPE_IDS_OFF = 0x44      # 68  type_ids 表的文件偏移
OFF_PROTO_IDS_SIZE = 0x48    # 72   ⚠️ 0x44 是 type_ids_off 不是 proto_ids_size
OFF_PROTO_IDS_OFF = 0x4C     # 76
OFF_FIELD_IDS_SIZE = 0x50    # 80
OFF_METHOD_IDS_SIZE = 0x58   # 88
OFF_METHOD_IDS_OFF = 0x5C    # 92
OFF_CLASS_DEFS_SIZE = 0x60   # 96
OFF_CLASS_DEFS_OFF = 0x64    # 100 class_defs 表的文件偏移
# class_def_item 是 32 字节，class_idx 在第 0 个 u32（偏移 0）
CLASS_DEF_WIDTH = 32

HEADER_PROBE = 112           # 读这么多就够拿到全部计数

_COUNT_FIELDS = {
    'string_ids_size': OFF_STRING_IDS_SIZE,
    'type_ids_size': OFF_TYPE_IDS_SIZE,
    'proto_ids_size': OFF_PROTO_IDS_SIZE,
    'field_ids_size': OFF_FIELD_IDS_SIZE,
    'method_ids_size': OFF_METHOD_IDS_SIZE,
    'class_defs_size': OFF_CLASS_DEFS_SIZE,
}


def is_dex(data) -> bool:
    """`dex\\n` 魔数判断。空/短输入 → False。"""
    return isinstance(data, (bytes, bytearray)) and data[:4] == b'dex\n'


def header_counts(data):
    """读 header 里的全部 ID 计数。非 dex → None。

    返回 dict，键见 _COUNT_FIELDS。只读前 112 字节，不解析内容。
    """
    if not is_dex(data) or len(data) < HEADER_PROBE:
        return None
    return {k: struct.unpack_from('<I', data, off)[0]
            for k, off in _COUNT_FIELDS.items()}


def method_count(data):
    """`method_ids_size`（dex-capacity.py 的常用查询）。非 dex → None。"""
    c = header_counts(data)
    return c['method_ids_size'] if c else None


def _read_uleb128(data, pos):
    """读一个 ULEB128。返回 (value, next_pos)。

    ⚠️ 调用方注意语义：string_data_item 的这个值是 **UTF-16 字符数**，
       不是字节长度。别拿它去切 data。
    """
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 35:                     # 防御：ULEB128 最多 5 字节
            raise ValueError('ULEB128 过长（数据损坏？）')


def strings_of(data):
    """解出全部字符串。非 dex → []。

    ⚠️ 与旧实现的区别（修 bug 的关键）：
       旧：`out.append(data[p:p+ln])` —— 用 UTF-16 字符数当字节长度，
           非 ASCII 串会被截断。
       新：读 uleb 后**只用于校验**，边界以 0x00 终止符为准。

    MUTF-8 用 Python 的 utf-8 + 'replace' 近似解码：对 BMP 内的字符完全正确；
    surrogate pair（emoji 等）在 dex 里是两段独立的 3 字节序列，会解成两个
    replacement char —— 对「判断某个串在不在」无影响，故不做完整 MUTF-8 解码。
    """
    counts = header_counts(data)
    if not counts:
        return []

    n = counts['string_ids_size']
    ids_off = struct.unpack_from('<I', data, OFF_STRING_IDS_OFF)[0]

    out = []
    for i in range(n):
        # string_ids[i] 是 u32，指向该串的 string_data_item 偏移。
        # ⚠️ 必须防越界：header 里的计数可能与实际条目数不符（数据被截断/
        #    构造的夹具），越界时补空串，绝不能抛 —— 见模块头注「静默失效」。
        try:
            item_off = struct.unpack_from('<I', data, ids_off + i * 4)[0]
            _utf16_len, start = _read_uleb128(data, item_off)
        except (struct.error, IndexError, ValueError):
            out.append('')
            continue
        end = data.find(b'\x00', start)
        if end < 0:
            out.append('')
            continue
        raw = data[start:end]
        # 校验：MUTF-8 字节数 >= utf16 字符数（非 ASCII 时严格大于）。
        # 不相等**不**说明数据坏 —— 这正是旧实现误解的地方，所以只做记录性
        # 判断，不影响解码结果。
        out.append(raw.decode('utf-8', 'replace'))
    return out


def has_string(data, needle):
    """字符串池里是否有 needle（精确匹配）。找到即返回，不必解全部。

    比 `needle in strings_of(data)` 快得多：解到目标就停。
    """
    counts = header_counts(data)
    if not counts:
        return False
    n = counts['string_ids_size']
    ids_off = struct.unpack_from('<I', data, OFF_STRING_IDS_OFF)[0]
    for i in range(n):
        try:
            item_off = struct.unpack_from('<I', data, ids_off + i * 4)[0]
            _utf16_len, start = _read_uleb128(data, item_off)
        except (struct.error, IndexError, ValueError):
            continue
        end = data.find(b'\x00', start)
        if end < 0:
            continue
        if data[start:end].decode('utf-8', 'replace') == needle:
            return True
    return False


# ── 「下一个可用 dex 序号」的单一真相（2026-12-21）────────────────────
#
# 为什么放这里而不是留在 dex-capacity.py：
#   · 注入类往哪个 dex 落，有**两条**路径：smali 路径（改 smali 目录，
#     由 dex-capacity.pick_target_dir 决策）与字节层路径（`-s` 解包没有
#     smali 目录，直接写 classesN.dex 文件）。
#   · 两边都是「取现存最大序号 + 1」，规则必须只有一份 —— 否则哪天改了
#     一边另一边就漂（2026-12-21 实测：字节层把注入类硬编码写进
#     `classes2.dex`，**多 dex 包的原 classes2.dex 被整个覆盖**，
#     579 个类变 2 个）。
#   · ⚠️ 不能放在 dex-capacity.py（它是 smali 路径的模块，会 grep smali 文件
#     统计 `.method`）—— 字节层 import 它就把 smali 路径的语义拉进来了。
#     lib-dex.py 是**两条路径的公共下游**，放这里最干净。
#
# ⚠️ 语义刻意是「最大 +1」而不是「填补空缺」：
#     不捡现成的空 dex —— 用户注入的往往是"已改过的包"，那里的空 dex 可能
#     是某个壳/加固工具自己的 dex，动它可能踩到对方对 dex 体积/内容的校验。
#     只增不改是注入器的通行做法，也是唯一零风险的选择。
#     （与 dex-capacity.next_smali_dir_name 的注释同源，别各写一套说法。）

DEX_NAME_RE = re.compile(r'^classes(\d*)\.dex$')


def dex_index_of(name):
    """`classes.dex` → 1，`classes2.dex` → 2。非常规命名 → None（调用方忽略它）。

    `classes.dex` 的序号是 **1**（不是 0）—— 与 smali 侧 `smali` → 1 对齐。
    """
    m = DEX_NAME_RE.match(name)
    if not m:
        return None
    return int(m.group(1)) if m.group(1) else 1


def next_dex_index(names):
    """给定已有 dex 文件名，返回「下一个可用序号」（= 最大 + 1；无 → 2）。

    ⚠️ 无 dex 时返回 2 而不是 1：1 号是 `classes.dex`，**永远不新建它**
    （那是主 dex，注入类不能把它整个换掉）。
    """
    mx = 1
    for n in names:
        i = dex_index_of(n)
        if i is not None:
            mx = max(mx, i)
    return mx + 1


def next_dex_name(names):
    """下一可用 dex 文件名，如 `classes3.dex`。"""
    return 'classes%d.dex' % next_dex_index(names)


# ── 「类 → 在哪个 dex」的定位（2026-12-21）───────────────────────────
#
# 为什么需要：**字节层路径只改一个 dex**（`inject-dex-bytes.py` 原来只拿
# `classes.dex` 喂给 ProtectBridge）。而注入点（Application / LAUNCHER 的
# onCreate）**不一定在 classes.dex**：
#   实测 Epic_1.9.1 → MainActivity/App 都在 classes2.dex
#        云镜_3.2.6 → MainActivity 在 classes2.dex
# 结果两处 `inject-call` 全被跳过（"不存在或无方法体"），日志还打 ✅。
#
# smali 路径没这个问题：`apk-common.find_smali_file` 会遍历全部 smali 目录。
# 这里 ≡ 它的 dex 版。
#
# ⚠️ 必须看 **class_defs**（「定义该类的 dex」），**不能**用字符串池
#    —— 跨 dex 的引用也会把类名放进字符串池（protect.sh:4239 记过这个坑）。


def classes_of(data):
    """列出 dex 里**定义**的类描述符（如 `Lcom/foo/Bar;`）。非 dex → [].

    读 class_defs 表：每个 class_def_item 32 字节，第 0 个 u32 是 class_idx
    （type_ids 下标）→ 再经该 type 的 descriptor_idx 查 string_ids。
    全在 header 与几张表里，不解析内容，毫秒级。
    """
    counts = header_counts(data)
    if not counts:
        return []
    n_types = counts['type_ids_size']
    n_defs = counts['class_defs_size']
    type_off = struct.unpack_from('<I', data, OFF_TYPE_IDS_OFF)[0]
    defs_off = struct.unpack_from('<I', data, OFF_CLASS_DEFS_OFF)[0]
    str_off = struct.unpack_from('<I', data, OFF_STRING_IDS_OFF)[0]

    out = []
    for k in range(n_defs):
        try:
            class_idx = struct.unpack_from('<I', data, defs_off + k * CLASS_DEF_WIDTH)[0]
            if class_idx >= n_types:
                continue
            desc_str_idx = struct.unpack_from('<I', data, type_off + class_idx * 4)[0]
            item_off = struct.unpack_from('<I', data, str_off + desc_str_idx * 4)[0]
            _u16, start = _read_uleb128(data, item_off)
            end = data.find(b'\x00', start)
            if end < 0:
                continue
            out.append(data[start:end].decode('utf-8', 'replace'))
        except (struct.error, IndexError, ValueError):
            continue
    return out


def find_class_dex(dexes, class_desc):
    """给定 {dex 名: bytes}（或可迭代的 (名, bytes)），返回**定义**该类的 dex 名。

    找不到返回 None。判据是 class_defs（不是字符串池 —— 见上面的说明）。
    """
    for name, data in dexes.items() if isinstance(dexes, dict) else dexes:
        if class_desc in classes_of(data):
            return name
    return None


# ── class_def_item 的其它字段：superclass / 接口（2026-12-21）──────────
#
# class_def_item 布局（32 字节，全 u32）：
#   +0  class_idx        +4  access_flags    +8  superclass_idx
#   +12 interfaces_off   +16 source_file_idx +20 annotations_off
#   +24 class_data_off   +28 static_values_off
#
# 为什么放这里：`inject-dex-bytes.py` 的 `--ensure-entry` 要写
# `invoke-super {p0…}, <super>->onCreate<sig>`（目标类没有 onCreate 时
# 新建覆写）→ 得知道父类是谁。这份「读 class_def_item」的代码同样属于
# 「dex 二进制读取」，不该在调用方再手写一遍 struct 偏移（2026-12-21
# 一度在 inject-dex-bytes.py 里写过第二份）。


def _class_def_of(data, class_desc):
    """找到描述符为 class_desc 的 class_def_item 的**文件偏移**；没有 → None。"""
    counts = header_counts(data)
    if not counts:
        return None
    n_types = counts['type_ids_size']
    n_defs = counts['class_defs_size']
    type_off = struct.unpack_from('<I', data, OFF_TYPE_IDS_OFF)[0]
    defs_off = struct.unpack_from('<I', data, OFF_CLASS_DEFS_OFF)[0]
    str_off = struct.unpack_from('<I', data, OFF_STRING_IDS_OFF)[0]
    for k in range(n_defs):
        try:
            item = defs_off + k * CLASS_DEF_WIDTH
            class_idx = struct.unpack_from('<I', data, item)[0]
            if class_idx >= n_types:
                continue
            desc_str_idx = struct.unpack_from('<I', data, type_off + class_idx * 4)[0]
            item_off = struct.unpack_from('<I', data, str_off + desc_str_idx * 4)[0]
            _u16, start = _read_uleb128(data, item_off)
            end = data.find(b'\x00', start)
            if end < 0:
                continue
            if data[start:end].decode('utf-8', 'replace') == class_desc:
                return item
        except (struct.error, IndexError, ValueError):
            continue
    return None


def _type_desc_of(data, type_idx):
    """type_ids[type_idx] 的描述符（走 descriptor_idx → string_ids）。"""
    try:
        type_off = struct.unpack_from('<I', data, OFF_TYPE_IDS_OFF)[0]
        str_off = struct.unpack_from('<I', data, OFF_STRING_IDS_OFF)[0]
        ds = struct.unpack_from('<I', data, type_off + type_idx * 4)[0]
        io = struct.unpack_from('<I', data, str_off + ds * 4)[0]
        _u16, start = _read_uleb128(data, io)
        end = data.find(b'\x00', start)
        if end < 0:
            return None
        return data[start:end].decode('utf-8', 'replace')
    except (struct.error, IndexError, ValueError):
        return None


def superclass_of(data, class_desc):
    """类描述符 → 父类描述符（`L...;`）。**非 dex / 类不在 / 无父类 → None**。

    用途：`inject-dex-bytes.py` 的 `--ensure-entry` 要给「没有 onCreate」的
    入口类新建覆写（`invoke-super {p0…}, <super>->onCreate<sig>`）。
    """
    item = _class_def_of(data, class_desc)
    if item is None:
        return None
    try:
        super_idx = struct.unpack_from('<I', data, item + 8)[0]
    except struct.error:
        return None
    if super_idx == NO_INDEX:      # 0xFFFFFFFF = 没有父类（Object）
        return None
    return _type_desc_of(data, super_idx)


NO_INDEX = 0xFFFFFFFF


# ── 「本轮自建的注入 dex」标记（2026-12-22）─────────────────────────────
#
# 问题：同一条流水线里**两处注入各算一次 n+1** →
#   inject-dex-bytes.py 建 classes2.dex（4 个注入类，8060 B）
#   encrypt-strings.py --dex-mode 再建 classes3.dex（C 桩，592 B）
# 实测产物就是这么两份（run 50829180833）。
#
# smali 路径**没有**这个问题：`dex-capacity.pick_target_dir` 的决策第 1 条
# 就是「本轮已自建的注入 dex 仍有余量 → 复用它」（marker 文件 dex-capacity.json
# 记 inject_dir）。字节层两处新增点都没走它、也没写 marker。
#
# 本函数组给字节层用同一个 marker（同一份文件、同一个 key `inject_dir`），
# 只是值从「smali 目录名」变成「dex 文件名」（字节层没有 smali 目录）。
# ⚠️ 与 `dex-capacity.pick_target_dir` 的 smali 版本**互不干扰**：字节层路径
#    整条链上都没有 smali 目录（`apktool d -r -s`），两者不会同时写。
#
# ⚠️ 判据必须包含「余量够」：自建的 dex 也可能被写满（贴顶 65536）。
#    ⚠️ 只复用**本轮自己建的**（marker 记的）—— 绝不去捡别人的空 dex
#    （`dex-capacity.py:265` 说过：那可能是壳/其它工具的，动它可能踩到校验）。

INJECT_MARKER_FILE = 'dex-capacity.json'


def read_inject_marker(decompiled_dir):
    """读「本轮自建的注入 dex 文件名」；没有 → ''。"""
    import json as _json
    import os as _os
    try:
        with open(_os.path.join(decompiled_dir, INJECT_MARKER_FILE),
                  encoding='utf-8') as fp:
            return (_json.load(fp).get('inject_dir') or '').strip()
    except (OSError, ValueError):
        return ''


def write_inject_marker(decompiled_dir, dex_name):
    """记下「本轮自建的注入 dex 文件名」（下次注入据此复用，不再建 n+2）。"""
    import json as _json
    import os as _os
    with open(_os.path.join(decompiled_dir, INJECT_MARKER_FILE), 'w',
              encoding='utf-8') as fp:
        _json.dump({'version': 1, 'inject_dir': dex_name}, fp, indent=1)
        fp.write('\n')


def inject_dex_with_room(decompiled_dir, need_methods, exclude=()):
    """本轮可用的注入 dex：**先看 marker（本轮自建的）**，再看 n+1。

    返回 dex 文件名（如 `classes2.dex`）。纯决策，不建文件 —— 调用方建完
    后要调 `write_inject_marker`。

    ⚠️ `need_methods` 传「本次要加的方法数 + 余量」，判据是
       `method_ids_size + need <= 65536`（读 header，毫秒级）。
    """
    import os as _os
    own = read_inject_marker(decompiled_dir)
    if own and own not in exclude:
        p = _os.path.join(decompiled_dir, own)
        try:
            with open(p, 'rb') as fp:
                c = header_counts(fp.read(HEADER_PROBE))
            if c and c['method_ids_size'] + need_methods <= 65536:
                return own
        except OSError:
            pass
    names = [n for n in _os.listdir(decompiled_dir)
             if n.endswith('.dex') and _os.path.isfile(_os.path.join(decompiled_dir, n))]
    return next_dex_name(names)
