#!/usr/bin/env python3
"""axml_edit.py — 二进制 AXML 改写：给 <application> 加/改 android:name

=== 为什么需要它 ===

我们的去签名校验载荷需要**最早**的执行时机。三个可选挂载点，按时间排序：

    Application.<clinit>      ← 最早（makeApplicationInner 里 loadClass 触发）
    Application.attachBaseContext
    ContentProvider.onCreate  ← installContentProviders（行 6983）
    Application.onCreate      ← callApplicationOnCreate（行 6998）
    Activity.onCreate         ← 最晚（我们目前用的，会漏掉更早的校验）

要挂到「Application」这一级，只有一条路：**改 AndroidManifest 的
android:name**，让它指向我们自己的 Application 子类。
MT / ApkSignatureKiller 就是这么做的 —— 这也是它比「注入 Activity」更稳的根本原因。

本仓库原先只有 patch-extractnativelibs.py，那只能做**等长原位替换**
（false→true，4 字节换 4 字节）。加一个属性会让 START_ELEMENT 块变长，
后续所有 chunk 的偏移都要重算 —— 那是完全不同量级的工作，所以之前没做。

这个文件补上了这个能力。

=== 实现要点（按风险从高到低）===

1. **字符串池扩容**
   新类名字符串要进池。池结构：
       [chunk header 8B][strcount 4B][stylecount 4B][flags 4B]
       [stringsStart 4B][stylesStart 4B][offsets 4B×strcount][...data...]
   追加字符串后：strcount+1、offsets 数组 +4B、stringsStart+4B
   （因为 data 区整体后移 4 字节），各字符串的 offset **不需要改**
   （它们是相对 stringsStart 的）。

2. **所有后续 chunk 后移**
   AXML 的 chunk 之间没有绝对偏移引用，只有各自的 size 字段。
   所以字符串池变长后，后面的 chunk 整体后移即可，不需要逐个修偏移。
   ⚠️ 唯一例外：如果被换的字符串**已经在池里**，就只改属性值，池不动 ——
      优先走这条路（多数 App 的 android:name 值不会重复，但空池槽常有）。

3. **START_ELEMENT 加属性**
   属性结构 20 字节：ns(4) name(4) rawValue(4) typedValue(8)
   插入到 `<application>` 的属性数组末尾，块 size +20，
   同时该 chunk 的 header size 不变（只有 body 变大）。

4. **属性名 "name" 与 resourceId**
   android:name 的属性名在池里是 "name"，其 resourceId 是 0x01010003，
   写在 typedValue.data 里。若池里没有 "name"，也要追加。

=== 安全边界 ===
· 解析失败 / 结构异常 → 直接报错退出，绝不产出畸形 Manifest（灰包）。
· 幂等：已有 android:name 且值相同则跳过。
· 只动 <application>，不碰别的元素。

用法:
    axml_edit.py set-app-name <AndroidManifest.xml> <完整类名>
    axml_edit.py get-app-name <AndroidManifest.xml>
    axml_edit.py add-provider <AndroidManifest.xml> <完整类名> <authority>
"""
import struct
import sys

# AXML 常量
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_RESOURCE_MAP_TYPE = 0x0180
TYPE_STRING = 0x03
TYPE_REFERENCE = 0x08
ATTR_TYPE_STRING = 0x03
TYPE_REFERENCE = 0x08
NO_INDEX = 0xFFFFFFFF

# android:name 的资源 ID（framework 固定值）
ATTR_ANDROID_NAME_ID = 0x01010003
# android 命名空间 URI
ANDROID_NS = "http://schemas.android.com/apk/res/android"

# ── add-provider 用到的常量（2026-12-11）──
RES_XML_END_ELEMENT_TYPE = 0x0103
TYPE_INT_DEC = 0x10
TYPE_INT_BOOLEAN = 0x12
TYPE_BOOLEAN = 0x12      # 同 TYPE_INT_BOOLEAN；_rewrite 里的短名（2026-12-22）
# provider 需要的 android:* 属性 → framework resourceId（AOSP 固定值）
PROVIDER_ATTRS = [
    ("name",        0x01010003),
    ("authorities", 0x01010018),
    ("exported",    0x01010010),
    ("initOrder",   0x0101001a),
]


class AxmlError(Exception):
    pass


# ── Rust 核心（2026-12-19）───────────────────────────────────────────
#
# 二进制 AXML 的**结构读写层**（字符串池 / chunk 遍历 / 属性数组）有 Rust 版：
# `scripts/uncheck/axmlcore/`，包装在 `scripts/uncheck/axmlcore.py`（ctypes）。
#
# 为什么：Python 的 `data[a:b]` 越界是**静默短读**；字符串池 `serialize()`
# 要重算每个字符串 offset（算错 = 「格式对但语义错」）；UTF-8 池有**两个**
# 长度前缀（字符数 + 字节数）写反池全错。
#
# ⚠️ 改写策略（set_app_name / add_provider / _rewrite / resourceId 升序插入）
#    仍在 Python —— 那是业务判断。
# ⚠️ 没有 libaxmlcore.so → `_AC.ENABLED=False` → 回落本文件原来的纯 Python
#    实现（逐字节一致）。判据是 `ENABLED` 不是 `is not None`。
_AC = None
try:
    import axmlcore as _AC  # noqa: E402  (同目录，script 执行时 sys.path[0] 就是它)
except Exception:
    try:
        import importlib.util as _ilu
        _p = __file__.rsplit('/', 1)[0] + '/axmlcore.py'
        if __import__('os').path.isfile(_p):
            _sp = _ilu.spec_from_file_location('_axmlcore', _p)
            _mm = _ilu.module_from_spec(_sp)
            _sp.loader.exec_module(_mm)
            _AC = _mm
    except Exception:
        _AC = None


# ───────────────────────── 字符串池 ─────────────────────────

class StringPool:
    """AXML 字符串池：解析 + 追加（保持 UTF-8/UTF-16 原编码）。"""

    def __init__(self, data, off):
        # 2026-12-19：有 Rust 就走 Rust 的字符串池（有界 + 逐字节一致的 encode）。
        self._rs = None
        if _AC is not None and getattr(_AC, 'ENABLED', False):
            try:
                self._rs = _AC.StringPool(data, off)
            except Exception as exc:      # 含 _AC.AxmlErr
                raise AxmlError(str(exc))
            self.off = off
            self.utf8 = self._rs.utf8
            self.strcount = self._rs.strcount
            self.stylecount = self._rs.stylecount
            self.flags = self._rs.flags
            self.strstart = self._rs.strstart
            self.stylestart = self._rs.stylestart
            self.chunk_size = self._rs.chunk_size
            self.header_size = self._rs.header_size
            self.base = self._rs.base
            # ⚠️ `strings` 必须是 Python list —— 全文件几十处 `pool.strings[i]`
            #    直接下标。所以这里从 Rust 取一份**快照**；`add()` 时两边同步。
            self.strings = list(self._rs.strings)
            self.offsets = []
            return
        self.off = off
        (_ctype, hsize, size) = struct.unpack_from("<HHI", data, off)
        (strcount, stylecount, flags) = struct.unpack_from("<III", data, off + 8)
        (strstart, stylestart) = struct.unpack_from("<II", data, off + 20)
        self.utf8 = bool(flags & 0x100)
        self.strcount = strcount
        self.stylecount = stylecount
        self.flags = flags
        self.strstart = strstart
        self.stylestart = stylestart
        self.offsets = list(struct.unpack_from(f"<{strcount}I", data, off + 28))
        self.base = off + strstart
        self.strings = []
        for o in self.offsets:
            self.strings.append(self._read_string(data, self.base + o))
        self.chunk_size = size
        self.header_size = hsize
        # style 区（多数 Manifest 为空）
        self.style_data = b""
        if stylecount and stylestart:
            self.style_data = bytes(
                data[off + stylestart: off + size])

    def _read_string(self, data, p):
        if self.utf8:
            # utf-16 length（1 或 2 字节），再 utf-8 长度
            n = data[p]
            p += 2 if (n & 0x80) else 1
            n = data[p]
            if n & 0x80:
                n = ((n & 0x7F) << 8) | data[p + 1]
                p += 2
            else:
                p += 1
            return data[p:p + n].decode("utf-8", "replace")
        else:
            n = struct.unpack_from("<H", data, p)[0]
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
                p += 2
            return data[p:p + n * 2].decode("utf-16-le", "replace")

    def _encode(self, s):
        if self.utf8:
            b = s.encode("utf-8")
            out = bytearray()
            if len(s) > 0x7F:
                out.append((len(s) & 0xFF) | 0x80)
                out.append((len(s) >> 8) & 0xFF)
            else:
                out.append(len(s))
            if len(b) > 0x7F:
                out.append((len(b) & 0xFF) | 0x80)
                out.append((len(b) >> 8) & 0xFF)
            else:
                out.append(len(b))
            out.extend(b)
            out.append(0)
            return bytes(out)
        else:
            b = s.encode("utf-16-le")
            out = bytearray()
            n = len(s)
            if n > 0x7FFF:
                out.extend(struct.pack("<H", ((n >> 16) | 0x8000) & 0xFFFF))
            else:
                out.extend(struct.pack("<H", n))
            out.extend(b)
            out.extend(b"\x00\x00")
            return bytes(out)

    def index_of(self, s):
        if self._rs is not None:
            return self._rs.index_of(s)
        for i, v in enumerate(self.strings):
            if v == s:
                return i
        return -1

    def add(self, s):
        """追加字符串，返回索引。已存在则直接返回。"""
        if self._rs is not None:
            idx = self._rs.add(s)        # Rust 侧加（已存在则返回原索引）
            if idx == len(self.strings):
                self.strings.append(s)   # 双方同步
            self.strcount = self._rs.strcount
            return idx
        idx = self.index_of(s)
        if idx >= 0:
            return idx
        self.strings.append(s)
        self.offsets.append(0)   # 占位，序列化时重算
        self.strcount = len(self.strings)
        return self.strcount - 1

    def serialize(self):
        """重新序列化整个池（body + header）。"""
        if self._rs is not None:
            return self._rs.serialize()
        # 重算每个字符串的 offset（相对 data 区起点）
        datas = []
        offsets = []
        cur = 0
        for s in self.strings:
            offsets.append(cur)
            e = self._encode(s)
            datas.append(e)
            cur += len(e)
        data_blob = b"".join(datas)
        # 对齐到 4 字节
        pad = (-len(data_blob)) % 4
        data_blob += b"\x00" * pad

        offsets_blob = b"".join(struct.pack("<I", o) for o in offsets)
        styles_blob = self.style_data
        header_size = 28
        strings_start = header_size + len(offsets_blob) + len(styles_blob)
        # stylesStart 用 0 表示无样式（多数 Manifest 如此）
        styles_start = 0 if not styles_blob else strings_start + len(data_blob)

        size = strings_start + len(data_blob)
        out = bytearray()
        out.extend(struct.pack("<HHI", RES_STRING_POOL_TYPE, header_size, size))
        out.extend(struct.pack("<III", self.strcount, self.stylecount, self.flags))
        out.extend(struct.pack("<II", strings_start, styles_start))
        out.extend(offsets_blob)
        out.extend(styles_blob)
        out.extend(data_blob)
        return bytes(out)


# ───────────────────────── chunk 遍历 ─────────────────────────

def iter_chunks(data, start=8):
    """产出 (chunk_type, offset, header_size, size)。

    ⚠️ 默认从 8 开始：AXML 文件最外层是一个 RES_XML_TYPE 容器 chunk
    （head 8 字节，size 覆盖整个文件），真正的字符串池/元素都**在它内部**。
    从 0 开始遍历会被这个容器挡住，只看得到它自己
    （实测踩过：报「找不到字符串池」）。
    """
    if _AC is not None and getattr(_AC, "ENABLED", False):
        yield from _AC.iter_chunks(data, start)
        return
    off = start
    n = len(data)
    while off + 8 <= n:
        ctype, hsize, size = struct.unpack_from("<HHI", data, off)
        if size < 8 or off + size > n:
            raise AxmlError(f"chunk 尺寸异常 @0x{off:x}: type=0x{ctype:04x} size={size}")
        yield (ctype, off, hsize, size)
        off += size


def find_application_element(data, pool):
    """找 <application> 的 START_ELEMENT，返回 (chunk_off, hsize, size, attr_start, attr_count)。"""
    if _AC is not None and getattr(_AC, "ENABLED", False) and \
            getattr(pool, "_rs", None) is not None:
        return _AC.find_application_element(data, pool._rs)
    for (ctype, off, hsize, size) in iter_chunks(data):
        if ctype != RES_XML_START_ELEMENT_TYPE:
            continue
        # START_ELEMENT body: ns(4) name(4) attrStart(2) attrSize(2) attrCount(2) id(2) class(2) style(2)
        ns, name = struct.unpack_from("<II", data, off + hsize)
        attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, off + hsize + 8)
        if pool.strings[name] == "application":
            return (off, hsize, size, attr_start, attr_count, attr_size)
    return None


def read_attrs(data, elem_off, hsize, attr_start, attr_count, attr_size):
    """读出一个 START_ELEMENT 的所有属性，返回 [(ns, name, raw, type, data)]。"""
    if _AC is not None and getattr(_AC, "ENABLED", False):
        return _AC.read_attrs(data, elem_off, hsize, attr_start, attr_count,
                              attr_size)
    out = []
    # 实测：chunk@5064 hsize=16 attrStart=20 →
    #   5064+20=5084 是错的（读到 ns=58），5064+16+20=5100 才对（ns=65）
    base = elem_off + hsize + attr_start
    for i in range(attr_count):
        p = base + i * attr_size
        ns, name, raw = struct.unpack_from("<III", data, p)
        # Res_value 从 p+12 开始：size u16 @p+12、res0 u8 @p+14、
        # dataType u8 @p+15、data u32 @p+16（原代码误读 p+12 的 size 低字节=8）。
        vtype = data[p + 15]
        vdata = struct.unpack_from("<I", data, p + 16)[0]
        out.append((ns, name, raw, vtype, vdata))
    return out


# ───────────────────────── 主逻辑 ─────────────────────────

def get_app_name(path):
    data = open(path, "rb").read()
    if struct.unpack_from("<H", data, 0)[0] != RES_XML_TYPE:
        raise AxmlError("不是二进制 AXML（头不是 0x0003）")
    pool = None
    for (ctype, off, hsize, size) in iter_chunks(data):
        if ctype == RES_STRING_POOL_TYPE:
            pool = StringPool(data, off)
            break
    if pool is None:
        raise AxmlError("找不到字符串池")
    found = find_application_element(data, pool)
    if not found:
        raise AxmlError("找不到 <application> 元素")
    (elem_off, hsize, _size, attr_start, attr_count, attr_size) = found
    for (ns, name, raw, vtype, vdata) in read_attrs(
            data, elem_off, hsize, attr_start, attr_count, attr_size):
        if pool.strings[name] == "name" and pool.strings[ns] == ANDROID_NS:
            return pool.strings[vdata] if raw == NO_INDEX else pool.strings[raw]
    return None


def get_app_component_factory(path):
    """读 <application android:appComponentFactory>，返回类名字符串或 None。"""
    data = open(path, "rb").read()
    if struct.unpack_from("<H", data, 0)[0] != RES_XML_TYPE:
        raise AxmlError("不是二进制 AXML（头不是 0x0003）")
    pool = None
    for (ctype, off, hsize, size) in iter_chunks(data):
        if ctype == RES_STRING_POOL_TYPE:
            pool = StringPool(data, off)
            break
    if pool is None:
        raise AxmlError("找不到字符串池")
    found = find_application_element(data, pool)
    if not found:
        raise AxmlError("找不到 <application> 元素")
    (elem_off, hsize, _size, attr_start, attr_count, attr_size) = found
    for (ns, name, raw, vtype, vdata) in read_attrs(
            data, elem_off, hsize, attr_start, attr_count, attr_size):
        if pool.strings[name] == "appComponentFactory":
            if raw != NO_INDEX and raw < len(pool.strings):
                return pool.strings[raw]
            if vtype == ATTR_TYPE_STRING and vdata < len(pool.strings):
                return pool.strings[vdata]
    return None


def set_app_name(path, new_class):
    """给 <application> 设置 android:name。就地重写整个文件。"""
    data = bytearray(open(path, "rb").read())
    if struct.unpack_from("<H", data, 0)[0] != RES_XML_TYPE:
        raise AxmlError("不是二进制 AXML（头不是 0x0003）")

    pool_off = None
    chunks = list(iter_chunks(data))
    for (ctype, off, hsize, size) in chunks:
        if ctype == RES_STRING_POOL_TYPE:
            pool_off = off
            break
    if pool_off is None:
        raise AxmlError("找不到字符串池")

    _load_res_map(data)
    pool = StringPool(data, pool_off)
    found = find_application_element(data, pool)
    if not found:
        raise AxmlError("找不到 <application> 元素")
    (elem_off, elem_hsize, elem_size, attr_start, attr_count, attr_size) = found

    name_idx = pool.index_of("name")
    ns_idx = pool.index_of(ANDROID_NS)

    # 先看有没有现成的 android:name
    existing = None
    for i, (ns, name, raw, vtype, vdata) in enumerate(
            read_attrs(data, elem_off, elem_hsize, attr_start, attr_count, attr_size)):
        if pool.strings[name] == "name" and pool.strings[ns] == ANDROID_NS:
            existing = i
            break

    if existing is not None:
        # 已有属性：值相同时跳过；否则只改 value 指向的池索引
        cur_raw = read_attrs(data, elem_off, elem_hsize,
                             attr_start, attr_count, attr_size)[existing][2]
        if cur_raw != NO_INDEX and pool.strings[cur_raw] == new_class:
            print(f"ℹ️ android:name 已是 {new_class}，无需修改")
            return False
        new_idx = pool.add(new_class)
        # 若池变长，需要重排；简单起见统一走"重建"路径
        return _rewrite(path, pool, elem_off, elem_hsize, elem_size, attr_start,
                        attr_count, attr_size, existing, new_idx, new_class)

    # 没有属性 → 追加
    new_idx = pool.add(new_class)
    ns_i = ns_idx if ns_idx >= 0 else pool.add(ANDROID_NS)
    name_i = name_idx if name_idx >= 0 else pool.add("name")
    # ⚠️ 2026-12-22：`name` 是**新追加进池**的（原池里没有）→ 必须把
    #    android:name 的 rid 登记进 resource map。否则系统按 resourceId
    #    匹配属性时认不出它 → 静默丢弃 → 「装上后 Application 仍是原类」。
    #    （同 add_provider 的「池里缺属性名」那个失败，见那边注释。）
    return _rewrite(path, pool, elem_off, elem_hsize, elem_size, attr_start,
                    attr_count, attr_size, None, new_idx, new_class,
                    extra_attr=(ns_i, name_i), extra_rid=ATTR_ANDROID_NAME_ID)


# resource map：属性 name 索引 → framework 资源 ID。
# 每个 Manifest 都要重新加载（不同包的属性索引不同）。
RES_MAP = {}


def _load_res_map(data):
    """从 0x0180 chunk 读属性名索引 → resourceId 的映射。"""
    global RES_MAP
    RES_MAP = {}
    for (ctype, off, hsize, size) in iter_chunks(data):
        if ctype != RES_XML_RESOURCE_MAP_TYPE:
            continue
        n = (size - hsize) // 4
        ids = struct.unpack_from(f"<{n}I", data, off + hsize)
        for i, rid in enumerate(ids):
            RES_MAP[i] = rid
        break
    return RES_MAP


def _extend_res_map(tail, res_off_rel, need_rids):
    """就地扩 resource map chunk（0x0180）：把 need_rids 写进对应池索引。

    `tail` 是 bytearray（字符串池之后的所有 chunk），`res_off_rel` 是 0x0180
    chunk 在 tail 里的偏移。

    规则（AXML 规范）：chunk 的**第 N 个 uint32 对应字符串池的第 N 条**。
    数组比池短是合法的（本仓库实测的真实 manifest：池 47 条 / res map 14 条）
    → 缺的位置语义就是「这条池字符串没有 resourceId」，与 0 等价。
    所以扩容 = 中间空位填 0 + 把 our 的 rid 写到对应下标。

    只扩不缩：现有映射一个字节都不动。
    """
    ctype, hsize, size = struct.unpack_from("<HHI", tail, res_off_rel)
    if ctype != RES_XML_RESOURCE_MAP_TYPE:
        raise AxmlError(f"内部错误：0x{res_off_rel:x} 不是 res map chunk")
    n = (size - hsize) // 4
    old_ids = list(struct.unpack_from(f"<{n}I", tail, res_off_rel + hsize))
    want = max(need_rids) + 1
    if want <= n:
        new_ids = old_ids
        for (i, rid) in need_rids.items():
            new_ids[i] = rid
    else:
        new_ids = old_ids + [0] * (want - n)
        for (i, rid) in need_rids.items():
            new_ids[i] = rid
    blob = struct.pack(f"<{len(new_ids)}I", *new_ids)
    new_chunk = struct.pack("<HHI", RES_XML_RESOURCE_MAP_TYPE, hsize,
                            hsize + len(blob)) + blob
    return (bytes(tail[:res_off_rel]) + new_chunk
            + bytes(tail[res_off_rel + size:]))


def _attr_insert_index(pool, new_name_idx, attr_count, rest, attr_base, attr_size):
    """按 resourceId 升序决定新属性插在第几位。

    resource map chunk（0x0180）把属性 name 索引映射到 framework 资源 ID
    （android:name → 0x01010003）。PackageParser 读 <application> 的属性时
    期望按该 ID 升序，乱序会让它提前停止扫描、后面的属性全部丢失
    （实测：追加到末尾时系统读不到 android:name）。

    拿不到 resourceId 的属性（ID 视为最大）排最后。
    """
    new_id = RES_MAP.get(new_name_idx, 0xFFFFFFFF)
    if new_id == 0xFFFFFFFF:
        return attr_count
    for i in range(attr_count):
        p = attr_base + i * attr_size
        ns, nm = struct.unpack_from("<II", rest, p)
        cur_id = RES_MAP.get(nm, 0xFFFFFFFF)
        if new_id < cur_id:
            return i
    return attr_count


def _rewrite(path, pool, elem_off, elem_hsize, elem_size, attr_start, attr_count,
             attr_size, replace_idx, value_idx, new_class, extra_attr=None,
             extra_rid=None, extra_bool=None):
    """统一的重写路径：重建字符串池 + 必要时扩属性数组。

    extra_rid：新增属性名（extra_attr 里的 name 索引）需要的 resourceId。
    池里原本没有那个属性名时（我们刚 pool.add 进去的），必须**同时**
    把它登记进 resource map（0x0180）—— 否则系统按 rid 匹配时认不出，
    静默丢弃该属性（2026-12-22）。

    extra_bool：**要追加的是 BOOLEAN 属性**（2026-12-22 加）——
    True → data=0xFFFFFFFF / False → data=0，rawValue 必须是 NO_INDEX
    （BOOLEAN 的值不在字符串池里）。
    用于「原包压根没写这个属性」的场景（如 `extractNativeLibs`：
    targetSdk<24 时缺省 false → so 安装时不解压 → 必须显式补 true）。
    """
    data = bytearray(open(path, "rb").read())
    old_pool_size = pool.chunk_size
    new_pool_blob = pool.serialize()
    delta = len(new_pool_blob) - old_pool_size

    # 拼接：头 8 字节（文件头）+ 新池 + 后续所有 chunk
    head = bytes(data[0:8])
    fsize = struct.unpack_from("<I", data, 4)[0]
    rest = bytes(data[pool.off + old_pool_size:])

    # elem_off 在旧数据中的位置 → 新位置
    elem_off_new = elem_off + delta - pool.off  # 相对 rest 起点
    rest = bytearray(rest)

    if replace_idx is None:
        # 追加一个属性
        (ns_i, name_i) = extra_attr
        # 找到 START_ELEMENT 里的 attrStart/attrCount 位置
        # rest 中 elem 的偏移 = elem_off - (pool.off + old_pool_size)
        e = elem_off - (pool.off + old_pool_size)
        # START_ELEMENT body: ns(4) name(4) attrStart(2) attrSize(2) attrCount(2)
        # 这三项在 chunk 内 headerSize+8 处；attrStart 本身是从 chunk 起点算的偏移
        attr_start_e, attr_size_e, attr_count_e = struct.unpack_from(
            "<HHH", rest, e + elem_hsize + 8)
        if attr_size_e != 20:
            raise AxmlError(f"属性尺寸不是 20（实际 {attr_size_e}），不支持")
        # ⚠️ 插入位置不是"追加到末尾"，而是**按 resourceId 升序插入**。
        #
        # 实测对照（/storage/.../JMComic3v2.1.14_kill.apk，MT 生成）：
        #   MT 把 android:name 插在属性数组的 index 3（最前面），
        #   而不是追加到末尾。原因是 PackageParser 解析 <application>
        #   时按 resourceId 升序读，属性乱序会导致后面的属性被跳过。
        #   android:name 的 resourceId = 0x01010003，是这几个里最小的，
        #   必须放最前。
        #
        # 判定依据：resource map chunk（0x0180）把「属性 name 索引」映射到
        # resourceId。拿不到映射的（如 android:name 之外的普通属性）排在后面。
        ins_index = _attr_insert_index(pool, name_i, attr_count_e,
                                       rest, e + elem_hsize + attr_start_e, attr_size_e)
        ins_at = e + elem_hsize + attr_start_e + ins_index * attr_size_e
        # 属性 20 字节布局（实测自原包 appComponentFactory）：
        #   ns(4) name(4) rawValue(4) size(2) res0(1) dataType(1) data(4)
        #   rawValue = 0xFFFFFFFF(NO_INDEX)：表示"值不在字符串池 raw 里，
        #              请看 typedValue"，这是我们这种生成属性的正确形态
        # ns(4) + name(4) + rawValue(4) + size(2) = 14 字节
        # ⚠️ rawValue 必须是**字符串池索引**，不是 NO_INDEX。
        # 实测 MT（/storage/.../JMComic3v2.1.14_kill.apk）的正确形态：
        #   41000000 03000000 4d000000 0800 00 03 4d000000
        #   ns=65 name=3 raw=0x4d size=8 type=0x03 data=0x4d
        # raw 与 data 相同，都是字符串池索引。
        # 原包里的 appComponentFactory 也是同一形态（raw=0x2e data=0x2e）。
        attr = struct.pack("<IIIH", ns_i, name_i, value_idx, 8)
        # ⚠️ typedValue 必须是 **resourceId + TYPE_REFERENCE(0x08)**，
        # 不能用字符串类型：
        #   系统解析 <application> 的属性时按 resourceId 匹配（android:name
        #   固定是 0x01010003），不看属性名字符串。
        #   写成 type=0x03/data=字符串池索引 → 系统认不出这是 android:name，
        #   当成未知属性丢弃 → 装上后 Application 仍是原类（实测踩过：
        #   dumpsys package 的 applicationInfo 里没有 className）。
        # typedValue 尾部：res0(1) dataType(1) data(4)
        # dataType 用 TYPE_STRING(0x03)，data 是字符串池索引 ——
        # 属性的"身份"由 chunk 0x0180（resource map）里的 name 索引对应关系决定，
        # 不需要把 resourceId 塞进 typedValue（塞了反而解析不出来）。
        attr += bytes([0, TYPE_STRING]) + struct.pack("<I", value_idx)
        if extra_bool is not None:
            # 2026-12-22：**BOOLEAN 属性**（如 extractNativeLibs）。
            #   rawValue 必须 NO_INDEX（值不在字符串池里），dataType=0x12，
            #   data 是 0xFFFFFFFF(true) / 0(False)。
            #   实测对照 样本.apk 的 extractNativeLibs：
            #     rid=0x10104ea raw=0xffffffff type=0x12 data=0xffffffff
            attr = struct.pack("<IIIH", ns_i, name_i, NO_INDEX, 8)
            attr += bytes([0, TYPE_BOOLEAN]) \
                + struct.pack("<I", 0xFFFFFFFF if extra_bool else 0)
        rest[ins_at:ins_at] = attr
        # attrCount +1
        struct.pack_into("<H", rest, e + elem_hsize + 8 + 4, attr_count_e + 1)
        # 该 chunk 的 size +20
        chunk_size = struct.unpack_from("<I", rest, e + 4)[0]
        struct.pack_into("<I", rest, e + 4, chunk_size + 20)
    else:
        # 替换已有属性的 raw 与 typedValue.data
        e = elem_off - (pool.off + old_pool_size)
        # START_ELEMENT body: ns(4) name(4) attrStart(2) attrSize(2) attrCount(2)
        # 这三项在 chunk 内 headerSize+8 处；attrStart 本身是从 chunk 起点算的偏移
        attr_start_e, attr_size_e, attr_count_e = struct.unpack_from(
            "<HHH", rest, e + elem_hsize + 8)
        p = e + elem_hsize + attr_start_e + replace_idx * attr_size_e
        # 与 appendAttr 同一形态：rawValue 与 typedValue.data 都是字符串索引
        struct.pack_into("<I", rest, p + 8, value_idx)
        struct.pack_into("<H", rest, p + 12, 8)
        rest[p + 14] = 0
        rest[p + 15] = TYPE_STRING
        struct.pack_into("<I", rest, p + 16, value_idx)

    # 池里新加了属性名 → 同步登记 resource map（2026-12-22，见 docstring 的 extra_rid）
    if extra_rid is not None and extra_attr is not None:
        _name_i = extra_attr[1]
        _res_rel = None
        for (_t, _o, _h, _s) in iter_chunks(data):
            if _t == RES_XML_RESOURCE_MAP_TYPE:
                _res_rel = _o - (pool.off + old_pool_size)
                break
        if _res_rel is not None and _res_rel >= 0:
            rest = bytearray(_extend_res_map(bytes(rest), _res_rel,
                                             {_name_i: extra_rid}))
        else:
            raise AxmlError("找不到 resource map chunk —— 无法给新属性名登记 resourceId")

    out = bytearray()
    out.extend(head)
    out.extend(new_pool_blob)
    out.extend(rest)
    struct.pack_into("<I", out, 4, len(out))
    open(path, "wb").write(bytes(out))
    print(f"✅ android:name → {new_class}（池 +{delta}B，文件 {len(out)}B）")
    return True


def add_boolean_attr(path, attr_name, value=True, rid=None,
                     elem="application"):
    """给 <application> 追加一个 **BOOLEAN** 属性（原包没有该属性时用）。

    2026-12-22 加。起因：`com.yanben.App` 的 manifest 里
    **压根没有 extractNativeLibs**（targetSdk=23 → 缺省 false →
    安装时 so 不解压），而我们的 `patch-extractnativelibs.py` 只做
    「原位改值」→ 属性不存在就抛 AxmlError → 流水线终止。

    与 `set_app_name` 同一套机制（`_rewrite` 的 append 分支），差别只在
    typedValue 的形状：BOOLEAN 的 rawValue 是 NO_INDEX、dataType 0x12、
    data = 0xFFFFFFFF / 0。

    Args:
        attr_name: 属性名（不含 android: 前缀）
        value:     True/False
        rid:       该属性名的 framework resourceId（**必须给**，否则
                   resource map 里没登记 → 系统认不出 → 静默丢弃）
        elem:      挂到哪个元素的 START_ELEMENT 上（默认 application）

    Returns:
        (changed: bool, msg: str) —— 已存在则返回 (False, 'already …')
    """
    if rid is None:
        raise AxmlError("add_boolean_attr 必须给 rid —— 没有 resourceId "
                        "系统认不出该属性（会静默丢弃）")
    data = bytes(open(path, "rb").read())
    if len(data) < 8 or data[:4] != b"\x03\x00\x08\x00":
        raise AxmlError("不是二进制 AXML")

    pool = None
    pool_off = None
    for (ctype, off, hsize, size) in iter_chunks(data):
        if ctype == RES_STRING_POOL_TYPE:
            pool = StringPool(data, off)
            pool_off = off
            break
    if pool is None:
        raise AxmlError("找不到字符串池")

    res_map = _load_res_map(data)
    # 找目标元素的 START_ELEMENT
    found = None
    for (ctype, off, hsize, size) in iter_chunks(data):
        if ctype != RES_XML_START_ELEMENT_TYPE:
            continue
        _ns, _name = struct.unpack_from("<II", data, off + hsize)
        if pool.strings[_name] == elem:
            found = (off, hsize, size)
            break
    if found is None:
        raise AxmlError(f"找不到 <{elem}>")
    elem_off, elem_hsize, _elem_size = found
    # ⚠️ 字段顺序是 attrStart(2) attrSize(2) attrCount(2)（不是 start/count/size）
    attr_start, attr_size, attr_count = struct.unpack_from(
        "<HHH", data, elem_off + elem_hsize + 8)
    if attr_size != 20:
        raise AxmlError(f"属性尺寸不是 20（实际 {attr_size}），不支持")

    # 已有同名属性 → 不重复加（幂等）
    for (ns, name, raw, vtype, vdata) in read_attrs(
            data, elem_off, elem_hsize, attr_start, attr_count, attr_size):
        if name < len(pool.strings) and pool.strings[name] == attr_name:
            cur = (vdata != 0)
            return (False, f"已存在 {attr_name}={'true' if cur else 'false'}")

    # 属性名进池（缺就补）+ rid 登记
    i = pool.index_of(attr_name)
    if i < 0:
        i = pool.add(attr_name)
    cur = res_map.get(i)
    if cur not in (None, 0) and cur != rid:
        raise AxmlError(f"属性名 {attr_name!r} 的 resourceId 冲突"
                        f"（池索引 {i} 实际 {cur:#x}，期望 {rid:#x}）")
    ns_i = pool.index_of(ANDROID_NS)
    if ns_i < 0:
        ns_i = pool.add(ANDROID_NS)

    # ⚠️ `_attr_insert_index` 按 resourceId 升序决定插在哪 —— 它读的是
    #    模块级 RES_MAP（刚由 _load_res_map 载入的**原始**表）。
    #    新属性名刚进池、不在旧表里 → 会拿到 0xFFFFFFFF → 被排到**最后** →
    #    **降序** → AOSP 的 PackageParser 遇降序就 break，后面的属性全丢
    #    （12-11 真机踩过的「静默不注册」）。所以先把 rid 写进 RES_MAP。
    RES_MAP[i] = rid

    _ok = _rewrite(path, pool, elem_off, elem_hsize, _elem_size,
                   attr_start, attr_count, attr_size, None, 0, attr_name,
                   extra_attr=(ns_i, i), extra_rid=rid, extra_bool=bool(value))
    return (bool(_ok),
            f"{attr_name}={'true' if value else 'false'}（原包无该属性 → 补）")


# ───────────────────────── 高层读取（替代文本 Manifest 解析）─────────────────────────

def _attr_value(pool, data, elem_off, hsize, attr_start, attr_count, attr_size, attr_name):
    """读某个 START_ELEMENT 上指定名字的属性值。

    ⚠️ 2026-12-15 加 boolean 支持：`android:enabled` 在 AXML 里是
    `TYPE_INT_BOOLEAN`（0x08，data=0 → false / 0xffffffff → true），
    而本函数原先只认 `ATTR_TYPE_STRING` → `av("enabled")` 恒 None
    → `av("enabled") != "false"` 恒 True → **enabled=false 的
    activity/alias 也被算成 launcher**（豆包实测：多出 SuperChatActivity）。
    """
    for (ns, name, raw, vtype, vdata) in read_attrs(
            data, elem_off, hsize, attr_start, attr_count, attr_size):
        try:
            if pool.strings[name] == attr_name:
                if raw != NO_INDEX and raw < len(pool.strings):
                    return pool.strings[raw]
                if vtype == ATTR_TYPE_STRING and vdata < len(pool.strings):
                    return pool.strings[vdata]
                # TYPE_INT_BOOLEAN (0x08): 0 = false, 非 0 = true
                if vtype == 0x08:
                    return "true" if vdata else "false"
        except Exception:
            continue
    return None


def parse_manifest(path):
    """解析二进制 AndroidManifest，返回 dict(package, app_class, launchers)。

    与 scripts/lib/manifest.py 的文本解析同语义，但**直接读 AXML**。
    这样解包时可以保持 Manifest 为二进制（AXML 改写需要），
    不必在"文本"和"二进制"之间来回转换。
    """
    data = open(path, 'rb').read()
    if struct.unpack_from("<H", data, 0)[0] != RES_XML_TYPE:
        raise AxmlError("不是二进制 AXML")
    pool = None
    for (ctype, off, hsize, size) in iter_chunks(data):
        if ctype == RES_STRING_POOL_TYPE:
            pool = StringPool(data, off)
            break
    if pool is None:
        raise AxmlError("找不到字符串池")

    package = None
    app_class = None
    launchers = []

    # 遍历所有 START_ELEMENT，维护一个简单的元素栈，用来判断
    # activity 是否包含 MAIN+LAUNCHER（需要看子元素 <intent-filter>）。
    stack = []
    current_activity = None
    current_activity_ok = False
    has_main = False
    has_launcher = False
    has_not_exported_false = False

    for (ctype, off, hsize, size) in iter_chunks(data):
        if ctype == RES_XML_START_ELEMENT_TYPE:
            (ns, name_i) = struct.unpack_from("<II", data, off + hsize)
            attr_start, attr_size, attr_count = struct.unpack_from(
                "<HHH", data, off + hsize + 8)
            name = pool.strings[name_i] if name_i < len(pool.strings) else ""
            av = lambda n: _attr_value(pool, data, off, hsize,
                                       attr_start, attr_count, attr_size, n)
            if name == "manifest":
                package = av("package")
            elif name == "application":
                app_class = av("name")
            elif name == "activity":
                current_activity = av("name")
                current_activity_ok = (av("enabled") != "false")
                has_main = has_launcher = False
            elif name == "activity-alias":
                # ⚠️ 2026-12-15 加：换图标机制的 alias。
                # alias 的 name 在 dex 里【不存在】（是转发壳）→
                # launcher 必须是 android:targetActivity。
                # 不加这一支的话：6/48 真实样本的 launchers 为空
                # （InstallerX / MT管理器 / Telegram / 绿茶VPN / 豆包）。
                current_activity = av("targetActivity") or av("name")
                current_activity_ok = (av("enabled") != "false")
                has_main = has_launcher = False
            elif name == "intent-filter":
                pass
            elif name == "action":
                if av("name") == "android.intent.action.MAIN":
                    has_main = True
            elif name == "category":
                if av("name") == "android.intent.category.LAUNCHER":
                    has_launcher = True
            stack.append(name)
        elif ctype == 0x0103:  # END_ELEMENT
            if stack:
                top = stack.pop()
                if top in ("activity", "activity-alias"):
                    if current_activity and current_activity_ok and has_main and has_launcher:
                        launchers.append(current_activity)
                    current_activity = None

    def complete(n):
        if not n or not package:
            return None
        if n.startswith("."):
            return package + n
        if "." not in n:
            return package + "." + n
        return n

    app_desc = None
    if app_class:
        j = complete(app_class)
        app_desc = "L" + j.replace(".", "/") + ";" if j else None

    return {
        "package": package or "",
        "app_class": app_desc,
        # 去重：activity 与 alias 可能指向同一个 targetActivity
        # （与 manifest.py 的 launchers 去重对齐）
        "launchers": list(dict.fromkeys(
            "L" + complete(x).replace(".", "/") + ";" for x in launchers)),
    }


def _xml_chunk(ctype, body: bytes, hsize: int = 16) -> bytes:
    """拼 AXML chunk：[type(2)][hsize(2)][size(4)][body]（size 含头）。"""
    return struct.pack("<HHI", ctype, hsize, 8 + len(body)) + body


def _xml_node_chunk(ctype, body: bytes, hsize: int = 16) -> bytes:
    """拼带 node 头的 AXML chunk（START/END ELEMENT 用）。

    ⚠️⚠️ 关键结构（2026-12-11 实测原包逐字节确认）：
      AXML 里 START_ELEMENT / END_ELEMENT 的 hsize = 16，但它的「头」不是
      8 字节，而是 **8 字节 chunk 头 + 8 字节 node 头**：

        [type(2)][hsize(2)][size(4)]      ← chunk 头，8 字节
        [lineNumber(4)][comment(4)]       ← node 头，8 字节（hsize=16 含它）
        [body...]

      实测原始 <provider>（off=89192）：
        off+8  = 02 00 00 00   lineNumber
        off+12 = ff ff ff ff   comment (NO_INDEX)
        off+16 = ns
        off+20 = attrStart(2)=20 attrSize(2)=20

      我第一版只写了 8 字节 chunk 头却声明 hsize=16 → 解析器把 lineNumber
      当成 ns 读 → 属性区错位 → androguard 报 "unpack requires a buffer
      of 4 bytes"（读属性时越界）。
    """
    node_head = struct.pack("<II", 0xFFFFFFFF, 0xFFFFFFFF)  # lineNumber, comment
    return struct.pack("<HHI", ctype, hsize, 8 + len(node_head) + len(body)) \
        + node_head + body


def _start_element_chunk(ns_idx, name_idx, attrs, hsize: int = 16) -> bytes:
    """拼 START_ELEMENT chunk。

    attrs = [(ns_idx, name_idx, raw_idx, vtype, vdata)]
    body 布局（hsize 之后的 20 字节头部 + 属性数组）：
        ns(4) name(4) attrStart(2) attrSize(2) attrCount(2) id(2) class(2) style(2)
    """
    attr_size = 20
    # attrStart 是【相对 body 起点】的偏移 = body 头部的长度 = 20
    body = struct.pack("<IIHHHHHH", ns_idx, name_idx, 20,
                       attr_size, len(attrs), 0, 0, 0)
    for (ans, anm, araw, atype, adata) in attrs:
        # ns(4) name(4) rawValue(4) size(2) res0(1) dataType(1) data(4)
        body += struct.pack("<IIIHBBI", ans, anm, araw, 8, 0, atype, adata)
    return _xml_node_chunk(RES_XML_START_ELEMENT_TYPE, body, hsize)


def _end_element_chunk(ns_idx, name_idx, hsize: int = 16) -> bytes:
    """拼 END_ELEMENT chunk：ns(4) name(4)（同样带 8 字节 node 头）。"""
    return _xml_node_chunk(RES_XML_END_ELEMENT_TYPE,
                           struct.pack("<II", ns_idx, name_idx), hsize)


def add_provider(path, class_name, authorities):
    """往 <application> 里注册一个 ContentProvider（2026-12-11）。

    ═══ 为什么用它（第④层 so 加载入口）═══

    Android 组件执行顺序（AOSP handleBindApplication，android14 行 6959/6983/6998）：

        Application.<clinit>      ← 最早（makeApplicationInner 触发）
        Application.attachBaseContext
        ContentProvider.onCreate  ← 本层（installContentProviders）
        Application.onCreate      ← callApplicationOnCreate
        Activity.onCreate         ← 最晚

    ⚠️ 2026-12-12 更正：旧注释把 Provider 画在 attachBaseContext /
       Application.onCreate 之前，写「最早」——**与 AOSP 相反**。
       真实顺序见上（AOSP android14 handleBindApplication 行 6959/6983/6998）。
    所以这一层早于 Application.onCreate，但晚于 <clinit> 与 attachBaseContext。
    MT / ApkSignatureKiller 都挂 Provider，看中的是它能早于
    Application.onCreate 拿到 Context，且删除面（manifest）与前几层不同。

    ⚠️ 与 set_app_name **纯叠加**：只新增一个 <provider> 子元素，
       不碰 <application android:name>，与其它三层零冲突。

    ═══ resource map：早期以为不用改，2026-12-22 起要改 ═══

    AOSP 的 PackageParser 按**属性名对应的 resourceId** 匹配已知属性
    （不是按名字字符串）。resourceId 存在 0x0180 chunk 的「池索引→rid」数组里。

    实测 8 个真实 APK 的 manifest：`name` / `authorities` / `exported`
    这三个属性名**全都在池里且 resourceId 正确**（因为它们太常用，
    aapt 编译时必然进池）。只有 `initOrder` 有时缺失。

    ⚠️⚠️ **2026-12-22 更正：上面这条「必然进池」是样本偏差，不是规律。**
    `com.yanben.App` 的 manifest 字符串池只有 **47** 条（manifest 里从没写过
    `<provider>` / `<receiver>`）→ aapt2 根本没把 `authorities` / `exported`
    放进池 → 旧实现在这里 fail-closed → 第④层失败 → 整条流水线终止
    （云端 run 50964535651），而那个 APK **自身能正常安装运行**。

    现在缺什么就补什么：属性名追加到池尾 + **同 index 写进 resource map**
    （数组不够长就扩，中间空位填 0 —— 语义就是「这条池字符串没有 resourceId」，
    aapt 自己对非属性名字符串也是这么处理的）。元素名 `provider` 与
    android NS URI 不需要 rid（元素名本来就无 rid），缺了直接补。
    只有一种情形仍 fail-closed：池里同名串已被 aapt 映射到**别的** rid
    （真冲突，擅改会破坏别的属性）。

    ⚠️ 这一条是「格式对、语义错」的高危区：androguard 解析过 ≠ 系统认。
    改完必须在**真机**上 `dumpsys package <pkg> | grep -A5 "Registered ContentProviders"`
    确认 `com.android.support.loader.ProviderInit` 在列表里。

    返回 (changed: bool, msg: str)。
    """
    data = bytes(open(path, "rb").read())
    if len(data) < 8 or data[:4] != b"\x03\x00\x08\x00":
        raise AxmlError("不是二进制 AXML")

    pool = None
    pool_off = None
    for (ctype, off, hsize, size) in iter_chunks(data):
        if ctype == RES_STRING_POOL_TYPE:
            pool = StringPool(data, off)
            pool_off = off
            break
    if pool is None:
        raise AxmlError("找不到字符串池")

    if pool.index_of(class_name) >= 0:
        return (False, "already")

    res_map = _load_res_map(data)

    # ① 属性名进池 + resourceId 对应（**2026-12-22 改为「缺就补」**）
    #
    # 原实现要求 name/authorities/exported 三者必须已在池里且 rid 正确，
    # 缺一个就 fail-closed。**实测这是错的**：`com.yanben.App` 的 manifest
    # 字符串池只有 47 条（从没声明过 <provider> / <receiver>），
    # aapt2 编译时根本不会把用不到的属性名放进去 →
    # 「字符串池缺属性名 'authorities'」→ 第④层失败 → 整条流水线终止
    # （云端 run 50964535651，实测该 APK 自身能正常安装运行）。
    # 所以「aapt 编译时必然进池」（上面 docstring）只是样本偏差，不是规律。
    #
    # 现在：缺 → 追加到池尾；res map 没登记 → 写进去（数组长度不够就扩，
    # 中间空位填 0，语义 = 「这条池字符串没有 resourceId」，aapt 自己
    # 对非属性名字符串也是这么处理的）。
    # 只有一种情况仍 fail-closed：池里同名串已被 aapt 映射到**别的** rid
    # （那是真的冲突，擅改会破坏别的属性）。
    need = [("name", 0x01010003), ("authorities", 0x01010018),
            ("exported", 0x01010010)]
    name_idx = {}
    need_rids = {}          # 池索引 → 期望 resourceId
    for (nm, rid) in need:
        i = pool.index_of(nm)
        if i < 0:
            i = pool.add(nm)              # 追加到池尾（新索引必然 > res map 长度）
        else:
            cur = res_map.get(i)
            if cur not in (None, 0) and cur != rid:
                raise AxmlError(
                    f"属性名 {nm!r} 的 resourceId 冲突（池索引 {i} 实际 "
                    f"{cur:#x}，期望 {rid:#x}）—— 已有映射不敢擅改")
        name_idx[nm] = i
        if res_map.get(i) != rid:
            need_rids[i] = rid

    # ② 元素名 "provider" 与 NS URI、类名、authority 进池
    #    ⚠️ 元素名与 NS URI **不需要** resourceId（元素名本来就无 rid），
    #       所以缺了直接补 —— 同上，实测该 APK 池里也没有 "provider"。
    prov_idx = pool.index_of("provider")
    if prov_idx < 0:
        prov_idx = pool.add("provider")
    ns_idx = pool.index_of(ANDROID_NS)
    if ns_idx < 0:
        ns_idx = pool.add(ANDROID_NS)
    cls_idx = pool.add(class_name)
    auth_idx = pool.add(authorities)
    new_pool_blob = pool.serialize()

    # ③ 找 <application> 的 END_ELEMENT
    app = find_application_element(data, pool)
    if app is None:
        raise AxmlError("找不到 <application>")
    app_off = app[0]
    end_off = None
    depth = 0
    for (ctype, off, hsize, size) in iter_chunks(data, start=app_off):
        if ctype == RES_XML_START_ELEMENT_TYPE:
            depth += 1
        elif ctype == RES_XML_END_ELEMENT_TYPE:
            depth -= 1
            if depth == 0:
                end_off = off
                break
    if end_off is None:
        raise AxmlError("找不到 </application>")

    # ④ 拼 <provider ...>...</provider>
    # ⚠️⚠️ 属性必须按 resourceId **升序**排列（2026-12-11 真机踩过）。
    #
    # AOSP 的 PackageParser 解析 <provider> 的属性时，用
    # `while (i < count && resId 严格递增)` 的循环。一旦遇到降序就 **break**，
    # 后面所有属性被丢弃 → 该 provider 被系统判为无效 → 根本不注册
    # （`dumpsys package` 的 Registered ContentProviders 里看不到它）。
    #
    # 实测这个包的 27 个 provider 全部是升序，我的第一版写成
    #   name(0x01010003) → authorities(0x01010018) → exported(0x01010010)
    #                                  ↑ 0x18 > 0x10，降序！
    # 结果：`androguard` 解析看起来完全正常（它不校验顺序），
    #       系统却静默丢弃 —— 这是「格式对但语义错」的典型。
    #
    # 正确顺序（按 resourceId 升序）：
    #   name        0x01010003
    #   exported    0x01010010
    #   authorities 0x01010018
    attrs = [
        (ns_idx, name_idx["name"],        cls_idx,  TYPE_STRING,      cls_idx),
        (ns_idx, name_idx["exported"],    NO_INDEX, TYPE_INT_BOOLEAN, 0),
        (ns_idx, name_idx["authorities"], auth_idx, TYPE_STRING,      auth_idx),
    ]
    # ⚠️ 元素名本身【没有命名空间】：START/END_ELEMENT 的 ns 字段用 NO_INDEX。
    #    写成 ns_idx（android 命名空间）会让它渲染成 <android:provider>
    #    （2026-12-11 实测：androguard 解析出来就是 `<android:provider ...>`）。
    #    属性才带 android 命名空间，元素名不带。
    start_chunk = _start_element_chunk(NO_INDEX, prov_idx, attrs)
    end_chunk = _end_element_chunk(NO_INDEX, prov_idx)
    new_elem = start_chunk + end_chunk

    # ⑤ 重拼：文件头 + 新池 + 剩余 chunk（在 </application> 前插入新元素）
    after_pool_off = pool_off + pool.chunk_size
    tail = bytearray(data[after_pool_off:])
    ins_rel = end_off - after_pool_off
    if not (0 <= ins_rel <= len(tail)):
        raise AxmlError("内部错误：</application> 偏移越界")
    tail[ins_rel:ins_rel] = new_elem

    # ⑤b 补 resource map（本条是 2026-12-22 修的「池里缺属性名」那个失败）
    # ⚠️ 必须在插完新元素**之后**做：插元素会改 tail 长度，先算偏移会错位。
    # （_res_rel 用的是插入前的原始偏移 —— res map 必须紧接字符串池，
    #   一定在 </application> 之前，所以插入不会让它移位。）
    if need_rids:
        _res_rel = None
        for (_t, _o, _h, _s) in iter_chunks(data):
            if _t == RES_XML_RESOURCE_MAP_TYPE:
                _res_rel = _o - after_pool_off
                break
        if _res_rel is None or _res_rel < 0:
            raise AxmlError("找不到 resource map chunk —— 无法给新属性名登记 resourceId")
        if _res_rel > ins_rel:
            raise AxmlError("resource map 位于 </application> 之后，不支持（结构异常）")
        tail = bytearray(_extend_res_map(bytes(tail), _res_rel, need_rids))

    body = new_pool_blob + bytes(tail)
    out = bytearray()
    out += b"\x03\x00\x08\x00"
    out += struct.pack("<I", 8 + len(body))
    out += data[8:pool_off]
    out += body
    open(path, "wb").write(bytes(out))
    return (True, f"provider 已注册（{class_name}，authority={authorities}）")


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "get-app-name":
        try:
            v = get_app_name(argv[2])
            print(v if v else "(无 android:name)")
            return 0
        except AxmlError as e:
            print(f"❌ {e}", file=sys.stderr)
            return 1
    if cmd == "set-app-name":
        if len(argv) != 4:
            print("用法: axml_edit.py set-app-name <manifest> <类名>", file=sys.stderr)
            return 2
        try:
            set_app_name(argv[2], argv[3])
            return 0
        except AxmlError as e:
            print(f"❌ {e}", file=sys.stderr)
            return 1
    if cmd == "add-provider":
        if len(argv) != 5:
            print("用法: axml_edit.py add-provider <manifest> <类名> <authority>",
                  file=sys.stderr)
            return 2
        try:
            changed, msg = add_provider(argv[2], argv[3], argv[4])
            print(("✅ " if changed else "⏭️ ") + msg)
            return 0
        except AxmlError as e:
            print(f"❌ {e}", file=sys.stderr)
            return 1
    print(f"未知命令: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
