#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""manifest.py — AndroidManifest 解析的单一真相（2026-12-13）

═══════════════════════════════════════════════════════════════════════
设计目标：可复用，而不是「把某处的代码挪出来」
═══════════════════════════════════════════════════════════════════════
用户的要求：「抽成一个强大可复用的模块，而不是硬编码一次性的那种」。

所以这个模块刻意做到三件事：

  ① **零第三方依赖** —— 不 import androguard，也不假设 apktool 在。
     二进制 AXML 的解码由调用方注入一个 `axml_to_text` 回调。
     这样宿主测试、纯 stdlib 环境、云端都能用。
     （androguard 的 AXMLPrinter 依赖 lxml，而 lxml 不是所有环境都有 ——
      `inject-loadlib.py` 的注释里记着这个坑。）

  ② **输入形态收敛在两个入口** —— 要么给文件路径，要么给已读好的 bytes。
     内部把「文本 XML」和「二进制 AXML」统一成文本，再走同一套解析。

  ③ **输出是纯数据字典，不含业务判断** —— 它只说「manifest 里有什么」，
     不说「该注入哪个类」「该改哪个属性」。业务逻辑留在调用方。

═══════════════════════════════════════════════════════════════════════
API
═══════════════════════════════════════════════════════════════════════
    parse(decompiled_dir, axml_to_text=None)      → ManifestInfo
    parse_text(text)                              → ManifestInfo
    read_manifest_bytes(decompiled_dir)           → bytes 或 None

ManifestInfo（dict 子类，同时支持属性和下标访问）：
    .package          包名（'com.example.app'）
    .app_class        Application 类描述符（'Lcom/example/App;'）或 None
    .launchers        LAUNCHER Activity 描述符列表（已排除 enabled=false）
    .activities       所有 activity 描述符（不过滤）
    .app_enabled      Application 是否 enabled（False 表示被禁用）

═══════════════════════════════════════════════════════════════════════
⚠️ 已知边界（如实）
═══════════════════════════════════════════════════════════════════════
· 用正则解析，不是完整 XML 解析器。manifest 是机器生成的、结构规整，
  正则在真实样本（48 个 APK）上验证可用。但**不处理命名空间前缀变体**
  （如 `a:name` 而不是 `android:name`）—— 实测所有 aapt2 产物都是
  `android:` 前缀，AAPT 不允许自定义前缀。
· `<activity-alias>` 目前**不解析** —— 它是 LAUNCHER 的另一种声明方式，
  真实包里不常见，但存在。见 TODO。
· 属性名大小写敏感：AXML 里 `android:name` 被 aapt 规范化为全小写。
"""
import re
import struct


class ManifestInfo(dict):
    """解析结果。dict 子类，既可 `info['package']` 也可 `info.package`。"""

    def __getattr__(self, k):
        try:
            return self[k]
        except KeyError:
            raise AttributeError(k)


_ANDROID_NS = 'schemas.android.com/apk/res/android'
_PKG_RE = re.compile(r'\bpackage="([^"]+)"')
_APP_RE = re.compile(r'<application\b[^>]*>', re.S)
_NAME_RE = re.compile(r'android:name="([^"]+)"')
_ENABLED_FALSE_RE = re.compile(r'android:enabled="false"')
_ACTIVITY_RE = re.compile(
    r'<activity\b[^>]*>(.*?)</activity>|<activity\b[^>]*/>', re.S)
_ACTIVITY_TAG_RE = re.compile(r'<activity\b[^>]*>', re.S)


def _to_desc(java_name, package=''):
    """`com.example.App` → `Lcom/example/App;`。

    · 已带 L...; 形态 → 原样返回（幂等）
    · 以 '.' 开头（`.App`）→ 相对包名，补全
    · 不含 '.' → 裸类名，补包名
    · 其它 → 当作全限定名
    """
    if not java_name:
        return None
    if java_name.startswith('L') and java_name.endswith(';'):
        return java_name
    name = java_name.strip()
    if name.startswith('.'):
        full = package + name
    elif '.' not in name:
        full = (package + '.' + name) if package else name
    else:
        full = name
    return 'L' + full.replace('.', '/') + ';'


def parse_text(text):
    """解析 manifest 的**文本形式**（不是二进制 AXML）。

    返回 ManifestInfo。text 为空返回全 None 的结果（不抛）——
    调用方据此判断「manifest 不可用」。
    """
    info = ManifestInfo(package='', app_class=None, launchers=[],
                        activities=[], app_enabled=True)
    if not text:
        return info

    m = _PKG_RE.search(text)
    package = m.group(1) if m else ''
    info['package'] = package

    am = _APP_RE.search(text)
    if am:
        tag = am.group(0)
        nm = _NAME_RE.search(tag)
        if nm and nm.group(1):
            info['app_class'] = _to_desc(nm.group(1), package)
        if _ENABLED_FALSE_RE.search(tag):
            info['app_enabled'] = False

    for act in _ACTIVITY_RE.finditer(text):
        whole = act.group(0)
        inner = act.group(1) or ''

        # activity 自身标签（自闭合时 whole 就是标签；成对时取开标签）
        tag_m = _ACTIVITY_TAG_RE.search(whole)
        tag = tag_m.group(0) if tag_m else whole

        nm = _NAME_RE.search(tag)
        if not nm:
            continue
        desc = _to_desc(nm.group(1), package)
        if desc is None:
            continue

        # 被显式禁用的 activity 不进任何列表 —— 系统不会启动它
        if _ENABLED_FALSE_RE.search(tag):
            continue

        info['activities'].append(desc)

        # LAUNCHER 判定：必须同时有 MAIN action 和 LAUNCHER category
        # ⚠️ 两个关键字的顺序不固定（aapt 按源文件顺序输出），所以用 in
        #    判断而不是正则匹配固定顺序。
        if ('android.intent.action.MAIN' in inner
                and 'android.intent.category.LAUNCHER' in inner):
            info['launchers'].append(desc)

    return info


def read_manifest_bytes(decompiled_dir):
    """读解包目录下的 AndroidManifest.xml 原始字节。不存在返回 None。"""
    import os
    p = os.path.join(decompiled_dir, 'AndroidManifest.xml')
    if not os.path.isfile(p):
        return None
    try:
        with open(p, 'rb') as fp:
            return fp.read()
    except OSError:
        return None


def is_binary_axml(raw):
    """二进制 AXML 判别（头 4 字节 0x00080003）。"""
    return isinstance(raw, (bytes, bytearray)) and raw[:4] == b'\x03\x00\x08\x00'


def parse(decompiled_dir, axml_to_text=None):
    """解析解包目录下的 AndroidManifest.xml（自动识别文本 / 二进制）。

    Args:
        decompiled_dir: apktool 解包目录
        axml_to_text:   **可选**回调，签名 `f(raw_bytes) -> str 或 None`。
                        只在遇到二进制 AXML 时调用。
                        不传时尝试用内置的极简解码（见 _fallback_axml_to_text）。

    Returns:
        ManifestInfo。manifest 不存在 → 返回空结果（package=''），**不抛**。

    ⚠️ 为什么把 AXML 解码做成回调而不是内置 import androguard：
       ① androguard 的 AXMLPrinter 依赖 lxml —— 云端 runner 常有、Termux
          可能没有（`inject-loadlib.py` 的报错六注释记着这个）
       ② 本模块要能在宿主测试里跑（纯 stdlib 环境）
       ③ 不同调用方对「从哪 import androguard」的约定不同
          （tools/Dex2C / 系统 pip / 相对路径）
       把解码策略交给调用方，模块本身零依赖 —— 这是「可复用」的关键。
    """
    raw = read_manifest_bytes(decompiled_dir)
    if raw is None:
        return ManifestInfo(package='', app_class=None, launchers=[],
                            activities=[], app_enabled=True)

    if is_binary_axml(raw):
        text = None
        if axml_to_text is not None:
            try:
                text = axml_to_text(raw)
            except Exception:
                text = None
        if text is None:
            text = _fallback_axml_to_text(raw)
        if text is None:
            return ManifestInfo(package='', app_class=None, launchers=[],
                                activities=[], app_enabled=True)
        return parse_text(text)

    return parse_text(raw.decode('utf-8', 'replace'))


# ── 极简 AXML 兜底解码（不依赖 androguard）──────────────────────────────
#
# 把 AXML 重建为「近似的文本 XML」，再交给 parse_text 用正则处理。
# 对 manifest 这种结构规整、属性值都是标识符的文件够用。
#
# ⚠️ 精度边界（如实）：
#   · 不是严格 XML 解析，属性值里若含 `>` / `"` 会破坏结构。
#     aapt2 产物的属性值都是标识符或数字，不会出现 —— 48 个真实样本验证可用。
#   · 要严格解析请传 axml_to_text 回调（如 androguard 的 AXMLPrinter）。
def _fallback_axml_to_text(raw):
    try:
        return _rebuild_xml(raw)
    except Exception:
        return None


def _rebuild_xml(raw):
    """按 START/END 事件重建嵌套的文本 XML。"""
    from scripts.lib import axml_read as A

    pool = None
    for (ct, off, hs, sz) in A.iter_chunks(raw, strict=False):
        if ct == A.RES_STRING_POOL_TYPE:
            pool = A.read_string_pool(raw, off)
            break
    if pool is None:
        return None

    out = []
    depth = 0
    for (kind, off, hs, sz, name, attrs) in _iter_elements(raw, pool, A):
        if kind == 'start':
            pieces = [name]
            for (ns, nm, rw, tp, dt) in attrs:
                an = pool[nm] if nm < len(pool) else ''
                if not an:
                    continue
                # ⚠️ 还原 android: 前缀：AXML 里命名空间是字符串池索引
                #    （样本.apk 的池里索引 99 = ".../apk/res/android"）。
                #    不还原 → 输出裸 name=，而 parse_text 的正则要 android:name=
                if ns != 0xFFFFFFFF and ns < len(pool) and _ANDROID_NS in pool[ns]:
                    an = 'android:' + an
                if tp == 0x03 and dt < len(pool):        # STRING
                    pieces.append(f'{an}="{pool[dt]}"')
                elif tp == 0x12:                          # BOOLEAN
                    pieces.append(f'{an}="{"true" if dt else "false"}"')
                elif tp == 0x10:                          # INT_DEC
                    pieces.append(f'{an}="{dt}"')
                elif tp == 0x11:                          # INT_HEX
                    pieces.append(f'{an}="0x{dt:x}"')
                else:
                    pieces.append(an)
            indent = '  ' * depth
            out.append(f'{indent}<{" ".join(pieces)}>')
            depth += 1
        else:                                             # end
            depth = max(0, depth - 1)
            indent = '  ' * depth
            out.append(f'{indent}</{name}>')
    return '\n'.join(out)


def _iter_elements(raw, pool, A):
    """产出 ('start'|'end', off, hsize, size, name, attrs)。

    axml_read 目前只有 start 事件，这里补 end —— END_ELEMENT 的结构是
    node 头(16) 之后跟 ns(4) name(4)。
    """
    for (ctype, off, hs, sz) in A.iter_chunks(raw, strict=False):
        if ctype == A.RES_XML_START_ELEMENT_TYPE:
            ns_i, name_i = struct.unpack_from('<II', raw, off + hs)
            a_start, a_size, a_count, _id = struct.unpack_from(
                '<HHHH', raw, off + hs + 8)
            name = pool[name_i] if name_i < len(pool) else ''
            attrs = []
            base = off + hs + a_start
            for k in range(a_count):
                a = base + k * a_size
                if a + 20 > len(raw):
                    break
                a_ns, a_name, a_raw = struct.unpack_from('<III', raw, a)
                _vs, _r0, a_tp = struct.unpack_from('<HBB', raw, a + 12)
                a_dt = struct.unpack_from('<I', raw, a + 16)[0]
                attrs.append((a_ns, a_name, a_raw, a_tp, a_dt))
            yield ('start', off, hs, sz, name, attrs)
        elif ctype == A.RES_XML_END_ELEMENT_TYPE:
            ns_i, name_i = struct.unpack_from('<II', raw, off + hs)
            name = pool[name_i] if name_i < len(pool) else ''
            yield ('end', off, hs, sz, name, [])
