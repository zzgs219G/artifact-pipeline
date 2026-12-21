#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""apk-common.py — APK 解包目录操作的单一真相（smali 目录定位 / 类文件查找 / AXML 解析）

═══════════════════════════════════════════════════════════════════════
为什么需要这个模块（2026-12-13）
═══════════════════════════════════════════════════════════════════════
同一段逻辑在多个注入器里各写一份，改一处必须 grep 全仓库：

    SMALI_DIR_RE        6 份（inject-loadlib / dex-capacity / inject-javacheck /
                        uncheck.inject / uncheck.run + 2 处别名引用）
                        inject-javacheck.py:70 的注释自己写着
                        「与 inject-loadlib/mark-native 同源, 改动须 grep 三处」
    find_smali_file     4 份（inject-loadlib / inject-javacheck /
                        uncheck.inject / mark-native 的 find_smali_files）
    AXML → 文本样板     3 处各自 import AXMLPrinter 再 .get_xml().decode()

这不是"多写几行"的问题，是**正确性问题**：`smali/` 的命名规则由 apktool
决定（`smali` → classes.dex，`smali_classes2` → classes2.dex），任何一处
漏了 `smali_classes10` 这种两位数编号，就会「注入成功但产物里找不到类」，
而错误表现是构建绿 + 运行时 UnsatisfiedLinkError。

═══════════════════════════════════════════════════════════════════════
API
═══════════════════════════════════════════════════════════════════════
    SMALI_DIR_RE                       匹配 smali / smali_classesN 目录名
    iter_smali_dirs(decompiled_dir)    → 按 apktool 生成顺序列出 smali 目录名
    smali_dir_to_dex_name(dir_name)    → smali_classes5 → classes5.dex
    find_smali_file(decompiled_dir, desc)  → 类描述符 → .smali 绝对路径或 None
    read_manifest_text(decompiled_dir)     → manifest 文本（二进制 AXML 自动转）

═══════════════════════════════════════════════════════════════════════
⚠️ 与其他模块的边界
═══════════════════════════════════════════════════════════════════════
· `dex-capacity.py` 仍保有自己那份 SMALI_DIR_RE 的**副本**直到下次重构 ——
  它同时服务于「选落点」这个更复杂的判断，不是单纯的正则复用。
· `axml_edit.py` 是**二进制改写**（写回），本模块只做**读取**。
  两者不合并：读写是不同风险等级，混在一起容易误用。
· `lib-dex.py` 是 dex 二进制解析，本模块是**文件系统层面**的目录/文件定位。
"""
import os
import re

# smali 目录名：apktool 的固定规则（smali → classes.dex，
# smali_classes2 → classes2.dex，…，smali_classes17 → classes17.dex）。
# ⚠️ 必须支持两位数编号：大型包拆到 smali_classes1x 很常见，
#    写成 `_classes\d?` 会让 smali_classes10 之后的目录全部漏掉。
SMALI_DIR_RE = re.compile(r'^smali(?:_classes\d+)?$')


def iter_smali_dirs(decompiled_dir):
    """列出解包目录下的 smali* 目录名（不含路径前缀），按名字排序。

    排序规则与 apktool 生成 dex 的顺序一致（smali 最先，然后 classes2/3/...），
    但这个顺序**不影响正确性** —— find_smali_file 会遍历全部目录。
    """
    try:
        names = os.listdir(decompiled_dir)
    except OSError:
        return []
    dirs = [n for n in names if SMALI_DIR_RE.match(n)
            and os.path.isdir(os.path.join(decompiled_dir, n))]

    def _key(n):
        if n == 'smali':
            return 1
        m = re.match(r'^smali_classes(\d+)$', n)
        return int(m.group(1)) if m else 10 ** 9

    return sorted(dirs, key=_key)


def smali_dir_to_dex_name(dir_name):
    """smali 目录名 → apktool 会生成的 dex 文件名（与 ApkBuilder 逐字对齐）。

    `smali` → `classes.dex`；`smali_classes5` → `classes5.dex`。
    非法输入抛 ValueError（而不是返回 None）—— 调用方拿它当文件名用，
    静默返回 None 会导致「写到名为 None 的文件」这种不可查的 bug。
    """
    if dir_name == 'smali':
        return 'classes.dex'
    if dir_name.startswith('smali_'):
        return dir_name.split('_', 1)[1] + '.dex'
    raise ValueError(f'不是 smali 目录名: {dir_name!r}')


def normalize_desc(desc):
    """补齐类描述符的结尾分号。**不剥分号**（剥错会多去掉一个字符）。

    ⚠️ 历史 bug：曾用 `class_name[1:-1]` 去 L 和 ;，
       传入无分号的 `Lcom/deep/D` 时会变成 `com/deep/` —— 永远找不到文件。
       所以这里只保证**有**分号，剥分号由 _desc_to_rel 用切片做且已校验。
    """
    if not desc:
        return desc
    return desc if desc.endswith(';') else desc + ';'


def _desc_to_rel(desc):
    """`Lcom/demo/B;` → `com/demo/B.smali`。非法描述符返回 None。"""
    if not desc.startswith('L') or not desc.endswith(';') or len(desc) < 3:
        return None
    return desc[1:-1] + '.smali'


def find_smali_file(decompiled_dir, desc):
    """按类描述符在解包目录里找 .smali 文件，返回绝对路径或 None。

    覆盖 smali / smali_classes2 / ... / smali_classesN 全部目录。
    desc 允许不带结尾分号（自动补）。
    """
    rel = _desc_to_rel(normalize_desc(desc))
    if rel is None:
        return None
    for d in iter_smali_dirs(decompiled_dir):
        p = os.path.join(decompiled_dir, d, rel)
        if os.path.isfile(p):
            return p
    return None


# ── AXML 读取 ─────────────────────────────────────────────────────────

def read_manifest_text(decompiled_dir, load_axml_printer=None):
    """读 AndroidManifest.xml 的**文本形式**。

    · 文本 XML（apktool 完整解包，无 -r）→ 原样返回
    · 二进制 AXML（apktool -r，或未解包的原始文件）→ 用 AXMLPrinter 转文本

    返回 None 表示「读不到 / 解析失败」——调用方据此决定是跳过还是红。

    load_axml_printer: 可选的 AXMLPrinter 获取函数。不同调用方对
      "从哪 import androguard" 的约定不同（有的走 tools/Dex2C，有的走
      lib-loader 的路径加载），所以这里不硬编码 import 方式，
      由调用方传入 `lambda: AXMLPrinter`。传 None 时按默认方式尝试。
    """
    path = os.path.join(decompiled_dir, 'AndroidManifest.xml')
    if not os.path.isfile(path):
        return None
    try:
        with open(path, 'rb') as fp:
            raw = fp.read()
    except OSError:
        return None
    if len(raw) < 8:
        return None

    if raw[:4] != b'\x03\x00\x08\x00':          # 文本 XML
        return raw.decode('utf-8', 'replace')

    # ⚠️ 2026-12-21：默认改走 `scripts/lib/manifest.py` 的 `axml_to_text`
    #    （纯 stdlib）。原先是 `androguard AXMLPrinter` —— 它依赖 lxml
    #    （Termux 常缺，见报错六）。`load_axml_printer` 参数保留（调用方兼容）。
    try:                                        # 二进制 AXML
        if load_axml_printer is not None:
            printer = load_axml_printer()
            out = printer(raw).get_xml()
            return out.decode('utf-8', 'replace') if isinstance(out, bytes) else str(out)
    except Exception:
        return None
    try:
        from scripts.lib import manifest as _manifest_mod
        return _manifest_mod.axml_to_text(raw)
    except Exception:
        return None

# ── androguard 供应目录（dex2c.zip 幂等解压）──────────────────────────
#
# 2026-12-13 合并：此前 inject-loadlib / make-filter-from-apk /
# inject-javacheck 各写一份（3 份，逻辑完全相同 —— "换个调用方答案一样"，
# 属该统一的类型）。
#
# ⚠️ 与「刻意不统一」的区别：find_smali_file 有 5 份但**语义不同**
#    （容错无分号 / 全树遍历 / 生成器），那是必要策略差异，不合并。
#    判据只有一条：**换个调用方，答案是否完全一样**。

def ensure_dcc_dir(ag_dir):
    """androguard 供应目录缺失时从 ../dex2c.zip 幂等解压，返回该目录。

    ag_dir: androguard 所在目录（各调用方算出的 _AG_DIR / DCC_DIR）。
    ⚠️ 为什么由调用方传入而不是算死：不同脚本相对仓库根的层级不同，
       硬编码会算错 —— 这正是原来 3 份副本各自的 _AG_DIR 差异来源。

    失败抛 FileNotFoundError（**不返回 None**）—— 这不是"可选依赖"，
    缺了就必须红（与 lib-loader.py 的 fail-fast 纪律一致）。
    """
    dcc_dir = os.path.abspath(ag_dir)
    probe = os.path.join(dcc_dir, 'androguard', 'core', 'bytecodes', 'apk.py')
    if os.path.isfile(probe):
        return dcc_dir

    ag_zip = os.path.normpath(os.path.join(dcc_dir, '..', 'dex2c.zip'))
    if not os.path.isfile(ag_zip):
        raise FileNotFoundError(f'dex2c 分发包缺失: {ag_zip}')
    import zipfile
    os.makedirs(os.path.dirname(dcc_dir), exist_ok=True)
    with zipfile.ZipFile(ag_zip) as zf:
        zf.extractall(os.path.dirname(dcc_dir))
    if not os.path.isfile(probe):
        raise FileNotFoundError(f'dex2c.zip 解压后缺 androguard: {dcc_dir}')
    return dcc_dir

# ── smali 类文件落盘（2026-12-13 合并）──────────────────────────────
#
# 此前 inject-direct-load / inject-provider-load 各写一份 install_class，
# 结构逐行相同（只有类文件路径与 need 不同）。行级扫描测到 6 个重复块。
# 判据「换个调用方答案是否一样」→ 一样（抽出来只多两个参数）→ 该统一。

def install_smali_class(decompiled_dir, stub_smali, class_file,
                        need_methods, apk_path=None, pick_target_dir=None):
    """把 stub_smali 落进 dex 容量允许的某个 smali 目录，返回目标路径。

    Args:
        decompiled_dir:   apktool 解包目录
        stub_smali:       源 smali 路径（build-guard.sh 生成）
        class_file:       目标相对路径，如 'com/android/support/loader/X.smali'
        need_methods:     本类占用的方法数（给 dex-capacity 选落点用）
        apk_path:         原 APK（让 dex-capacity 读真实方法数）
        pick_target_dir:  选落点的函数（默认从 dex-capacity 动态加载）

    Raises:
        SystemExit: stub_smali 不存在（提示先跑 build-guard.sh）

    ⚠️ 为什么 need_methods 由调用方传：LoaderInit 约 30 个方法、
       ProviderInit 约 8 个 —— 给多了会误判「装不下」，给少了会撑爆 dex。
    """
    if not os.path.isfile(stub_smali):
        raise SystemExit(f'❌ 缺 {stub_smali}\n'
                         f'   先跑 scripts/guard/javalink/build-guard.sh 生成')

    if pick_target_dir is None:
        # 延迟到调用点提供：lib 层不依赖 dex-capacity（那是上层模块）
        raise ValueError('install_smali_class 需要 pick_target_dir 参数')

    target_dir = pick_target_dir(decompiled_dir, need_methods, apk_path)
    target_root = os.path.join(decompiled_dir, target_dir)
    dst_dir = os.path.join(target_root, os.path.dirname(class_file))
    os.makedirs(dst_dir, exist_ok=True)
    dst = os.path.join(dst_dir, os.path.basename(class_file))
    with open(stub_smali, encoding='utf-8') as fp:
        src = fp.read()
    with open(dst, 'w', encoding='utf-8') as fp:
        fp.write(src)
    return dst

# ── 注入器 CLI 的公共参数（2026-12-13 合并）──────────────────────────
#
# inject-direct-load / inject-provider-load 的 argparse 逐行相同
# （行级扫描测到 2 个重复块）：都是「解包目录 + 可选 --apk + --dry-run」。
# 判据「换个调用方答案是否一样」→ 一样 → 该统一。
#
# ⚠️ **不合并它们的 main()**：两个注入器的后续流程不同
#    （一个插 System.load、一个注册 Provider），只统一参数定义。

def build_inject_parser(description):
    """构造注入器通用的命令行解析器。

    三个参数在四层注入器里语义一致：
        decompiled_dir  apktool 解包目录（位置参数）
        --apk           原 APK 路径；给 dex-capacity 读**真实**方法数决定落点
                        （不给则回落到「扫 .method × 1.25」的保守估算）
        --dry-run       只报状态不落盘

    Args:
        description: 各注入器自己的说明（会显示在 --help 顶部）
    """
    import argparse
    ap = argparse.ArgumentParser(description=description)
    ap.add_argument('decompiled_dir')
    ap.add_argument('--apk', default=None,
                    help='原 APK（给 dex-capacity 读真实方法数决定落点）')
    ap.add_argument('--dry-run', action='store_true')
    return ap
