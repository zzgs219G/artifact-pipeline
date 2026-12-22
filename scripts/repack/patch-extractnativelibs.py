#!/usr/bin/env python3
"""patch-extractnativelibs.py — 二进制 AXML 原位改写 extractNativeLibs(可复用基础模块)。

背景(报错五的修复,详见 docs/流程文档.md):
  apktool `d -r` 模式解包时,顶层 AndroidManifest.xml 若保持二进制(去掉
  --force-manifest),build 会原样拷回,产物才是合法 AXML。但二进制 manifest
  无法用 sed 改文本属性 —— 本脚本直接解析 AXML 的 START_ELEMENT 属性结构,
  把 <application> 的 android:extractNativeLibs 在原位从 false 改写为 true。

实现要点:
  - BOOLEAN 属性(false=0x12/data=0x00000000, true=0x12/data=0xFFFFFFFF),
    原位等尺寸改写,文件大小与所有偏移不变,无需重建字符串池。
  - 若属性不存在,在 <application> 的 attribute 数组末尾"借用"一个空闲槽位
    是不可行的(需扩容重排所有偏移),此时退化为报错退出(方案红线:
    不重建 AXML,宁可失败也不产出错包)。
  - 幂等:已是 true 时直接跳过。

用法:
    patch-extractnativelibs.py <解包目录>/AndroidManifest.xml
退出码: 0=已改写或已是 true; 1=解析失败/属性不存在等不可恢复错误
"""
import os
import struct
import sys

# ⚠️ AXML 解析走单一真相（2026-12-13：此前本文件与
# patch-debuggable / uncheck/axml_edit 各写一份，行级扫描发现 33 个重复块）
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
from scripts.lib import axml_read as _AX   # noqa: E402

# ⚠️ 2026-12-13：AXML 常量与改写逻辑已移入 scripts/lib/axml-read.py。
#    本文件不再自己解析/改写 AXML 结构（patch_manifest 是薄包装）。
STRING_POOL_UTF8_FLAG = 0x100



def patch_manifest(path):
    """把 application/extractNativeLibs 改为 true。返回 (changed, message)。

    返回 (changed: int, message: str)。文件不存在/非 AXML 抛异常。

    ⚠️ 2026-12-13：核心算法走 scripts/lib/axml-read.py 的 set_boolean_attr
       （本文件与 patch-debuggable.py 的 patch_manifest 曾行级重复 16 块，
       核心完全相同，差异只有属性名/目标值/缺省处理 —— 已全部参数化）。

    ⚠️ **2026-12-22 改：属性不存在时「补」而不是「抛错」。**
       起因：`com.yanben.App`（云端 run 50972824663）的 manifest 里
       **压根没有 extractNativeLibs** → 旧语义 `missing_is_ok=False`
       直接抛 AxmlError → 流水线终止，而那个包自身能正常安装运行。
       ⚠️ 这里**不能当作「默认值 = 不用改」跳过**：该包 targetSdk=23，
          extractNativeLibs 缺省 = **false** → 安装时 so **不解压** →
          我们刚清掉 doNotCompress（so 变压缩）→ 装了会 dlopen 失败。
       所以：原位改值走 axml-read（等尺寸）；属性/池里没有 → 走
       `uncheck/axml_edit.py` 的 `add_boolean_attr`（重建 AXML，按
       resourceId 升序插入 —— 降序会被 PackageParser 静默丢弃）。
    """
    try:
        return _AX.set_boolean_attr(
            path, 'extractNativeLibs', target_true=True,
            missing_is_ok=False, pool_missing_is_ok=False)
    except _AX.AxmlError as e:
        msg = str(e)
        # 只有「属性/池里没有」这两种才补；其它结构异常照旧上抛（红线：
        # 不重建畸形 AXML）。
        if '字符串池中无' not in msg and '不存在 extractNativeLibs' not in msg:
            raise
        _AE = _load_axml_edit()
        ch, m = _AE.add_boolean_attr(
            path, 'extractNativeLibs', True, rid=_RID_EXTRACT_NATIVELIBS)
        return (1 if ch else 0), m


# android:extractNativeLibs 的 framework resourceId（AOSP 固定值）。
# 实测对照：scripts/样本.apk 的 manifest 里该属性 rid = 0x010104ea。
_RID_EXTRACT_NATIVELIBS = 0x010104EA


def _load_axml_edit():
    """按路径加载 uncheck/axml_edit.py（它在 scripts/lib 之外 —— 二进制
    改写与 apk-common 的读取是不同风险等级，刻意不合并，见 AGENTS §2.9）。"""
    import importlib.util as _u
    p = os.path.join(_ROOT, 'scripts', 'uncheck', 'axml_edit.py')
    spec = _u.spec_from_file_location('_axml_edit', p)
    m = _u.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

def _main():
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 1
    path = sys.argv[1]
    try:
        changed, msg = patch_manifest(path)
    except (ValueError, OSError) as e:
        print(f'❌ {e}', file=sys.stderr)
        return 1
    if changed:
        print(f'✅ extractNativeLibs → true: {msg}')
    else:
        print(f'ℹ️ extractNativeLibs 已是 true,跳过: {msg}')
    return 0


if __name__ == '__main__':
    sys.exit(_main())
