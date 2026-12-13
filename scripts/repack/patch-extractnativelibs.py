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

    ⚠️ 本脚本的缺省语义（与 patch-debuggable **相反**，通过参数表达）：
       属性不存在 → **抛错**。因为 extractNativeLibs 是流水线自己设的
       （必然存在），不存在说明 manifest 异常；而"新增属性必须重建 AXML"
       超出本脚本职责。
    """
    return _AX.set_boolean_attr(
        path, 'extractNativeLibs', target_true=True,
        missing_is_ok=False, pool_missing_is_ok=False)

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
