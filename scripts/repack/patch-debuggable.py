#!/usr/bin/env python3
"""patch-debuggable.py — 二进制 AXML 原位改写 android:debuggable（强制 false）。

背景（2026-10-29 外部实测报告 §三 3.2 的直接修复）：
  报告原文："debuggable=true + extractNativeLibs=true → so 落盘可直接替换、
  可 run-as 读写应用目录。虽然后续校验会拦，但给了攻击者替换+观察的便利。"

  实测确认该问题存在：测试 APK 的 Manifest 里 debuggable=true。
  release 产物必须是 false —— 否则：
    · `run-as <pkg>` 可进入应用私有目录、读写、dump 内存
    · 调试器可直接 attach（绕过我们那套 ptrace/PR_SET_DUMPABLE 的前提）
    · `adb shell am set-debug-app` 等工具链全线可用

⚠️ 与 patch-extractnativelibs.py 的关键差异：属性**可能不存在**。
  extractNativeLibs 是流水线自己设的（必然存在），而 debuggable 是原 App
  可写可不写 —— AXML 里没有该属性时，其语义就是"false"（Android 默认值）。
  因此本脚本在"属性不存在"时返回【成功且无需改写】，而不是报错。
  这与 extractNativeLibs 的处置相反，原因就在这里：两者缺省语义不同。

  反例（为什么不能照抄）：若照搬"属性不存在即报错"，绝大多数正常 App
  都会构建失败 —— 因为它们本来就不写 debuggable。

实现：
  - BOOLEAN 属性（type=0x12）原位等尺寸改写 data 字段，不重建 AXML、
    不改任何偏移，文件大小不变。
  - 幂等：已是 false 直接跳过。

用法：
    patch-debuggable.py <解包目录>/AndroidManifest.xml
退出码: 0=已改写 / 已是 false / 属性不存在（三者都算成功）
        1=解析失败或类型异常（不可恢复）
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
    """把 application/debuggable 强制改为 false。返回 (changed, message)。

    返回 (changed: int, msg: str)。属性不存在时 changed=0 且不算错误。

    ⚠️ 2026-12-13：核心算法走 scripts/lib/axml-read.py 的 set_boolean_attr。

    ⚠️ 本脚本的缺省语义（与 patch-extractnativelibs **相反**，通过参数表达）：
       debuggable 是原 App 可写可不写的属性，**未设置时 Android 默认就是
       false**，所以"不存在"应当**成功返回**而不是报错。
       照搬 extractNativeLibs 的行为会让绝大多数正常 App 构建失败。
    """
    return _AX.set_boolean_attr(
        path, 'debuggable', target_true=False,
        missing_is_ok=True, pool_missing_is_ok=True)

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
        print(f'✅ debuggable → false: {msg}')
    else:
        print(f'ℹ️ debuggable 无需改写: {msg}')
    return 0


if __name__ == '__main__':
    sys.exit(_main())
