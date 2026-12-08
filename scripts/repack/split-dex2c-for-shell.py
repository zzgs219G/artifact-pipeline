#!/usr/bin/env python3
"""split-dex2c-for-shell.py —— 把 dex2c 产物按「是否系统必调」分流到两个 so

═══════════════════════════════════════════════════════════════════════
背景：为什么要分流
═══════════════════════════════════════════════════════════════════════

dpt 壳原来的问题：删掉壳，业务照跑（只是 dex 变明文）→ 壳的 constructor
防御（sig_check）永不执行。

解法：让壳 so 里【装着业务的生命周期方法实现】。这样：

    系统调 onCreate（调用点是系统发起的，删不掉）
      → 方法实现只在壳 so 里
      → 必须加载壳 so
      → 壳的 constructor 跑 → 防御生效

而 nc 要保持自己的强依赖（dex2c 的 native 方法），所以不能把全部产物
都给壳 —— 必须分流。

═══════════════════════════════════════════════════════════════════════
分流判据：调用点是否由系统发起
═══════════════════════════════════════════════════════════════════════

强依赖成立的前提是「删不掉调用点」：

  · 系统发起的调用点（生命周期 / 类初始化）→ 删不掉 → 进壳
  · 业务代码里自己 invoke 的          → 能删 → 留 nc

判据表（Android 框架会主动调的生命周期方法）：

  onCreate              Activity/Service/Application/Provider
  onStart/onResume/onPause/onStop/onDestroy
  attachBaseContext     Application/Service
  onConfigurationChanged
  onNewIntent / onActivityResult / onSaveInstanceState / onRestoreInstanceState
  onBind / onUnbind / onStartCommand / onHandleIntent
  onReceive             BroadcastReceiver
  onAttach / onDetach   Fragment / Service
  onCreateView / onViewCreated / onDestroyView

  <clinit>              JVM 保证的类初始化（首次引用时必跑）
  <init>                构造方法（new 时必跑）

⚠️ 特别注意 <clinit> / <init> 的特殊地位：
   它们是 JVM 规范保证"一定会执行"的，比任何生命周期都可靠。
   任何类的 <clinit> 只要该被初始化，就一定会跑。

═══════════════════════════════════════════════════════════════════════
用法
═══════════════════════════════════════════════════════════════════════

  split-dex2c-for-shell.py <compiled_methods.txt> \\
      --shell-out shell_methods.txt \\
      --nc-out nc_methods.txt \\
      [--extra-shell-methods 正则] \\
      [--all-to nc|shell]

输出两份清单（每行一个 JNI 函数），供 protect.sh 分别拷 cpp 到两个工程。

退出码：
  0 分流完成
  2 输入不合法
"""

import argparse
import os
import re
import sys

# ── 系统必调的生命周期方法（调用点删不掉）────────────────────────────
# 保守原则：只收「Android 框架确实会主动调」的，不收业务回调。
SHELL_METHOD_NAMES = {
    # Application / Service / Activity / Provider 生命周期
    "onCreate", "onStart", "onResume", "onPause", "onStop", "onDestroy",
    "onRestart", "attachBaseContext", "onConfigurationChanged",
    "onNewIntent", "onActivityResult", "onSaveInstanceState",
    "onRestoreInstanceState", "onPostCreate", "onPostResume",
    "onWindowFocusChanged", "onLowMemory", "onTrimMemory",
    # Service
    "onBind", "onUnbind", "onRebind", "onStartCommand", "onHandleIntent",
    "onTaskRemoved", "onCreatePreferences",
    # BroadcastReceiver / ContentProvider
    "onReceive", "onReceiveAsync", "onHandleWork",
    # Fragment
    "onAttach", "onDetach", "onCreateView", "onViewCreated",
    "onDestroyView", "onViewStateRestored", "onAttachFragment",
    # JVM 保证：类初始化 / 构造
    "<clinit>", "<init>",
}

# compiled_methods.txt 每行格式：
#   Lcom/pkg/Class;methodName(Largs;)Ret
# 注意：分号后【直接】跟方法名，没有 '->'（与 dcc 的 full_name 一致）
LINE_RE = re.compile(r"^(L[^;]+;)([^(]+)(\(.*\).+)$")


def parse_line(line):
    """→ (类描述符, 方法名, 原型) 或 None"""
    m = LINE_RE.match(line)
    if not m:
        return None
    return m.group(1), m.group(2), m.group(3)


def mangle_for_jni(s):
    """与 dex2c/util.py:MangleForJni 逐字一致（已验证两个真实文件名）。"""
    out = []
    for ch in s:
        if ('A' <= ch <= 'Z') or ('a' <= ch <= 'z') or ('0' <= ch <= '9'):
            out.append(ch)
        elif ch == '.' or ch == '/':
            out.append('_')
        elif ch == '_':
            out.append('_1')
        elif ch == ';':
            out.append('_2')
        elif ch == '[':
            out.append('_3')
        else:
            out.append('_0%04x' % ord(ch))
    return ''.join(out)


def jni_symbol(line):
    """compiled_methods.txt 的一行 → JNI 符号名（不含 'Java_' 前缀以外的修饰）。
    返回 None 表示解析失败。
    """
    m = LINE_RE.match(line.strip())
    if not m:
        return None
    cls, name, proto = m.group(1), m.group(2), m.group(3)
    sig = proto[1:]
    sig = sig[:sig.find(')')]
    return 'Java_' + mangle_for_jni(cls[1:-1]) + '_' + mangle_for_jni(name) + '__' + mangle_for_jni(sig)


def filter_dynamic_register(src_text, keep_symbols):
    """从 DynamicRegister.cpp 里删掉【不在 keep_symbols 里】的方法。

    为什么必须做：dcc 生成的 DynamicRegister.cpp 把【全部】转译方法都
    extern 声明 + 放进 RegisterNatives 表。分流之后，一部分 cpp 被搬到
    壳 so，nc 这边就缺实现 → 链接期 undefined symbol。

    做法：
      · 删掉 `extern "C" ... Java_xxx(...);` 且 Java_xxx 不在 keep 里的行
      · 删掉 `{ "name", "sig", (void *)Java_xxx }` 且 Java_xxx 不在 keep 里的行
      · 修正 `RegisterNatives(clazz, arr, N)` 的 N
      · 若某 class 的方法全被删光，整段（clazz = FindClass ... RegisterNatives）
        也删掉 —— 否则会对一个没有任何方法的类做空注册（无害但多余）

    返回 (新文本, 删掉的方法数)
    """
    lines = src_text.split('\n')
    out = []
    removed = 0
    i = 0
    while i < len(lines):
        ln = lines[i]
        stripped = ln.strip()

        # ① extern 声明行
        if stripped.startswith('extern "C"') and 'Java_' in stripped:
            syms = re.findall(r'(Java_[A-Za-z0-9_]+)', stripped)
            if syms and all(sym not in keep_symbols for sym in syms):
                removed += 1
                i += 1
                continue

        # ② RegisterNatives 表项
        if stripped.startswith('{') and '(void *)Java_' in stripped:
            syms = re.findall(r'\(void \*\)(Java_[A-Za-z0-9_]+)', stripped)
            if syms and all(sym not in keep_symbols for sym in syms):
                removed += 1
                i += 1
                # 若这是表里最后一项，前一行的逗号要去掉
                if out and out[-1].rstrip().endswith(','):
                    out[-1] = out[-1].rstrip()[:-1]
                continue
            # 保留下来的项：若后面紧跟的表项被删了，本项末尾若没逗号要补
        out.append(ln)
        i += 1

    text = '\n'.join(out)

    # ③ 修正 RegisterNatives 的个数
    def fix_count(m):
        return m.group(1) + str(int(m.group(2)))
    # 先按「数组名 → 实际项数」重算，更可靠
    for arr_name in re.findall(r'env->RegisterNatives\([^,]+,\s*(\w+),\s*\d+\)', text):
        # 数该数组的项数
        block = re.search(r'const JNINativeMethod ' + arr_name + r'\[\] = \{(.*?)\};',
                          text, re.S)
        if block:
            n = len(re.findall(r'\{\s*"', block.group(1)))
            text = re.sub(r'(env->RegisterNatives\([^,]+,\s*' + arr_name + r',\s*)\d+(\))',
                          lambda mm: mm.group(1) + str(n) + mm.group(2), text)
            # 空表 → 整段注册语句删掉（RegisterNatives 传 0 个也是合法的，但没必要）
            if n == 0:
                text = re.sub(r'\s*clazz = env->FindClass\("[^"]+"\);\s*'
                              r'if \(clazz == nullptr\)\s*return[^;]+;\s*'
                              r'const JNINativeMethod ' + arr_name + r'\[\] = \{\s*\};\s*'
                              r'env->RegisterNatives\([^;]+;', '', text)
    return text, removed


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("methods_txt")
    ap.add_argument("--shell-out", required=True)
    ap.add_argument("--nc-out", required=True)
    ap.add_argument("--extra-shell-methods", default="",
                    help="额外要进壳的方法名，逗号分隔（正则不启用，按名精确匹配）")
    ap.add_argument("--all-to", choices=["nc", "shell"], default=None,
                    help="不分流，全部给某一方（排障用）")
    args = ap.parse_args()

    if not os.path.isfile(args.methods_txt):
        print("❌ 找不到 %s" % args.methods_txt, file=sys.stderr)
        return 2

    extra = set()
    if args.extra_shell_methods:
        extra = {x.strip() for x in args.extra_shell_methods.split(",") if x.strip()}

    with open(args.methods_txt, encoding="utf-8") as fp:
        lines = [ln.rstrip("\n") for ln in fp if ln.strip()]

    shell_lines, nc_lines = [], []
    unparsed = 0

    for ln in lines:
        parsed = parse_line(ln)
        if parsed is None:
            unparsed += 1
            if args.all_to is None:
                # 解析不了的一律留 nc（保守：不往壳里放没把握的东西）
                nc_lines.append(ln)
            continue
        _cls, name, _proto = parsed

        to_shell = False
        if args.all_to == "shell":
            to_shell = True
        elif args.all_to == "nc":
            to_shell = False
        else:
            to_shell = (name in SHELL_METHOD_NAMES) or (name in extra)

        (shell_lines if to_shell else nc_lines).append(ln)

    for path, data in ((args.shell_out, shell_lines), (args.nc_out, nc_lines)):
        with open(path, "w", encoding="utf-8") as fp:
            for ln in data:
                fp.write(ln + "\n")

    print("ℹ️ dex2c 产物分流：")
    print("   进壳（系统必调，调用点删不掉）: %d 个方法" % len(shell_lines))
    print("   留 nc（业务方法）            : %d 个方法" % len(nc_lines))
    if unparsed:
        print("   ⚠ 无法解析的行: %d（已归入 nc）" % unparsed)

    # 明细（最多 10 条，便于核对）
    for tag, arr in (("→ 壳", shell_lines), ("→ nc", nc_lines)):
        for ln in arr[:5]:
            print("     %s %s" % (tag, ln))
        if len(arr) > 5:
            print("     %s ...（共 %d）" % (tag, len(arr)))

    # 一条硬提醒：若壳那边一个都没有，说明分流没起作用
    if not shell_lines:
        print("⚠️ 没有任何方法进壳 —— 壳将不承载业务实现，"
              "「删壳即崩」不成立。检查 filter 是否覆盖了生命周期方法。",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
