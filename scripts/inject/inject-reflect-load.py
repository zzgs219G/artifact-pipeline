#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""inject-reflect-load.py — 第三层 so 加载兜底：直接调用 System.load + 字符串加密

⚠️ 脚本名里的 "reflect" 是 2026-12-10 的历史遗留 —— 当时确实用反射。
   2026-12-12 真机逐层验证证明反射不可用（见下），已改成直接调用。
   名字不改是为了不动 workflow input、CI 与 45 条测试。

注入的类是 com.android.support.loader.LoaderInit（中性名，见 DESC 注释）。
源文件 scripts/guard/javalink/stub-src/LoaderInit.java，smali 由 build-guard.sh 生成。

═══════════════════════════════════════════════════════════════════════
四层兜底的分工（互相独立，删任一层仍有另外三层）
═══════════════════════════════════════════════════════════════════════
  ① dex 直调   System.loadLibrary("nc")        ← inject-loadlib.py
  ② ELF 依赖   DT_NEEDED libnc.so              ← inject-needed.py
  ③ 直调加密   System.load(绝对路径)，密文      ← 本脚本
  ④ AXML 组件  Manifest 注册 ContentProvider    ← inject-provider-load.py

═══════════════════════════════════════════════════════════════════════
⚠️⚠️ 为什么是【直接调用】而不是反射（2026-12-12 真机实证）
═══════════════════════════════════════════════════════════════════════
  同一个包、同样只剩第③层，只改调用方式：

    反射调用： Load libnc.so using APEX ns com_android_art
              for caller core-oj.jar              ← 错的 ns
              → JNI_ERR from JNI_OnLoad → NativeGuard.kill() → 崩

    直接调用： Load libnc.so using class loader ns clns-10
              caller=base.apk                     ← 正确的 ns ✅

  根因：ART 按【调用栈顶的 ClassLoader】选 namespace。反射时栈顶是
  java.lang.reflect.Method（core-oj.jar 的类）→ APEX ns；直接调用时栈顶
  是本类（App 的类）→ App 的 clns-* ns → 能看到 NcLink → RegisterNatives 成功。

  ⚠️ 2026-12-10 的结论「System.load namespace 无关」是**错的** —— 那是
     nc 已被加载后的重复调用，看不出 ns 问题。别再据此改回反射。

═══════════════════════════════════════════════════════════════════════
为什么第三层能躲过静态搜索（2026-12-12 真机产物实测）
═══════════════════════════════════════════════════════════════════════
  dex 字符串池逐条比对：

    直调 loadLibrary 版： "nc" ✓  "loadLibrary" ✓  "java.lang.System" ✓
    本层（加密 + 直调）：  "nc" ✗  "loadLibrary" ✗  "java.lang.System" ✗

  密文以 byte[] 的 .array-data 形式存在，strings 扫不到。

  ⚠️ 代价（诚实记录）：直接调用 System.load 会在 dex 里留下
     `Ljava/lang/System;->load(...)` 的**方法引用**（不是字符串，
     所以上面的字符串池比对看不到）。静态扫描要反汇编才看得到 ——
     比明文弱一点，但反射在功能上不可用，功能优先。

  ⚠️ 别用 grep forName 判断本层在不在：本层已不用反射，forName 早就没了。
     判断它存在与否看类描述符 Lcom/android/support/loader/LoaderInit;。

═══════════════════════════════════════════════════════════════════════
注入点选择（2026-12-10 扩，兼容性）
═══════════════════════════════════════════════════════════════════════
  按优先级收集，**全都插**（不是二选一）：
    ① Application 的 onCreate()V（无参）—— 最早，覆盖全进程
    ② LAUNCHER Activity 的 onCreate(Bundle;)V

  为什么要 Application：只有 Activity 时，若 App 走「先 Application →
    延迟创 Activity」的路径（闪屏/后台服务），第③层要等到 Activity 创建
    才执行。Application 更早。

  ⚠️ 为什么不用 attachBaseContext：那时 ApplicationInfo 可能还没就绪，
    取 nativeLibraryDir 有风险（LoaderInit 靠它拼绝对路径）。

═══════════════════════════════════════════════════════════════════════
⚠️ 三条纪律
═══════════════════════════════════════════════════════════════════════
  ① **绝不手写 smali**。LoaderInit.smali 由 build-guard.sh 从 .java
     编译产出。手写 smali 的真机事故见 build-guard.sh 头注（汇编器不校验
     实参个数，只有 dalvik verifier 会 → VerifyError → 类加载失败）。
  ② **不改现有两层**。本脚本只新增类 + 插 invoke-static。
  ③ **幂等**。目标方法已有本调用时跳过。

═══════════════════════════════════════════════════════════════════════
用法
═══════════════════════════════════════════════════════════════════════
    inject-reflect-load.py <解包目录> [--apk <原APK>] [--dry-run]

退出码：0 = 成功或幂等跳过；2 = 找不到注入点（调用方决定是否 fatal）
"""
import argparse
import importlib.util
import os
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_STUB_DIR = os.path.join(_HERE, '..', 'guard', 'javalink', 'stub-src')
STUB_SMALI = os.path.normpath(os.path.join(_STUB_DIR, 'LoaderInit.smali'))

# ⚠️ 类名必须中性：实测 Lcom/nc/loader/ReflectLoad; 里的 "nc" 会留在 dex
# 字符串池里（`grep nc` 直接命中）。改用 AndroidX 风格的包名后 0 命中。
DESC = 'Lcom/android/support/loader/LoaderInit;'
CLASS_PATH = 'com/android/support/loader/LoaderInit'
CLASS_FILE = 'com/android/support/loader/LoaderInit.smali'

# 方法签名（LoaderInit.load 需要 Context 才能取 nativeLibraryDir）
SIG = 'Landroid/content/Context;'
CALL = f'invoke-static {{p0}}, {DESC}->load({SIG})V'

# 注入点：Application.onCreate()V（无参） + Activity.onCreate(Bundle;)V（带参）
# 两者 p0 都是 this，本身是 Context —— 零额外寄存器
#
# ⚠️ 这两个正则**从 lib-smali 的 METHOD_HDR_RE 派生**，不自己写：
#    原先各写一份 `^\\.method\\s[^\\n]*\\bonCreate...`，与 lib-smali 的
#    解析规则迟早分叉（比如遇到 `.method public onCreate (…)` 中间多空格）。
#    现在统一用 `METHOD_HDR_RE + parse_method_header` 判名字，见 _find_method()。
_ONCREATE_APP_NAME = 'onCreate'
_ONCREATE_APP_PROTO = '()V'
_ONCREATE_ACT_PROTO = '(Landroid/os/Bundle;)V'


# ── 依赖加载：统一走 scripts/lib/lib-loader.py（2026-12-10 去重）──────
# ⚠️ 加载器无法自举，这几行是**唯一允许的重复**（详见 lib-loader.py 文末）。
#    ⚠️ 必须先定义函数再调用（Python 执行到赋值那行时函数得存在）。
def _load_by_path_bootstrap(path):
    """把 lib-loader.py 自身加载进来（它不能用自己加载自己）。"""
    spec = importlib.util.spec_from_file_location('lib_loader', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_LIB_LOADER = _load_by_path_bootstrap(
    os.path.join(_HERE, '..', 'lib', 'lib-loader.py'))

# smali 文本原语（方法头解析 / 方法体切分）的单一真相
_LIB_SMALI = _LIB_LOADER.import_by_path(
    'lib_smali', os.path.join(_HERE, '..', 'lib', 'lib-smali.py'))


def _inject_loadlib():
    return _LIB_LOADER.import_by_path(
        'inject_loadlib', os.path.join(_HERE, 'inject-loadlib.py'))


def _load_dex_capacity():
    return _LIB_LOADER.import_by_path(
        'dex_capacity', os.path.join(_HERE, '..', 'repack', 'dex-capacity.py'))


def find_smali_by_class(decompiled_dir, desc):
    """desc(Lcom/a/B;) → smali 文件路径。委托给 inject-javacheck.find_smali_file。

    ⚠️ 不复写：本仓库同一功能已有 4 份实现（inject-loadlib / inject-javacheck /
    uncheck/inject），再加一份就是第 5 份。每份都要同步 SMALI_DIR_RE 与
    「多 dex 目录」的处理方式，迟早分叉（报错七就是这么来的）。
    inject-javacheck 那份最简洁（顶层 listdir + 共享正则），直接复用。
    """
    return _load_javacheck().find_smali_file(decompiled_dir, desc)


def _load_javacheck():
    return _LIB_LOADER.import_by_path(
        'inject_javacheck', os.path.join(_HERE, '..', 'guard', 'javalink',
                                         'inject-javacheck.py'))


def find_app_class(decompiled_dir):
    """从 Manifest 找 android:name 的 Application 类（smali 描述符）。找不到返回 None。

    为什么需要：Application.onCreate 比 Activity 早，是更好的注入点。
    但很多 App 不写自定义 Application（用默认的 android.app.Application），
    那就只能退到 Activity。

    ⚠️ 复用 inject-javacheck.py 的 parse_manifest（单一真相）：
      它已经处理了 AXML/文本两种 manifest、`android:name=".Foo"` 补全包名、
      `<application>` 属性跨行等情况。自己再写一份必然分叉
      （本仓库的既有纪律：同类解析不得抄多份）。
    """
    # ⚠️ 不 catch 宽泛异常（2026-12-10 教训）：
    #    上一版在这里 `except Exception: return None`，而我误用了不存在的
    #    API（parse_manifest 在 inject-loadlib 里根本没有，它在 javacheck 里）
    #    → AttributeError 被吞 → 永远找不到 Application → **静默降级到
    #    Activity**，日志上看不出任何异常。
    #    现在让异常冒出来：真的解析失败时构建会红，而不是悄悄少覆盖一个点。
    jc = _load_javacheck()
    info = jc.parse_manifest(decompiled_dir)
    return info.get('app_class')          # 没有自定义 Application 时是 None（正常）


def _find_method(content, name: str, proto: str):
    """按 (方法名, 签名) 找方法，返回 (header_match, body_start, body_end) 或 None。

    ⚠️ 用 lib-smali 的 METHOD_HDR_RE + iter_methods，不自己写正则：
      原先用 `^\\.method\\s[^\\n]*\\bonCreate\\s*\\(...`，遇到
      `.method public onCreate (Landroid/os/Bundle;)V`（名字与括号间有空格）
      或修饰符顺序变化就会漏。lib-smali 的解析器已在 6934 个真实 smali /
      32539 个方法上全量验证过。
    """
    for hm, s, e in _LIB_SMALI.iter_methods(content):
        hdr = content[hm.start():hm.end()]
        info = _LIB_SMALI.parse_method_header(hdr)
        if info and info['name'] == name and info['proto'] == proto:
            return hm, s, e
    return None


def _proto_reg_count(proto: str) -> int:
    """proto 里占几个寄存器（long/double 算 2）。例：'(I)V' → 1, '(JD)V' → 3。"""
    inner = proto[proto.find('(') + 1:proto.rfind(')')]
    n, i = 0, 0
    while i < len(inner):
        c = inner[i]
        if c == '[':
            # 数组：跳到基本类型，整体算 1
            while i < len(inner) and inner[i] == '[':
                i += 1
            i += 1
            n += 1
        elif c == 'L':
            j = inner.find(';', i)
            i = (j + 1) if j >= 0 else len(inner)
            n += 1
        elif c in 'JD':
            i += 1
            n += 2
        else:
            i += 1
            n += 1
    return n


def _inject_into_method(content, name: str, proto: str, desc):
    """往匹配到的方法体【每一个 return-void 之前】插 invoke-static。

    ⚠️ 为什么插 return 前而不是方法开头（2026-12-10 用户指出）：
      第①层（inject-loadlib）已经插在开头了。两层紧挨着放，逆向者一眼
      看到「连续两条 invoke-static，其中一条调莫名其妙的 LoaderInit」。

    ⚠️ 为什么是【每一个】return 而不是最后一个（2026-12-10 真机踩过）：
      Compose 的 onCreate 有多条返回路径：
        :goto_1  if-eqz v0, :cond_3
                 ... return-void      ← 路径 A：Compose 已初始化，提前返回
        :cond_3  ... return-void      ← 路径 B
      只插最后一个 → 走路径 A 时永不执行 → 第③层等于不存在。
      表现极具迷惑性：删掉第①层后**反而不崩**（因为 nc 压根没加载）。

    ⚠️⚠️ 2026-12-11 真机 VerifyError（简盒 2.1.3）：**不能用 p0**。
      旧实现直接插 `invoke-static {p0}, LoaderInit->load(Context)V`，
      注释里写着「p0 就是 this，本身是 Context」—— 那个假设**只在方法开头成立**。

      实测反例（com.xixin.box.xiApplication.onCreate）方法末尾：
          sget-object p0, Lcom/.../AppLogger;->INSTANCE:...   ← p0 被改成 AppLogger
          invoke-virtual {p0, v0}, Lcom/.../AppLogger;->i(...)V
          invoke-static {p0}, Lcom/.../LoaderInit;->load(Context;)V   ← 我们插的
          return-void
      dalvik verifier 报：
          [0x105] register v6 has type Reference: AppLogger
                  but expected Reference: android.content.Context
      （.registers 7 + 无参数 → p0 就是 v6）
      → 类加载失败 → FATAL EXCEPTION → 启动即崩。

      修法：方法**开头**把 this 存进一个新增的局部寄存器，return 前用它。
        · `.locals N` → 改成 `.locals N+1`，新寄存器 = vN（p 的编号不变，
          因为 .locals 语义下 p 从末尾倒推，增 locals 不影响 p 编号）
        · `.registers N` → 改成 `.registers N+1`，新寄存器 = vN，
          但 **p 的编号会整体 +1**！方法体里所有 pX 引用都会错位。
          所以 .registers 形态【跳过不插】—— 与 inject-loadlib 的既有纪律一致
          （那边注释：「零局部方法跳过不插 —— 若给 .registers +1，参数寄存器
          在末尾、编号会全体平移，方法体里用 v 别名引用参数的指令全部错位」）。
          baksmali 产出的 onCreate 绝大多数是 .locals 形态，跳过率极低。

    返回 (新内容, 状态)。
    """
    found = _find_method(content, name, proto)
    if found is None:
        return content, 'no-method'
    hm, body_start, body_end = found
    hdr_text = content[hm.start():hm.end()]
    body = content[body_start:body_end]
    if f'{desc}->load({SIG})V' in body:
        return content, 'already'

    rets = [mm for mm in re.finditer(r'^([ \t]*)return-void[ \t]*$', body, re.M)]
    if not rets:
        return content, 'no-return'

    # ── 分配一个新局部寄存器存 this ────────────────────────────────
    lines = body.split('\n')
    regs = _LIB_SMALI.find_regs_line(lines)
    if regs is None:
        return content, 'no-registers'
    reg_line, kind, n = regs

    # ⚠️ 两种形态都 +1，新寄存器都是 vN：
    #   · `.locals N`  → vN 是新的局部（p 从末尾倒推，增 locals 不影响 p 编号）
    #   · `.registers N` → vN 是新的局部；p 编号整体 +1，但**smali 里参数
    #     寄存器是字面写 `p0`/`p1` 的**（baksmali 不写 v6），所以方法体里
    #     原有的 pX 引用语义不变，一行都不用改。
    #     （实测确认：xiApplication.onCreate 的 `.registers 7` + 无参 →
    #      p0 = v6，与 verifier 报的「v6 has type AppLogger」完全对上。）
    # ⚠️⚠️ 新寄存器必须落在【局部区】，不能是 vN。
    #
    # 反例（第一版实现踩的）：`.registers 7` → 8 后取 v7 当新寄存器，
    # 而 .registers 语义下 p0 = v(N-P) = v(8-1) = v7 —— **v7 就是 p0**！
    # 于是 `move-object v7, p0` 汇编后变成 `move-object p0, p0`（空操作），
    # return 前那条仍读到被覆盖的 p0 → verifier 照样报错。
    #
    # 正确：新寄存器取 v(N-1)（+1 之后的最后一个【局部】），它在 p 区之前。
    #   .registers N, P 个参数 → 局部区是 v0..v(N-P-1)，p 区是 v(N-P)..v(N-1)
    #   +1 后 → 局部区 v0..v(N-P)，取 v(N-P) 即最后一个局部
    # 参数寄存器个数（含 this）：非 static 方法有 this
    is_static = ' static ' in f' {hdr_text} '
    params = _proto_reg_count(proto) + (0 if is_static else 1)

    # ⚠️⚠️ 新寄存器必须落在【局部区】，不能取 vN。
    # 反例（第一版踩的）：`.registers 7` → 8 后取 v7 当新寄存器，
    # 而 .registers 语义下 p0 = v(N-P) = v(8-1) = v7 —— **v7 就是 p0**！
    # `move-object v7, p0` 汇编后变成 `move-object p0, p0`（空操作），
    # return 前那条仍读到被覆盖的 p0 → verifier 照样报错。
    # （实测：反汇编后看到 `move-object p0, p0` 才发现。）
    #
    # 正确：取 +1 之后的【最后一个局部】。
    #   .registers N → 局部区 v0..v(N-P-1)；+1 后局部区扩到 v(N-P)
    #   → 新寄存器 = v(N-P)
    # ⚠️ 两种形态的公式【不同】，别混：
    #   · `.locals N`   → 局部寄存器就是 v0..v(N-1)，p 从 vN 起
    #                     → +1 后新局部 = vN
    #   · `.registers N`→ 局部是 v0..v(N-P-1)，p 从 v(N-P) 起
    #                     → +1 后新局部 = v(N-P)
    #                     ⚠️ 这里绝不能取 vN —— .registers 语义下
    #                     p0 = v(N-P)，而 N+1 时 vN 恰好等于新 p0 之前的
    #                     最后一格…… 实测更坑：`.registers 7`+1=8 时
    #                     p0 = v7，取 v7 等于取 p0（第一版踩的就是这个，
    #                     反汇编看到 `move-object p0, p0` 才发现）。
    if kind == 'locals':
        new_local_idx = n            # .locals N → 新局部 vN
    else:
        new_local_idx = n - params   # .registers N → 新局部 v(N-P)
    if new_local_idx <= 0:
        return content, 'no-local-register'
    new_reg = f'v{new_local_idx}'
    lines[reg_line] = lines[reg_line].replace(
        f'.{kind} {n}', f'.{kind} {n + 1}', 1)
    # 在寄存器声明行之后立即存 this（此时 p0 一定还是 this）
    save_insn = f'    move-object {new_reg}, p0'
    lines.insert(reg_line + 1, save_insn)
    body2 = '\n'.join(lines)

    # 重新定位 return（插入一行后偏移全变了，必须重扫）
    rets2 = [mm for mm in re.finditer(r'^([ \t]*)return-void[ \t]*$', body2, re.M)]
    call = f'invoke-static {{{new_reg}}}, {DESC}->load({SIG})V'
    new_body = body2
    for mm in reversed(rets2):
        indent = mm.group(1)
        new_body = (new_body[:mm.start()] + f'{indent}{call}\n'
                    + new_body[mm.start():])
    return (content[:body_start] + new_body + content[body_end:],
            f'appended x{len(rets2)} (this→{new_reg})')


def install_class(decompiled_dir, apk_path=None):
    """把 LoaderInit.smali 落到合适的 smali 目录。返回落点。

    ⚠️ 落点选择复用 dex-capacity.pick_target_dir，不自己挑「序号最大」：
      序号最大 ≠ 最空。真实大型包 classes.dex 常贴顶（65519/65536），
      随手塞进去会炸 "Unsigned short value out of range: 65536"
      （报错五十九）。pick_target_dir 会读 dex header 的真实方法数。
    """
    if not os.path.isfile(STUB_SMALI):
        raise SystemExit(f'❌ 缺 {STUB_SMALI}\n'
                         f'   先跑 scripts/guard/javalink/build-guard.sh 生成')
    # 本类很少方法（约 4 个），need_methods 给 8 留余量。
    # ⚠️ 不 catch 宽泛异常：pick_target_dir 失败说明解包目录异常，
    #    静默降级到「序号最大」正是报错五十九（classes.dex 贴顶 → 回编炸）
    #    的成因。让它红。
    dc = _load_dex_capacity()
    target_dir = dc.pick_target_dir(decompiled_dir, 8, apk_path)
    target_root = os.path.join(decompiled_dir, target_dir)

    dst_dir = os.path.join(target_root, os.path.dirname(CLASS_FILE))
    os.makedirs(dst_dir, exist_ok=True)
    dst = os.path.join(dst_dir, os.path.basename(CLASS_FILE))
    with open(STUB_SMALI, encoding='utf-8') as fp:
        src = fp.read()
    with open(dst, 'w', encoding='utf-8') as fp:
        fp.write(src)
    return dst


def do_inject(decompiled_dir, apk_path=None, dry_run=False):
    """返回 (状态dict, 是否成功插到至少一处)。"""
    il = _inject_loadlib()
    launchers = il.find_launcher_classes(decompiled_dir)
    app_cls = find_app_class(decompiled_dir)

    # 收集候选：Application 优先（更早），再 LAUNCHER
    targets = []          # [(desc, 方法名, 签名, 说明)]
    if app_cls:
        targets.append((app_cls, _ONCREATE_APP_NAME, _ONCREATE_APP_PROTO, 'Application'))
    for c in launchers:
        targets.append((c, _ONCREATE_APP_NAME, _ONCREATE_ACT_PROTO, 'Activity'))

    if not targets:
        return {'error': '未找到 Application 或 LAUNCHER Activity'}, False

    result = {}
    if not dry_run:
        dst = install_class(decompiled_dir, apk_path)
        result['class_installed'] = os.path.relpath(dst, decompiled_dir)
    else:
        result['class_installed'] = '(dry-run 不落盘)'

    any_ok = False
    for desc, mname, mproto, kind in targets:
        path = find_smali_by_class(decompiled_dir, desc)
        if not path:
            result[f'{desc}({kind})'] = 'missing'
            continue
        with open(path, encoding='utf-8') as fp:
            content = fp.read()
        content, st = _inject_into_method(content, mname, mproto, DESC)
        result[f'{desc}({kind})'] = st
        if st.startswith('appended') or st == 'already':
            any_ok = True
        if not dry_run and st.startswith('appended'):
            with open(path, 'w', encoding='utf-8') as fp:
                fp.write(content)
    return result, any_ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('decompiled_dir')
    ap.add_argument('--apk', default=None,
                    help='原 APK（给 dex-capacity 读真实方法数决定落点）')
    ap.add_argument('--dry-run', action='store_true')
    args = ap.parse_args()

    result, ok = do_inject(args.decompiled_dir, args.apk, args.dry_run)
    for k, v in result.items():
        print(f'  {k}: {v}')
    if 'error' in result:
        print(f'❌ {result["error"]}', file=sys.stderr)
        return 2
    if not ok:
        print('❌ 没有任何注入点成功（Application 与 Activity 都插不上）',
              file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
