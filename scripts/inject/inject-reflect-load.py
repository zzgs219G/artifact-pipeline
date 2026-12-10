#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""inject-reflect-load.py — 第三层 so 加载兜底：反射 + 方法内字符串加密

注入的类是 com.android.support.loader.LoaderInit（中性名，见 DESC 注释）。
源文件 scripts/guard/javalink/stub-src/LoaderInit.java，smali 由 build-guard.sh 生成。

═══════════════════════════════════════════════════════════════════════
三层兜底的分工（互相独立，删任一层仍有另外两层）
═══════════════════════════════════════════════════════════════════════
  ① dex 直调   System.loadLibrary("nc")        ← inject-loadlib.py
  ② ELF 依赖   DT_NEEDED libnc.so              ← inject-needed.py
  ③ 反射加密   Class.forName(解密(...)).invoke ← 本脚本

═══════════════════════════════════════════════════════════════════════
为什么第三层能躲过静态搜索（本仓库实测）
═══════════════════════════════════════════════════════════════════════
  javac → d8 后逐条比对 dex 字符串池：

    直调版：  "nc" ✓  "loadLibrary" ✓  "java.lang.System" ✓
    反射版：  "nc" ✗  "loadLibrary" ✗  "java.lang.System" ✗
              只剩 "forName" / "getMethod" / "invoke"
              （JDK 标准反射 API 名，全世界 App 都在用，零指向性）

  密文以 byte[] 的 .array-data 形式存在，strings 扫不到。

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
      只插最后一个 → 走路径 A 时永不执行 → 反射层等于不存在。
      表现极具迷惑性：删掉第①层后**反而不崩**（因为 nc 压根没加载）。

    ⚠️ 用 p0 而不是空寄存器列表：LoaderInit.load(Context) 需要 Context。
      onCreate 的 p0 就是 this（Activity/Application 本身是 Context）。

    返回 (新内容, 状态)。
    """
    found = _find_method(content, name, proto)
    if found is None:
        return content, 'no-method'
    _, body_start, body_end = found
    body = content[body_start:body_end]
    if f'{desc}->load({SIG})V' in body:
        return content, 'already'

    rets = [mm for mm in re.finditer(r'^([ \t]*)return-void[ \t]*$', body, re.M)]
    if not rets:
        return content, 'no-return'
    # 从后往前插，避免前面的插入影响后面的偏移
    new_body = body
    for mm in reversed(rets):
        indent = mm.group(1)
        new_body = (new_body[:mm.start()] + f'{indent}{CALL}\n'
                    + new_body[mm.start():])
    return (content[:body_start] + new_body + content[body_end:],
            f'appended x{len(rets)}')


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
