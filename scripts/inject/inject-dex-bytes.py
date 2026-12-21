#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""inject-dex-bytes.py — 字节层注入编排（DexPatcher 路径，不反汇编）

## 它替代什么

原来 STEP5 的 smali 步骤（实测合计 ~12s）：
  · mark-native.py          改 smali 标 native + 插 loadLibrary
  · inject-direct-load.py   每个 return 前插 invoke-static（第③层）
  · inject-provider-load.py 落 ProviderInit.smali + AXML 注册（第④层）
  · inject-javacheck.py     落 3 个 smali + 插调用点（Java 层签名联动）

本脚本在 **dex 字节层**把它们一次做完（实测 2.6s / 本次样本）：
  ① MarkNative          标 native（compiled_methods.txt）
  ② loadLibrary         已有 <clinit> 的类头插 / 没有的新建一个
  ③ 第③层            每个 return-void 前插 LoaderInit->load（+ 头插 move-object）
  ④ 注入类             SmaliBuilder 汇编 5 个 smali → **classes2.dex**
  ⑤ 调用点             FastInjector（javacheck 的 onCreate 插 NativeGuard->c）
  ⑥ 第④层 AXML         axml_edit.add_provider

## 为什么注入类放独立的 classes2.dex

`DexClassBuilder` **不支持 tries**（`CodeItemBuilder` 硬编码 `tries_size=0`），
而 Guard / LoaderInit 都带 try/catch（实测 LoaderInit 20 个、Guard 4 个）。
`apktool b` 在 `-s`（不反汇编）模式下会把解包目录**根部**的 `classes2.dex`
原样带上（实测）。跨 dex 引用 ART 支持。

## 用法

    inject-dex-bytes.py <解包目录> [--compiled compiled_methods.txt]
                        [--so-name nc] [--apk 原APK]

退出码：0 = 成功（或该做的都做了）；1 = 有操作失败。
"""
import os
import sys
import shutil
import subprocess

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from scripts.lib import loader as _LL  # noqa: E402
from scripts.lib import dex as _DEXLIB  # noqa: E402

_BRIDGE_DIR = os.path.join(_ROOT, 'scripts', 'repack', 'dexbytes')
_BRIDGE_CLASSES = os.path.join(_BRIDGE_DIR, 'classes')
_STUB_DIR = os.path.join(_ROOT, 'scripts', 'guard', 'javalink', 'stub-src')
_JAVACHECK = os.path.join(_ROOT, 'scripts', 'guard', 'javalink', 'inject-javacheck.py')


def _cp_bytes(*extra):
    """字节层工具的 classpath（dexpatcher + stdlib + 完整 dexlib2 + 桥接 class）。"""
    return os.pathsep.join([
        os.path.join(_ROOT, 'tools', 'dexpatcher.jar'),
        os.path.join(_ROOT, 'tools', 'kotlin-stdlib.jar'),
        os.path.join(_ROOT, 'tools', 'smali-dexlib2.jar'),
        _BRIDGE_CLASSES,
    ] + list(extra))


def _cp_smali(*extra):
    """SmaliBuilder 的 classpath —— ⚠️ **不能**带完整 dexlib2（`Opcodes` 构造器冲突）。"""
    return os.pathsep.join([
        os.path.join(_ROOT, 'tools', 'apktool.jar'),
        _BRIDGE_CLASSES,
    ] + list(extra))


def _run(cmd, what):
    print(f'  $ {" ".join(cmd[:3])} … ({what})')
    p = subprocess.run(cmd, capture_output=True)
    out = (p.stdout or b'').decode('utf-8', 'replace')
    err = (p.stderr or b'').decode('utf-8', 'replace')
    for line in out.splitlines():
        print('    ' + line)
    if p.returncode != 0:
        print(f'  ❌ {what} 失败 rc={p.returncode}', file=sys.stderr)
        print(err[-2000:], file=sys.stderr)
    return p.returncode, out


def _load(mod_name, path):
    return _LL.import_by_path(mod_name, path)


def main():
    argv = sys.argv[1:]
    dec = None
    compiled = None
    so_name = 'nc'
    apk = None
    # 与 protect.sh 的开关对齐（默认与 smali 路径一致：第①②③④层全开）
    want_javacheck = True        # 对应 WANT_SIGCHECK（只在那时才做 javacheck）
    want_loadlib = True          # 对应 NC_LOADLIB（第①层）
    want_direct = True           # 对应 NC_DIRECT_LOAD（第③层）
    want_provider = True         # 对应 NC_PROVIDER_LOAD（第④层）
    # `-s`（不反汇编）解包时 `--no-debug-info` **不生效**（实测 dex 里有 887 个
    # debug_info）→ 想跟 `-r --no-debug-info` 的产物体积对齐（~65KB）就在字节层剥。
    strip_debug_info = False
    # ── 前置轮模式（「先插桩再 dex2c」，2026-12-21）──────────────────
    # `--javacheck-only`：**只**做 javacheck（判 3 个类 + 插调用点），
    # 不标 native、不插 loadLibrary/第③层/第④层。
    # 为什么：把 javacheck 的调用点插在 dex2c **之前**，它就会被 dex2c 一起
    # 转译进 native 方法（实测可行，C 里保留 `NativeGuard.c` 调用）。
    # 这样就绕开了「dex2c 先把 onCreate 抽走 → MarkNative 变 native 壳 →
    # 没方法体 → javacheck 插不进去」。
    # ⚠️ **只**能前置 javacheck：实测「插了第③层（registers_size+1 +
    #    move-object）的 onCreate」会让 dex2c 崩 `KeyError: 244`。
    javacheck_only = False
    # `--wrapper <desc>`：**固定** wrapper 类名（前置轮生成它是哪份、STEP5 要
    # 用同一份）。不给就按 `pick_wrapper_name` 自适应（两次调可能不一样）。
    wrapper_fixed = None
    wrapper_out = None   # 把算出来的 wrapper 名字写到这个文件（给 STEP5 复用）
    # ── 注入类的落点 dex（2026-12-21）────────────────────────────────
    # ⚠️ 以前是**硬编码 `classes2.dex`** —— 多 dex 包的原 classes2.dex 会被
    #    整个覆盖（实测 deepseek.apk：579 个类 → 2 个）。现在取「最大序号+1」
    #    （`lib-dex.next_dex_index`，与 smali 路径同一条规则）。
    # ⚠️ 前置轮 + 主轮**必须同一个文件**（主轮是前置轮的超集：同样是
    #    Guard/NcLink，再加 LoaderInit/ProviderInit）—— 各建一个就是
    #    Guard 定义两次。用 `--inject-dex` / `--inject-dex-out` 传（同
    #    `--wrapper` / `--wrapper-out` 那套）。
    inject_dex_fixed = None
    inject_dex_out = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == '--compiled':
            compiled = argv[i + 1]; i += 2
        elif a == '--so-name':
            so_name = argv[i + 1]; i += 2
        elif a == '--apk':
            apk = argv[i + 1]; i += 2
        elif a == '--javacheck-only':
            javacheck_only = True; i += 1
        elif a == '--wrapper':
            wrapper_fixed = argv[i + 1]; i += 2
        elif a == '--wrapper-out':
            wrapper_out = argv[i + 1]; i += 2
        elif a == '--inject-dex':
            inject_dex_fixed = argv[i + 1]; i += 2
        elif a == '--inject-dex-out':
            inject_dex_out = argv[i + 1]; i += 2
        elif a == '--no-javacheck':
            want_javacheck = False; i += 1
        elif a == '--no-loadlib':
            want_loadlib = False; i += 1
        elif a == '--no-direct':
            want_direct = False; i += 1
        elif a == '--no-provider':
            want_provider = False; i += 1
        elif a == '--strip-debug-info':
            strip_debug_info = True; i += 1
        elif a.startswith('--'):
            print(f'❌ 未知参数 {a}', file=sys.stderr)
            return 2
        else:
            dec = a; i += 1
    if dec is None or not os.path.isdir(dec):
        print('用法: inject-dex-bytes.py <解包目录> [--compiled ...]', file=sys.stderr)
        return 2

    jc = _load('inject_javacheck', _JAVACHECK)
    ax = _load('axml_edit', os.path.join(_ROOT, 'scripts', 'uncheck', 'axml_edit.py'))
    manifest = os.path.join(dec, 'AndroidManifest.xml')
    info = ax.parse_manifest(manifest)
    print(f'📋 manifest: package={info.get("package")} '
          f'app={info.get("app_class")} launchers={info.get("launchers")}')

    # ── 0. 找 classes.dex（`-s` 解包时在解包目录根部）────────────────
    dex_path = os.path.join(dec, 'classes.dex')
    if not os.path.isfile(dex_path):
        print(f'❌ 解包目录没有 classes.dex（不是 -s 模式解出来的？）: {dec}',
              file=sys.stderr)
        return 2

    # ── 1. 渲染注入类 + 汇编成 classes2.dex ─────────────────────────
    #
    # ⚠️ `--wrapper` 给了就用它（前置轮 + STEP5 必须用**同一个**名字）。
    #    不给就自适应（两次调用可能算出不同的名字 —— `-s` 模式下
    #    `scan_class_names` 要从 dex 读，前置轮还没插 classes2.dex，
    #    两次看到的类集合不同 → 名字可能漂）。
    wrapper = wrapper_fixed or jc.pick_wrapper_name(
        dec, info.get('package') or '', (info.get('launchers') or [None])[0])
    print(f'🏷️ 逻辑类={wrapper} 桥接类={jc.BRIDGE_DESC}'
          + ('（--wrapper 指定）' if wrapper_fixed else '（自适应）'))
    if wrapper_out:
        with open(wrapper_out, 'w', encoding='utf-8') as fp:
            fp.write(wrapper + '\n')
        print(f'   wrapper 名字已写 {wrapper_out}')

    # ── 注入类的落点 dex：**最大序号 + 1**（`lib-dex.next_dex_index`）──
    # ⚠️ 与 smali 路径的 `dex-capacity.next_smali_dir_name` 是**同一条规则**
    #    （单一真相在 lib-dex，两边的编号算法不在各自文件里重写）。
    # ⚠️ 已存在的 dex **一个都不碰** —— 尤其不能覆盖 `classes2.dex`：
    #    实测 deepseek.apk（2 dex）跑旧代码后 classes2.dex 从 549952 B
    #    （579 个类）变成 2876 B（2 个类）= 业务类全丢。
    if inject_dex_fixed:
        inject_dex = inject_dex_fixed
        print(f'📦 注入类落点: {inject_dex}（--inject-dex 指定）')
    else:
        existing = sorted(n for n in os.listdir(dec)
                          if n.endswith('.dex') and os.path.isfile(os.path.join(dec, n)))
        inject_dex = _DEXLIB.next_dex_name(existing)
        print(f'📦 注入类落点: {inject_dex}（已有 {",".join(existing) or "无"} → n+1）')
    if inject_dex_out:
        with open(inject_dex_out, 'w', encoding='utf-8') as fp:
            fp.write(inject_dex + '\n')

    if javacheck_only:
        # 前置轮：**只**插 javacheck（3 个类 + 调用点）。
        # 不标 native、不插 loadLibrary / 第③层 / 第④层 —— 那些要等
        # `compiled_methods.txt`（dex2c 跑完才有）和主轮。
        written = []
        tmp_smali = os.path.join(dec, '.dexbytes-smali')
        os.makedirs(tmp_smali, exist_ok=True)
        with open(os.path.join(tmp_smali, 'Guard.smali'), 'w', encoding='utf-8') as fp:
            fp.write(jc.render_guard(wrapper))
        with open(os.path.join(tmp_smali, 'NcLink.smali'), 'w', encoding='utf-8') as fp:
            fp.write(jc.render_bridge(so_name))
        written += ['Guard.smali', 'NcLink.smali']
        if jc._HEARTBEAT_ON:
            with open(os.path.join(tmp_smali, 'GuardHb.smali'), 'w', encoding='utf-8') as fp:
                fp.write(jc.render_hb(wrapper))
            written += ['GuardHb.smali']
        c2 = os.path.join(dec, inject_dex)
        rc, _ = _run(
            ['java', '-cp', _cp_smali(), 'dexbytes.SmallDex', c2]
            + [os.path.join(tmp_smali, n) for n in written],
            f'前置轮：汇编 {len(written)} 个 javacheck 类 → {inject_dex}',
        )
        if rc != 0:
            return 1
        # 插调用点（LAUNCHER + Application，同主轮）
        jc_sites = [(l, '(Landroid/os/Bundle;)V') for l in (info.get('launchers') or [])]
        if info.get('app_class'):
            jc_sites.append((info['app_class'], '()V'))
        spec_line = f'invoke-static {{p0}}, {wrapper}->c(Landroid/content/Context;)V'
        cmd = ['java', '-cp', _cp_bytes(), 'dexbytes.ProtectBridge',
               '--dex', dex_path, '--out', dex_path]
        for site_cls, site_sig in jc_sites:
            cmd += ['--inject-call', site_cls, 'onCreate', site_sig, spec_line]
        rc, _ = _run(cmd, '前置轮：javacheck 调用点')
        shutil.rmtree(tmp_smali, ignore_errors=True)
        print('✅ 前置轮（javacheck-only）完成')
        return 0 if rc == 0 else 1

    tmp_smali = os.path.join(dec, '.dexbytes-smali')
    os.makedirs(tmp_smali, exist_ok=True)
    written = []
    with open(os.path.join(tmp_smali, 'Guard.smali'), 'w', encoding='utf-8') as fp:
        fp.write(jc.render_guard(wrapper))
    with open(os.path.join(tmp_smali, 'NcLink.smali'), 'w', encoding='utf-8') as fp:
        fp.write(jc.render_bridge(so_name))
    written += ['Guard.smali', 'NcLink.smali']
    if jc._HEARTBEAT_ON:
        with open(os.path.join(tmp_smali, 'GuardHb.smali'), 'w', encoding='utf-8') as fp:
            fp.write(jc.render_hb(wrapper))
        written += ['GuardHb.smali']
    # LoaderInit / ProviderInit 是现成模板（无占位符）
    for n in ('LoaderInit.smali', 'ProviderInit.smali'):
        src = os.path.join(_STUB_DIR, n)
        if os.path.isfile(src):
            with open(src, encoding='utf-8') as fp_in:
                content = fp_in.read()
            with open(os.path.join(tmp_smali, n), 'w', encoding='utf-8') as fp_out:
                fp_out.write(content)
            written += [n]

    c2 = os.path.join(dec, inject_dex)
    rc, _ = _run(
        ['java', '-cp', _cp_smali(), 'dexbytes.SmallDex', c2]
        + [os.path.join(tmp_smali, n) for n in written],
        f'汇编 {len(written)} 个注入类 → {inject_dex}',
    )
    if rc != 0:
        return 1

    # ── 2. 主 dex：标 native + loadLibrary（第①层）+ 第③层 + javacheck 调用点 ──
    #
    # ⚠️ `--compiled` 是「标 native」的输入（compiled_methods.txt）；
    #    第①层的 loadLibrary 与它绑在一起（mark-native 的语义：标 native 的类
    #    要能加载 so）。所以 `--no-loadlib` 只影响「第①层」这一层是否**额外**
    #    插 —— 它现在与标 native 同一条路径，不能单独关。
    #    （NC_LOADLIB=0 的场景是「验证第③层能否独立兜底」，那时
    #      `--no-loadlib` 会让 loadLibrary 不插。）
    #
    # ⚠️ 2026-12-21：**javacheck 调用点也合进这一次调用**（原先每个注入点
    #    单独启一次 java → 每次 1s 的 JVM 冷启动。`ProtectBridge` 本来就能
    #    一次吃多个 `--inject-call`，只是之前没这样调）。省 ~1.5s。
    cmd = ['java', '-cp', _cp_bytes(), 'dexbytes.ProtectBridge',
           '--dex', dex_path, '--out', dex_path, '--so-name', so_name]
    if compiled and os.path.isfile(compiled):
        cmd += ['--compiled', compiled]
        if not want_loadlib:
            cmd += ['--no-loadlib']
    if strip_debug_info:
        cmd += ['--strip-debug-info']
    if want_direct:
        # 第③层的注入点：Application.onCreate()V + LAUNCHER.onCreate(Bundle)V
        if info.get('app_class'):
            cmd += ['--entry', info['app_class'], 'onCreate', '()V']
        for l in (info.get('launchers') or []):
            cmd += ['--entry', l, 'onCreate', '(Landroid/os/Bundle;)V']
    if want_javacheck:
        # ⚠️ 与 inject-javacheck.py 对齐：LAUNCHER + Application 都插（它的
        #    candidates 是 `launchers + [app_class]`）。<clinit> 不碰
        #    （static、没有 p0）。
        # ⚠️ 应用类用 `()V` 签名（Application.onCreate 无参），
        #    LAUNCHER 用 Bundle 签名。
        jc_sites = [(l, '(Landroid/os/Bundle;)V') for l in (info.get('launchers') or [])]
        if info.get('app_class'):
            jc_sites.append((info['app_class'], '()V'))
        spec_line = f'invoke-static {{p0}}, {wrapper}->c(Landroid/content/Context;)V'
        for site_cls, site_sig in jc_sites:
            cmd += ['--inject-call', site_cls, 'onCreate', site_sig, spec_line]
    rc, _ = _run(cmd, 'dex 字节层（标 native / loadLibrary / 第③层 / javacheck 调用点）')
    if rc != 0:
        return 1

    # ── 3. 第④层 AXML 注册 ContentProvider ─────────────────────────
    pkg = info.get('package') or ''
    if pkg and want_provider:
        changed, msg = ax.add_provider(
            manifest, 'com.android.support.loader.ProviderInit', pkg + '.ncinit')
        print(f'📦 第④层 AXML: {msg}')
        if not changed:
            print('  ⚠️ provider 未注册（可能已存在）')

    # ── 4. 清掉临时 smali 目录 ─────────────────────────────────────
    # 它建在解包目录里（`.dexbytes-smali`）。apktool 没把它打进包（点开头的
    # 隐藏目录不属于 unknown files 的收集范围 —— 实测没进包），但留着是垃圾。
    shutil.rmtree(tmp_smali, ignore_errors=True)

    print('✅ 字节层注入完成')
    return 0


if __name__ == '__main__':
    sys.exit(main())
