#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""inject-provider-load.py — 第四层 so 加载入口：AXML 注册 ContentProvider

═══════════════════════════════════════════════════════════════════════
四层兜底的分工（互相独立，删任一层仍有其它三层）
═══════════════════════════════════════════════════════════════════════
  ① dex 直调    System.loadLibrary("nc")      ← inject-loadlib.py
  ② ELF 依赖    DT_NEEDED libnc.so            ← inject-needed.py
  ③ 直调加密    System.load(绝对路径)，密文    ← inject-reflect-load.py
  ④ AXML 组件   Manifest 注册 ContentProvider ← 本脚本

═══════════════════════════════════════════════════════════════════════
为什么第④层要单独立一层（2026-12-11 用户需求）
═══════════════════════════════════════════════════════════════════════
前三层都活在 **dex 里**。攻击者反编译 → 删掉那几条 invoke → 三层同时失效。
本层活在 **AndroidManifest.xml** 里：

    <provider android:name="com.android.support.loader.ProviderInit"
              android:authorities="<pkg>.ncinit"
              android:exported="false"/>

删掉它必须动 manifest（不像删 dex 里一行指令那么干净），而且删了
manifest 声明却留着类、或留着声明删了类，都会留下可检测的不一致。

执行时机比 Application.onCreate **早**（AOSP ActivityThread.handleBindApplication，
android14 实测行号）：
    6959  makeApplicationInner()      ← 触发 Application.<clinit>（第①层）
    6983  installContentProviders()   ← Provider.onCreate（本层）
    6998  callApplicationOnCreate()   ← Application.onCreate（第③层）

⚠️ 所以本层早于第③层，但**不是最早** —— Application.<clinit>（第①层）
   在 6959 就跑了。别再写「本层执行时机最早」（旧注释是错的）。

═══════════════════════════════════════════════════════════════════════
本脚本做三件事
═══════════════════════════════════════════════════════════════════════
  ① 把 ProviderInit.smali 落进某个 smali 目录（复用 dex-capacity 选落点）
  ② 在 AndroidManifest.xml 里注册 <provider>（复用 uncheck/axml_edit.py）
  ③ 确保 LoaderInit.smali 也在（ProviderInit 调它的 load(Context)）

⚠️ 依赖顺序：本脚本必须在 inject-reflect-load.py **之后**跑，
   因为它复用 LoaderInit（第③层的加载器），不重复实现加载逻辑。

═══════════════════════════════════════════════════════════════════════
幂等与失败处理
═══════════════════════════════════════════════════════════════════════
  · 幂等：ProviderInit.smali 已存在 + manifest 已有该 provider → 跳过
  · 失败：manifest 解析/改写失败 → 抛异常（不产出畸形包）
  · 兼容：manifest 是文本 XML 时（罕见）也支持

用法:
    inject-provider-load.py <解包目录> [--apk <原APK>] [--dry-run]
"""
import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GUARD_DIR = os.path.join(HERE, '..', 'guard', 'javalink')
STUB_SMALI = os.path.join(GUARD_DIR, 'stub-src', 'ProviderInit.smali')

# 类名走中性名（不带 "nc"）：类名会进 dex 字符串池，`grep nc` 会命中
# （第③层 LoaderInit 的教训，见其头注）。
CLASS_NAME = 'com.android.support.loader.ProviderInit'
CLASS_FILE = 'com/android/support/loader/ProviderInit.smali'
DESC = 'Lcom/android/support/loader/ProviderInit;'

# 加载器（复用第③层的 LoaderInit）
LOADER_DESC = 'Lcom/android/support/loader/LoaderInit;'
LOADER_SMALI = 'com/android/support/loader/LoaderInit.smali'


# ── 依赖加载：统一走 scripts/lib/lib-loader.py ───────────────────────
def _load_by_path_bootstrap(path):
    """⚠️ 加载器无法自举 —— 这几行是唯一允许的重复（见 lib-loader.py 文末）。"""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        '_bootstrap_' + os.path.basename(path).replace('-', '_').replace('.py', ''), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_LL = _load_by_path_bootstrap(os.path.join(HERE, '..', 'lib', 'lib-loader.py'))


def _load_axml_edit():
    return _LL.import_by_path('axml_edit', os.path.join(HERE, '..', 'uncheck', 'axml_edit.py'))


def _load_dex_capacity():
    return _LL.import_by_path('dex_capacity', os.path.join(HERE, '..', 'repack', 'dex-capacity.py'))


def find_manifest(decompiled_dir):
    p = os.path.join(decompiled_dir, 'AndroidManifest.xml')
    return p if os.path.isfile(p) else None


def get_package_name(manifest_path):
    """从 manifest 读 package 名（给 authority 用）。"""
    ax = _load_axml_edit()
    info = ax.parse_manifest(manifest_path)
    pkg = info.get('package') or ''
    if not pkg:
        raise SystemExit(f'❌ 读不出 package 名: {manifest_path}')
    return pkg


def install_class(decompiled_dir, apk_path=None):
    """把 ProviderInit.smali 落到合适的 smali 目录。返回落点。"""
    if not os.path.isfile(STUB_SMALI):
        raise SystemExit(f'❌ 缺 {STUB_SMALI}\n'
                         f'   先跑 scripts/guard/javalink/build-guard.sh 生成')
    dc = _load_dex_capacity()
    # ProviderInit 只有 8 个方法（onCreate + 5 抽象 + 构造），need 给 16 留余量
    target_dir = dc.pick_target_dir(decompiled_dir, 16, apk_path)
    target_root = os.path.join(decompiled_dir, target_dir)

    dst_dir = os.path.join(target_root, os.path.dirname(CLASS_FILE))
    os.makedirs(dst_dir, exist_ok=True)
    dst = os.path.join(dst_dir, os.path.basename(CLASS_FILE))
    with open(STUB_SMALI, encoding='utf-8') as fp:
        src = fp.read()
    with open(dst, 'w', encoding='utf-8') as fp:
        fp.write(src)
    return dst


def find_loader_smali(decompiled_dir):
    """确认 LoaderInit.smali 在某個 smali 目录里（ProviderInit 依赖它）。"""
    want = os.path.basename(LOADER_SMALI)
    for root, _dirs, files in os.walk(decompiled_dir):
        if want in files and os.path.basename(root) == 'loader':
            return os.path.join(root, want)
    return None


def do_inject(decompiled_dir, apk_path=None, dry_run=False):
    result = {}
    manifest = find_manifest(decompiled_dir)
    if manifest is None:
        result['status'] = 'no-manifest'
        return result

    # ① LoaderInit 必须已在（第③层装的）。不在就装 —— 本层依赖它的 load()。
    loader = find_loader_smali(decompiled_dir)
    if loader is None:
        result['loader'] = 'missing'
        # 尝试从 stub-src 补
        li_stub = os.path.join(GUARD_DIR, 'stub-src', 'LoaderInit.smali')
        if os.path.isfile(li_stub) and not dry_run:
            dc = _load_dex_capacity()
            td = dc.pick_target_dir(decompiled_dir, 16, apk_path)
            d = os.path.join(decompiled_dir, td, os.path.dirname(LOADER_SMALI))
            os.makedirs(d, exist_ok=True)
            with open(li_stub, encoding='utf-8') as fp:
                with open(os.path.join(d, os.path.basename(LOADER_SMALI)), 'w',
                          encoding='utf-8') as out:
                    out.write(fp.read())
            result['loader'] = 'installed'
        else:
            result['status'] = 'no-loader'
            return result
    else:
        result['loader'] = 'ok'

    # ② 落 ProviderInit.smali
    if dry_run:
        result['class'] = '(dry-run 不落盘)'
    else:
        result['class'] = os.path.relpath(install_class(decompiled_dir, apk_path),
                                          decompiled_dir)

    # ③ 注册 <provider>
    pkg = get_package_name(manifest)
    authority = pkg + '.ncinit'
    if dry_run:
        result['manifest'] = '(dry-run 跳过)'
    else:
        ax = _load_axml_edit()
        changed, msg = ax.add_provider(manifest, CLASS_NAME, authority)
        result['manifest'] = msg
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('decompiled_dir')
    ap.add_argument('--apk', default=None,
                    help='原 APK（给 dex-capacity 读真实方法数决定落点）')
    ap.add_argument('--dry-run', action='store_true')
    args = ap.parse_args()

    if not os.path.isdir(args.decompiled_dir):
        print(f'❌ 不是目录: {args.decompiled_dir}', file=sys.stderr)
        return 2

    try:
        res = do_inject(args.decompiled_dir, args.apk, args.dry_run)
    except Exception as e:
        print(f'❌ 注入失败: {type(e).__name__}: {e}', file=sys.stderr)
        return 1

    if res.get('status') in ('no-manifest', 'no-loader'):
        print(f'⏭️  跳过第④层：{res["status"]}（{res}）')
        return 0
    print(f'✅ 第④层已注入：'
          f'class={res.get("class")} manifest={res.get("manifest")} '
          f'loader={res.get("loader")}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
