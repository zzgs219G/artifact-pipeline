#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""audit-inject-layers.py — 批量审计四层加载注入器在真实 APK 上的成功率。

═══ 为什么需要这个工具（2026-12-13）═══

audit-inject-compat.py 只审计 inject-needed.py 对 ELF 的改动（字段级）。
但**另外三层**（dex 插桩 / System.load / Provider）在真实 APK 上会落进
各种「静默跳过」状态：

    inject-loadlib.py     no-method / no-registers / no-local-register
    inject-direct-load.py 同上（还可能找不到 LAUNCHER）
    inject-provider-load.py  manifest 不可解析

这些状态**全部不报错**，只返回状态字符串。构建照常绿，加固实际没做。

单个包真机跑通不代表兼容 —— 和 audit-inject-compat.py 的教训同源。
本工具拿几十个真实 APK 批量跑，统计每个状态的**出现次数**，
让「跳过率」变成可观测的数字。

═══ 用法 ═══

    python3 scripts/repack/audit-inject-layers.py <apk目录> [--limit N]

只解 manifest + smali（不碰资源），单个包约 3~15 秒。

═══ 判据 ═══

对每个包：
  · 第①层 loadlib   —— 需要 Application 或 LAUNCHER 类 + 方法体有局部寄存器
  · 第③层 direct    —— 需要 LAUNCHER/Application 的 onCreate + 局部寄存器
  · 第④层 provider  —— 需要可解析 manifest

「跳过」不等于工具坏了：`no-method` 表示那个类根本没 override onCreate
（比如没有自定义 Application），此时其它注入点仍在。所以本工具**只报告
分布，不判定失败** —— 判据由人工结合包特征看。
"""
import argparse
import collections
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, 'tools', 'Dex2C'))


def log(msg):
    print(msg, flush=True)


def find_apktool():
    p = os.path.join(ROOT, 'tools', 'apktool.jar')
    return p if os.path.isfile(p) else None


def unpack_light(apk, outdir, apktool_jar):
    """解包到 smali + manifest。

    ⚠️ **不能用 `-s`**（2026-12-13 实测）：`apktool d -s` 会跳过 smali 反编译，
    直接把 classes*.dex 原样复制 —— 最终**没有 smali 目录**，而三个注入器
    全都按 smali 工作 → 一律报 `missing`（我第一版就是这么写的，结果前两个
    包全是 missing，差点误判成"兼容性极差"）。

    ⚠️ **必须带 `-r`**（与 protect.sh 的 repack_unpack 一致）。三种参数组合
    我都试过，只有 `-r` 是对的：

        -s          → 不解 smali，把 classes*.dex 原样复制 → 注入器报 missing
        （无参数）   → manifest 解成**文本 XML** → axml_edit 抛
                       `AxmlError: 不是二进制 AXML`（provider 注入必失败）
        -r          → 不解资源（manifest 保持二进制）+ 解 smali ✅

    这就是「审计工具本身错了会给出完全错误的兼容性结论」的又一例：
    我第一版用 -s 得出「100% missing」，第二版用无参数得出「100% AxmlError」，
    看起来都像产品兼容性极差，实际是工具的问题。

    单个 50MB 包约 23 秒、1.6GB。批量时必须逐个删，见 audit_one 的 finally。
    """
    cmd = ['java', '-jar', apktool_jar, 'd', '-r', '-f', '-o', outdir, apk]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        return r.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def load_module(path, name):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _cleanup_stale():
    """删掉上次中断留下的 audit-* 临时目录。

    ⚠️ 为什么需要（2026-12-13）：48 个包 × 1.6GB，靠 finally 兜底。但如果进程
    被 timeout kill / Ctrl-C / OOM，finally 不执行 → 残留会一直堆到磁盘满
    （实测跑完一轮后家目录只剩 1.5GB，导致后续解包全失败）。
    """
    import glob
    keep = []
    for d in glob.glob(os.path.join(tempfile.gettempdir(), 'audit-*')):
        try:
            shutil.rmtree(d, ignore_errors=True)
            keep.append(d)
        except Exception:
            pass
    if keep:
        log(f'ℹ️  清理上次残留临时目录 {len(keep)} 个')


def audit_one(apk, apktool_jar, libs):
    """返回 {'loadlib': status, 'direct': status, 'provider': status, 'err': ...}"""
    out = {}
    td = tempfile.mkdtemp(prefix='audit-')
    try:
        dec = os.path.join(td, 'dec')
        if not unpack_light(apk, dec, apktool_jar):
            out['err'] = 'unpack-failed'
            return out

        # 第④层 provider。
        # ⚠️ 它依赖第③层的 LoaderInit.smali 已落盘（do_inject ① 步会补装）。
        # dry_run 下补装不落盘 → 报 no-loader（**不是失败，是没给它依赖**）。
        # 所以这里**不用 dry_run**：临时目录用完就删，落盘无所谓。
        try:
            libs['direct'].do_inject(dec, apk, dry_run=False)
        except Exception:
            pass
        try:
            r = libs['provider'].do_inject(dec, apk, dry_run=False)
            out['provider'] = r.get('status',
                                    'ok' if r.get('loader') in ('ok', 'installed') else '?')
        except Exception as e:
            out['provider'] = 'EXC:' + type(e).__name__

        # 第①层 loadlib —— 需要先知道 launcher / application 类
        try:
            jc = libs['loadlib']._load_by_path_bootstrap(
                os.path.join(ROOT, 'scripts/lib/lib-loader.py'))
            info_m = libs['loadlib']._load_javacheck() \
                if hasattr(libs['loadlib'], '_load_javacheck') else None
        except Exception:
            info_m = None
        try:
            cls = libs['loadlib'].find_application_class(dec) or _guess_entry(dec)
            r = libs['loadlib'].inject_loadlib_to_entrypoints(cls, dec, 'nc')
            out['loadlib'] = r.get('clinit', '?') + '/' + r.get('onCreate', '?')
            out['loadlib_cls'] = cls
        except Exception as e:
            out['loadlib'] = 'EXC:' + type(e).__name__

        # 第③层 direct —— 返回 (dict, any_ok)，dict 的键是 "类描述符(方法)"
        try:
            r, ok = libs['direct'].do_inject(dec, apk, dry_run=True)
            if 'error' in r:
                out['direct'] = 'no-entry'
            else:
                vals = [v for k, v in r.items() if k != 'class_installed']
                out['direct'] = ('ok' if ok else 'all-skip') +                                 '(' + ','.join(sorted(set(map(str, vals)))) + ')'
        except Exception as e:
            out['direct'] = 'EXC:' + type(e).__name__

        return out
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _guess_entry(dec):
    """粗取一个入口类：优先 manifest 里的 application/launcher。"""
    mf = os.path.join(dec, 'AndroidManifest.xml')
    if not os.path.isfile(mf):
        return 'Landroid/app/Application;'
    try:
        raw = open(mf, 'rb').read()
        if raw[:4] == b'\x03\x00\x08\x00':
            from androguard.core.bytecodes.axml import AXMLPrinter
            text = AXMLPrinter(raw).get_xml().decode('utf-8', 'replace')
        else:
            text = raw.decode('utf-8', 'replace')
    except Exception:
        return 'Landroid/app/Application;'
    import re
    m = re.search(r'android:name="([^"]+)"', text)
    if m:
        return 'L' + m.group(1).replace('.', '/') + ';'
    return 'Landroid/app/Application;'


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument('apk_dir')
    ap.add_argument('--limit', type=int, default=0, help='只跑前 N 个')
    ap.add_argument('--json', help='把明细写到这个文件')
    ap.add_argument('--expect', help='基线 JSON：实际状态与之不符则退出码 1（CI 用）')
    a = ap.parse_args(argv)

    apktool_jar = find_apktool()
    if not apktool_jar:
        log('❌ 找不到 tools/apktool.jar')
        return 1

    libs = {
        'loadlib': load_module(os.path.join(ROOT, 'scripts/inject/inject-loadlib.py'),
                               'inject_loadlib'),
        'direct': load_module(os.path.join(ROOT, 'scripts/inject/inject-direct-load.py'),
                              'inject_direct_load'),
        'provider': load_module(os.path.join(ROOT, 'scripts/inject/inject-provider-load.py'),
                                'inject_provider_load'),
    }

    # 清理上次残留（进程被 kill 时 finally 不执行 → 每个包 1.6GB 会越积越多）
    _cleanup_stale()

    apks = sorted(f for f in os.listdir(a.apk_dir) if f.lower().endswith('.apk'))
    if a.limit:
        apks = apks[:a.limit]
    log(f'═══ 审计 {len(apks)} 个 APK ═══')

    stats = {'provider': collections.Counter(),
             'loadlib': collections.Counter(),
             'direct': collections.Counter()}
    details = []
    for i, name in enumerate(apks, 1):
        apk = os.path.join(a.apk_dir, name)
        r = audit_one(apk, apktool_jar, libs)
        details.append(dict(apk=name, **r))
        if 'err' in r:
            log(f'  [{i}/{len(apks)}] {name[:28]:28s} ❌ {r["err"]}')
            continue
        for k in stats:
            stats[k][r.get(k, '?')] += 1
        log(f'  [{i}/{len(apks)}] {name[:28]:28s} '
            f'P={r.get("provider","?"):12s} '
            f'L1={r.get("loadlib","?"):22s} '
            f'L3={r.get("direct","?")}')

    log('')
    log('═══ 状态分布 ═══')
    for k, label in (('provider', '第④层 Provider'),
                     ('loadlib', '第①层 loadlib(clinit/onCreate)'),
                     ('direct', '第③层 System.load')):
        log(f'  {label}:')
        for st, n in stats[k].most_common():
            pct = 100.0 * n / max(1, sum(stats[k].values()))
            log(f'    {st:28s} {n:4d}  ({pct:5.1f}%)')

    if a.json:
        with open(a.json, 'w', encoding='utf-8') as f:
            json.dump(details, f, ensure_ascii=False, indent=1)
        log(f'\n明细已写 {a.json}')

    # ── 基线比对（CI 用）────────────────────────────────────────────
    #
    # 为什么需要：只打印分布的话，"某天突然多了 3 个包跳过"没人会注意到 ——
    # 构建照常绿。有了基线，状态一变就红。
    #
    # 基线只记 (apk, provider, loadlib, direct) 四个键；不记 loadlib_cls
    # （那是诊断信息，改名不该导致红）。
    if a.expect:
        return _compare_expect(a.expect, details)
    return 0


def _compare_expect(expect_path, details):
    """与基线逐包比对。任一包的任一状态不同 → 退出码 1。"""
    try:
        with open(expect_path, encoding='utf-8') as f:
            base = json.load(f)
    except (OSError, ValueError) as e:
        log(f'❌ 读不到基线 {expect_path}: {e}')
        return 1

    KEYS = ('provider', 'loadlib', 'direct')
    bmap = {x['apk']: x for x in base}
    amap = {x['apk']: x for x in details}
    bad = 0

    log('')
    log('═══ 基线比对 ═══')
    for name in sorted(bmap):
        b = bmap[name]
        if name not in amap:
            log(f'  ❌ {name}: 基线里有，本次没跑到')
            bad += 1
            continue
        diffs = [(k, b.get(k), amap[name].get(k)) for k in KEYS
                 if b.get(k) != amap[name].get(k)]
        if diffs:
            bad += 1
            log(f'  ❌ {name}:')
            for k, want, got in diffs:
                log(f'       {k}: 基线={want!r} 实际={got!r}')
        else:
            log(f'  ✅ {name}')

    extra = sorted(set(amap) - set(bmap))
    if extra:
        log(f'  ℹ️  新增包（基线里没有，不影响判定）: {extra}')

    if bad:
        log('')
        log(f'❌ {bad} 个包的状态与基线不符 —— 注入器行为变了')
        log('   若确认是新行为可接受，用 --json 重新生成基线并提交换掉')
        return 1
    log('')
    log('✅ 全部与基线一致')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
