#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test-make-filter.py — make-filter-from-apk.py 的回归（纯 stdlib）

═══════════════════════════════════════════════════════════════════════
为什么要有（2026-12-15 立）
═══════════════════════════════════════════════════════════════════════
这个脚本是 `protect.sh` 里「`--dex2c` 未提供规则 → 自动抽主类」那条
路的实现，被调 3 次。而它**从没被任何测试跑过** —— 于是：

    cf7dc2a（2026-12-13 消除 11 份 bootstrap）删了 `_load_by_path_bootstrap`
    但第 38 行的 `_LL = _load_by_path_bootstrap(...)` 没跟着改
    → NameError: name '_load_by_path_bootstrap' is not defined
    → **整个脚本跑不起来**，没人知道

`py_compile` 查不出（语法是对的）；`grep` 也查不出；静态扫描
（`test-no-undefined-name.py`）能查出，但那是 12-15 才有的。

所以本测试做两件事：
  ① **真跑一次**脚本（能跑 = 没有 NameError / ImportError 这类整脚本崩）
  ② 输出与 `scripts/lib/manifest.py` 的 launchers 对拍（防两份实现漂移）

夹具用 `scripts/样本.apk`（git 跟踪，内含二进制 AndroidManifest.xml）。

用法：python3 scripts/filter/tests/test-make-filter.py
退出码 0 = 全过
"""
import os
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
SCRIPT = os.path.join(ROOT, 'scripts', 'filter', 'make-filter-from-apk.py')
SAMPLE = os.path.join(ROOT, 'scripts', '样本.apk')
sys.path.insert(0, ROOT)

_pass = _fail = 0


def ok(msg, detail=''):
    global _pass
    _pass += 1
    print(f'  ✅ {msg}' + (f'  （{detail}）' if detail else ''))



def bad(msg, detail=''):
    global _fail
    _fail += 1
    print(f'  ❌ {msg}' + (f'  ← {detail}' if detail else ''))


def check(desc, cond, detail=''):
    (ok if cond else bad)(desc, detail)


def main():
    print('=== make-filter-from-apk.py 回归 ===')

    if not os.path.isfile(SAMPLE):
        bad('缺夹具 scripts/样本.apk（git 跟踪）')
        print(f'\n通过 {_pass}，失败 {_fail}')
        return 1

    work = tempfile.mkdtemp(prefix='mkf-')
    out = os.path.join(work, 'filter.txt')
    cls = os.path.join(work, 'classes.txt')

    # ── T1 脚本必须真的能跑起来 ────────────────────────────────────
    r = subprocess.run(['python3', SCRIPT, SAMPLE, out, '--classes', cls],
                       capture_output=True, text=True, timeout=300, cwd=ROOT)
    combined = (r.stdout or '') + (r.stderr or '')
    check('T1 脚本可运行（rc=0）', r.returncode == 0,
          f'rc={r.returncode} :: {combined.strip()[:300]}')
    if r.returncode != 0:
        print(f'\n通过 {_pass}，失败 {_fail}')
        return 1

    # ── T2 产物非空且格式对 ────────────────────────────────────────
    check('T2 生成了 filter 文件', os.path.isfile(out))
    lines = [ln.strip() for ln in open(out, encoding='utf-8')] if os.path.isfile(out) else []
    lines = [ln for ln in lines if ln and not ln.startswith('#')]
    check('T2a 第一行是 !<clinit|init>（排除构造器）',
          lines[:1] == ['!<clinit|init>'], f'实际首行 {lines[:1]}')
    body = [ln for ln in lines if ln.startswith('L')]
    check('T2b 至少有一条类规则', len(body) >= 1, f'实际 {body}')
    check('T2c 类规则是 dcc 斜杠格式（Lxx/yy;.*）',
          all(ln.startswith('L') and ln.endswith(';.*') for ln in body),
          f'实际 {body}')

    # ── T3 与 scripts/lib/manifest.py 对拍 ─────────────────────────
    # 两份实现（本脚本内嵌一份 _resolve_launchers，lib 一份 parse_text）
    # 必须给出同样的 launcher —— 历史上它们漂过（alias / 自闭合），
    # 那次对拍只覆盖了 inject-loadlib 与 axml_edit，本脚本**没在比对名单里**
    # （因为它跑不起来 → 根本没法跑对比）。
    from scripts.lib import manifest as M
    mdir = os.path.join(work, 'man')
    os.makedirs(mdir, exist_ok=True)
    with zipfile.ZipFile(SAMPLE) as z:
        open(os.path.join(mdir, 'AndroidManifest.xml'), 'wb').write(
            z.read('AndroidManifest.xml'))
    # 两边归一化到「斜杠类名」再比 —— manifest.py 给描述符 `Lcom/x/K;`，
    # 本脚本产物是 dcc 规则 `Lcom/x/K;.*`。
    info = M.parse(mdir)
    exp = sorted(d.lstrip('L').rstrip(';') for d in info['launchers'])
    got = sorted(ln.split(';', 1)[0].lstrip('L') for ln in body)
    check('T3 launcher 与 manifest.py 一致', got == exp,
          f'本脚本 {got} vs lib {exp}')
    check('T3b 解析到至少一个 launcher', len(got) >= 1, f'实际 {got}')

    # ── T4 --classes 产物供 activity* 展开 ─────────────────────────
    check('T4 生成了 --classes 文件', os.path.isfile(cls))
    if os.path.isfile(cls):
        ct = open(cls, encoding='utf-8').read()
        check('T4a classes 文件含包名全限定类名',
              '.' in ct and 'activity' in ct.lower(), ct[:120])

    # ── T5 失败策略 ────────────────────────────────────────────────
    # 传一个不含 manifest 的假 APK → --on-fail 决定行为
    fake = os.path.join(work, 'fake.apk')
    with zipfile.ZipFile(fake, 'w') as z:
        z.writestr('placeholder.txt', 'x')
    r1 = subprocess.run(['python3', SCRIPT, fake, os.path.join(work, 'f1.txt'),
                         '--on-fail', 'skip'],
                        capture_output=True, text=True, timeout=300, cwd=ROOT)
    r2 = subprocess.run(['python3', SCRIPT, fake, os.path.join(work, 'f2.txt'),
                         '--on-fail', 'error'],
                        capture_output=True, text=True, timeout=300, cwd=ROOT)
    check('T5 --on-fail skip：不炸（rc=0 或优雅报错）', r1.returncode == 0,
          f'rc={r1.returncode} :: {(r1.stdout + r1.stderr).strip()[:200]}')
    check('T5b --on-fail error：非 0（不静默通过）', r2.returncode != 0,
          f'rc={r2.returncode}')

    # ── T6 APK 不存在 → 明确退出码 1 ───────────────────────────────
    r3 = subprocess.run(['python3', SCRIPT, os.path.join(work, 'nope.apk'),
                         os.path.join(work, 'f3.txt')],
                        capture_output=True, text=True, timeout=300, cwd=ROOT)
    check('T6 APK 不存在 → rc=1（不是 traceback）', r3.returncode == 1,
          f'rc={r3.returncode} :: {(r3.stdout + r3.stderr).strip()[:200]}')

    print(f'\n通过 {_pass}，失败 {_fail}')
    return 0 if _fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
