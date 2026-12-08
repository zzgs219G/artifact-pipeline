#!/usr/bin/env python3
"""test-toolkit-version.py — tools/ 下的分发包版本与登记表必须一致

## 为什么需要

2026-11-13 实测发现：`tools/工具包版本.md` 里 `nox.zip` 登记的是
`v0.9.12-obf`，而 `tools/nox.zip` 里 `VERSION` 实际是 `v0.9.37-plain`
—— **落后 25 个版本**。

这类"版本表与实物不符"没有任何现有机制能拦住：
`test-docs-paths.py` 只验证路径存在，验证不了版本号。

而不一致的后果是实打实的：读文档的人（或 AI）会以为用的是老版本，
据此推出完全错误的结论。本项目已因此误判过多次。

## 检查什么

对每个 zip 形态的工具包：
  ① 包内 `VERSION` 文件能读到
  ② 登记表里该行包含这个版本号
  ③ 若登记表写了 sha256，实际 sha256 必须一致

## 用法

    python3 scripts/actions/tests/test-toolkit-version.py
"""
import hashlib
import os
import pathlib
import re
import subprocess
import sys
import io
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[3]
TOOLS = ROOT / 'tools'
MANIFEST = TOOLS / '工具包版本.md'

# zip 包 → 包内标识文件路径
# ⚠️ dpt-shell 没有 VERSION 文件，它的版本靠 build-key 识别
#    （登记表里写作 `Dpt-Build-Key` = xxx）。
ZIPS = {
    'nox.zip': 'nox/VERSION',
    'dex2c.zip': 'Dex2C/VERSION',
    # ⚠️ 2026-12-08 修：原来这里写的是 'executable/shell-files/build-key'，
    #    那是【每次构建随机生成】的 16 位 hex（build.gradle 用 SecureRandom），
    #    不是版本号。后果：
    #      · 每次换 dpt 包 build-key 必然变 → 断言必然红 → 挡住构建
    #      · 而它想验的「登记版本 vs 包内版本」根本没验到（比的是随机值）
    #    改用 dpt.jar 的 MANIFEST 里的 Implementation-Version（= appVersionName），
    #    那才是真正的版本标识。读取方式：jar 里 META-INF/MANIFEST.MF 的续行。
    'dpt-shell.zip': 'executable/dpt.jar!MANIFEST:Implementation-Version',
}

pass_n = fail_n = skip_n = 0


def _read_jar_manifest_version(zouter, spec):
    """从 zip 里的 jar 读 MANIFEST.MF 的某个属性。

    spec 形如 'executable/dpt.jar!MANIFEST:Implementation-Version'。
    为什么需要：dpt 没有 VERSION 文件，版本号只在 jar 的 MANIFEST 里。

    ⚠️ MANIFEST 的续行规则：以单个空格开头的是上一行的延续
    （72 字节换行），不处理会把长值截断 —— 版本号很短，但别留这个坑。
    """
    jar_path, key = spec.split('!MANIFEST:')
    try:
        raw = zouter.read(jar_path)
    except KeyError:
        return None
    with zipfile.ZipFile(io.BytesIO(raw)) as zj:
        try:
            text = zj.read('META-INF/MANIFEST.MF').decode('utf-8', 'replace')
        except KeyError:
            return None
    # 合并续行
    lines, buf = [], ''
    for line in text.splitlines():
        if line.startswith(' ') and buf:
            buf += line[1:]
        else:
            if buf:
                lines.append(buf)
            buf = line
    if buf:
        lines.append(buf)
    for line in lines:
        if line.startswith(key + ':'):
            return line.split(':', 1)[1].strip()
    return None


def check(name, ok, detail=''):
    global pass_n, fail_n
    if ok:
        print('  ✅ %s' % name)
        pass_n += 1
    else:
        print('  ❌ %s' % name)
        if detail:
            print('     %s' % detail)
        fail_n += 1


def skip(name):
    global skip_n
    print('  ⏭ %s' % name)
    skip_n += 1


def main():
    if not MANIFEST.is_file():
        print('❌ 找不到 %s' % MANIFEST)
        return 1
    text = MANIFEST.read_text(encoding='utf-8', errors='replace')

    for zname, vpath in ZIPS.items():
        zp = TOOLS / zname
        print('\n[%s]' % zname)
        if not zp.is_file():
            skip('%s 不存在（该模块未启用）' % zname)
            continue

        # ① 读包内版本
        try:
            with zipfile.ZipFile(zp) as z:
                if '!MANIFEST:' in vpath:
                    actual = _read_jar_manifest_version(z, vpath)
                    if actual is None:
                        skip('%s 的 MANIFEST 里没有 %s'
                             % (zname, vpath.split('!MANIFEST:')[1]))
                        continue
                else:
                    actual = z.read(vpath).decode('utf-8', 'replace').strip()
        except (KeyError, zipfile.BadZipFile, OSError) as e:
            skip('%s 无 %s（%s）' % (zname, vpath, type(e).__name__))
            continue

        # ② 登记表里该行必须包含这个版本
        row = None
        for line in text.split('\n'):
            if line.startswith('| `%s`' % zname):
                row = line
                break
        if row is None:
            check('%s 在登记表里有对应行' % zname, False,
                  '工具包版本.md 里找不到 `| `%s` |` 开头的行' % zname)
            continue

        check('%s 登记版本包含包内实际版本 %s' % (zname, actual),
              actual in row,
              '登记行里没有 "%s" —— 换版后忘了更新工具包版本.md' % actual)

        # ③ 写了 sha256 的话要对拍
        m = re.search(r'sha256\s*`([0-9a-f]{64})`', row)
        if m:
            want = m.group(1)
            got = hashlib.sha256(zp.read_bytes()).hexdigest()
            check('%s sha256 与登记一致' % zname, want == got,
                  '登记=%s\n     实际=%s' % (want, got))
        else:
            skip('%s 登记行未写 sha256（无法校验内容）' % zname)

        # ④ nox.zip：构建来源必须可追溯（2026-12-07）
        #
        # 为什么放在这里而不是 release-nox.sh：那个脚本靠人/AI 记得跑，
        # 而 CI 是【自动执行】的 —— 只有落在 CI 的断言才真正"不会忘"。
        # 本项目已多次因"靠人记得"而漏（AGENTS：只有回归测试能防）。
        #
        # 三条判据（缺一即红，但历史包允许 skip）：
        #   ① BUILD_INFO 必须存在
        #   ② 其中的 version 必须等于包内 VERSION
        #   ③ commit 必须能被 nox 仓库的对应 tag 找到（若 nox 源码在）
        if zname == 'nox.zip':
            try:
                with zipfile.ZipFile(zp) as z:
                    binfo = z.read('nox/BUILD_INFO').decode('utf-8', 'replace')
            except (KeyError, zipfile.BadZipFile, OSError):
                check('%s 含 BUILD_INFO（构建来源可追溯）' % zname, False,
                      '包内缺 nox/BUILD_INFO —— 换包用的是旧版打包脚本？\n'
                      '     没有它就无法回答"这个 zip 是哪个 commit 打的"')
                binfo = None
            if binfo is not None:
                bver = ''
                bsha = ''
                for line in binfo.split('\n'):
                    if line.startswith('version: '):
                        bver = line[len('version: '):].strip()
                    elif line.startswith('commit_short: '):
                        bsha = line[len('commit_short: '):].strip()
                check('%s BUILD_INFO 的 version 与 VERSION 一致' % zname,
                      bver == actual,
                      'BUILD_INFO=%r VERSION=%r（打包脚本写错了？）'
                      % (bver, actual))
                dirty = 'dirty' in bsha
                check('%s 打包时工作区干净（非 dirty）' % zname,
                      not dirty,
                      'BUILD_INFO 标记 %r —— 这个包混入了未提交改动，'
                      '不可作为发版依据' % bsha)
                # ③ 与 nox 仓库的 tag 对拍（只在有源码时做）
                nox_src = os.path.join(ROOT, '..', 'nox', '.git')
                if os.path.isdir(nox_src):
                    try:
                        tagsha = subprocess.run(
                            ['git', '-C', os.path.join(ROOT, '..', 'nox'),
                             'rev-parse', '--short', '%s^{commit}' % actual],
                            capture_output=True, text=True).stdout.strip()
                    except OSError:
                        tagsha = ''
                    if not tagsha:
                        # CI 里 setup-toolchain 用 fetch-depth:1 检出 nox，
                        # **不带 tag** —— 于是本项会误红。这里补一次定向 fetch
                        # （只拉那一个 tag，不整体改 fetch-depth，避免检出变慢）。
                        nox_dir = os.path.join(ROOT, '..', 'nox')
                        subprocess.run(
                            ['git', '-C', nox_dir, 'fetch', '--depth=1',
                             'origin', 'tag', actual],
                            capture_output=True, text=True)
                        tagsha = subprocess.run(
                            ['git', '-C', nox_dir, 'rev-parse', '--short',
                             '%s^{commit}' % actual],
                            capture_output=True, text=True).stdout.strip()
                    if not tagsha:
                        check('%s 对应 tag 存在于 nox 仓库' % zname, False,
                              'nox 仓库里没有 tag %r —— 这版包没有代码快照，'
                              '补打: git -C ../nox tag -a %s -m ... %s'
                              % (actual, actual, bsha))
                    else:
                        check('%s tag %s 与包内 commit 一致' % (zname, actual),
                              tagsha == bsha.split(' ')[0],
                              'tag=%s 包内=%s（打包后仓库又变了？）'
                              % (tagsha, bsha))
                else:
                    skip('%s 无法核对 tag（../nox 不存在）' % zname)

    # 末行的"作者:当前"汇总也必须包含各包【版本号】
    #
    # ⚠️ 这里只校验有 VERSION 文件的包。dpt-shell 用 build-key 标识，
    #    汇总行写的是它的 tag（1.6.1-strkey）而不是 build-key —— 两种
    #    标识不该混用，强求一致会造出恒假的断言。
    print('\n[汇总行]')
    tail = [l for l in text.split('\n') if l.startswith('作者:当前')]
    if not tail:
        skip('无"作者:当前"汇总行')
    else:
        line = tail[0]
        ok = True
        detail = []
        for zname, vpath in ZIPS.items():
            if not vpath.endswith('/VERSION'):
                continue          # 非 VERSION 标识的包不参与本项
            zp = TOOLS / zname
            if not zp.is_file():
                continue
            try:
                with zipfile.ZipFile(zp) as z:
                    v = z.read(vpath).decode('utf-8', 'replace').strip()
            except Exception:
                continue
            if v not in line:
                ok = False
                detail.append('%s 实际 %s，汇总行里没有' % (zname, v))
        check('汇总行包含所有分发包的实际版本', ok, '\n     '.join(detail))

    print('\n通过 %d，失败 %d，跳过 %d' % (pass_n, fail_n, skip_n))
    return 0 if fail_n == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
