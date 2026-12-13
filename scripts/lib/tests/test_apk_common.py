#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_apk_common.py — apk-common.py 的回归测试（纯 stdlib）

为什么要有：这是**多个注入器共用的目录定位原语**。它错了的表现是
「注入成功但产物里找不到类」——构建绿、运行时 UnsatisfiedLinkError，
最难查的一类。

覆盖：
  · SMALI_DIR_RE 必须认 smali_classes10/17 这种**两位数编号**
    （历史上写成 `_classes\d?` 会漏掉 10 以后的全部目录）
  · iter_smali_dirs 的排序：smali 在最前，然后按数字升序
  · smali_dir_to_dex_name 与 apktool 的 ApkBuilder 逐字对齐
  · find_smali_file：多 dex 目录 / 不带分号的描述符 / 不存在返回 None
  · normalize_desc 不剥分号（曾用 [1:-1] 剥错导致永远找不到）
  · read_manifest_text：文本 XML 原样返回 / 二进制 AXML 走 printer

用法：python3 scripts/lib/tests/test_apk_common.py
退出码 0 = 全过
"""
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
TARGET = os.path.join(ROOT, 'scripts', 'lib', 'apk-common.py')

_spec = importlib.util.spec_from_file_location('apk_common', TARGET)
M = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(M)

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc}' + (f'  ← {detail}' if detail else ''))


print('═══ 1. SMALI_DIR_RE 必须认两位数编号 ═══')
for name in ('smali', 'smali_classes2', 'smali_classes9',
             'smali_classes10', 'smali_classes17', 'smali_classes100'):
    check(f'匹配 {name}', M.SMALI_DIR_RE.match(name) is not None)
for name in ('smali_classes', 'smali_classesX', 'smaliextra', 'smali_classes2x'):
    check(f'不匹配 {name}', M.SMALI_DIR_RE.match(name) is None)

print('\n═══ 2. iter_smali_dirs 排序 ═══')
with tempfile.TemporaryDirectory() as td:
    for d in ('smali_classes10', 'smali', 'smali_classes2', 'other'):
        os.makedirs(os.path.join(td, d), exist_ok=True)
    got = M.iter_smali_dirs(td)
    check('smali 排在最前', got[:1] == ['smali'], str(got))
    check('数字升序（2 在 10 前）', got[1:] == ['smali_classes2', 'smali_classes10'], str(got))
    check('不含非 smali 目录', 'other' not in got)

print('\n═══ 3. smali_dir_to_dex_name 与 apktool 对齐 ═══')
check("smali → classes.dex", M.smali_dir_to_dex_name('smali') == 'classes.dex')
check("smali_classes2 → classes2.dex",
      M.smali_dir_to_dex_name('smali_classes2') == 'classes2.dex')
check("smali_classes17 → classes17.dex",
      M.smali_dir_to_dex_name('smali_classes17') == 'classes17.dex')
try:
    M.smali_dir_to_dex_name('notsmali')
    check('非法输入抛 ValueError', False, '没抛')
except ValueError:
    check('非法输入抛 ValueError', True)

print('\n═══ 4. normalize_desc 不剥分号（历史 bug）═══')
check('有分号原样返回', M.normalize_desc('Lcom/a/B;') == 'Lcom/a/B;')
check('无分号自动补', M.normalize_desc('Lcom/a/B') == 'Lcom/a/B;')
check('无分号不会被剥成 com/a/',
      M.normalize_desc('Lcom/deep/D') == 'Lcom/deep/D;',
      repr(M.normalize_desc('Lcom/deep/D')))

print('\n═══ 5. find_smali_file 多 dex 目录 ═══')
with tempfile.TemporaryDirectory() as td:
    # 类放在 smali_classes10 里（两位数编号，最容易被漏）
    p10 = os.path.join(td, 'smali_classes10', 'com', 'deep')
    os.makedirs(p10, exist_ok=True)
    target = os.path.join(p10, 'D.smali')
    open(target, 'w').close()
    os.makedirs(os.path.join(td, 'smali', 'com', 'shallow'), exist_ok=True)
    open(os.path.join(td, 'smali', 'com', 'shallow', 'S.smali'), 'w').close()

    got = M.find_smali_file(td, 'Lcom/deep/D;')
    check('能在大编号目录里找到', got == target, str(got))
    got2 = M.find_smali_file(td, 'Lcom/deep/D')      # 不带分号
    check('不带分号也能找到', got2 == target, str(got2))
    check('找不到返回 None', M.find_smali_file(td, 'Lcom/no/Such;') is None)
    check('非法描述符返回 None', M.find_smali_file(td, 'com/deep/D') is None
          or M.find_smali_file(td, 'Xcom/deep/D;') is None)

print('\n═══ 6. read_manifest_text ═══')
with tempfile.TemporaryDirectory() as td:
    check('没有 manifest → None', M.read_manifest_text(td) is None)

    txt = '<manifest package="com.t"><application/></manifest>'
    with open(os.path.join(td, 'AndroidManifest.xml'), 'w', encoding='utf-8') as f:
        f.write(txt)
    got = M.read_manifest_text(td)
    check('文本 XML 原样返回', got == txt, repr(got))

with tempfile.TemporaryDirectory() as td:
    # 造一个最小的"二进制 AXML"头，用假 printer 验证分支走对了
    with open(os.path.join(td, 'AndroidManifest.xml'), 'wb') as f:
        f.write(b'\x03\x00\x08\x00' + b'\x00' * 60)
    called = {'n': 0}

    def fake_printer():
        called['n'] += 1

        class P:
            def __init__(self, raw):
                self.raw = raw

            def get_xml(self):
                return b'<manifest package="bin"/>'
        return P

    got = M.read_manifest_text(td, load_axml_printer=fake_printer)
    check('二进制 AXML 走了 printer', called['n'] == 1)
    check('解码成文本', got == '<manifest package="bin"/>', repr(got))

    def boom():
        raise RuntimeError('androguard 没装')
    check('printer 失败返回 None（不抛）', M.read_manifest_text(td, load_axml_printer=boom) is None)

print('\n═══ 7. 短/坏文件 ═══')
with tempfile.TemporaryDirectory() as td:
    with open(os.path.join(td, 'AndroidManifest.xml'), 'wb') as f:
        f.write(b'xx')
    check('不足 8 字节 → None', M.read_manifest_text(td) is None)
    check('空目录 iter_smali_dirs → []', M.iter_smali_dirs(os.path.join(td, 'nope')) == [])

print('\n═══ 8. ensure_dcc_dir（3 份副本合并，2026-12-13）═══')
import zipfile as _zf
with tempfile.TemporaryDirectory() as td:
    # 已经解压好的情况 → 直接返回，不去碰 zip
    ag = os.path.join(td, 'tools', 'Dex2C')
    os.makedirs(os.path.join(ag, 'androguard', 'core', 'bytecodes'), exist_ok=True)
    open(os.path.join(ag, 'androguard', 'core', 'bytecodes', 'apk.py'), 'w').close()
    got = M.ensure_dcc_dir(ag)
    check('已就绪 → 返回同一目录', got == os.path.abspath(ag), got)

with tempfile.TemporaryDirectory() as td:
    # 未解压 → 从 ../dex2c.zip 解出来（真解，验证幂等逻辑）
    ag = os.path.join(td, 'tools', 'Dex2C')
    os.makedirs(os.path.join(td, 'tools'), exist_ok=True)
    zpath = os.path.join(td, 'tools', 'dex2c.zip')
    with _zf.ZipFile(zpath, 'w') as z:
        z.writestr('Dex2C/androguard/core/bytecodes/apk.py', '# stub')
    got = M.ensure_dcc_dir(ag)
    check('未就绪 → 解压成功', os.path.isfile(
        os.path.join(got, 'androguard', 'core', 'bytecodes', 'apk.py')))
    # 再调一次：不应重复解压（幂等）
    mtime = os.path.getmtime(os.path.join(got, 'androguard', 'core', 'bytecodes', 'apk.py'))
    M.ensure_dcc_dir(ag)
    check('幂等：重复调用不覆盖', os.path.getmtime(
        os.path.join(got, 'androguard', 'core', 'bytecodes', 'apk.py')) == mtime)

with tempfile.TemporaryDirectory() as td:
    # zip 缺失 → 必须抛（不返回 None）
    ag = os.path.join(td, 'tools', 'Dex2C')
    try:
        M.ensure_dcc_dir(ag)
        check('缺 dex2c.zip 抛 FileNotFoundError', False, '没抛')
    except FileNotFoundError:
        check('缺 dex2c.zip 抛 FileNotFoundError', True)

print('\n' + '─' * 50)
print(f'通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
