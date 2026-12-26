#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_normdiff.py — normdiff.py 的回归测试（纯 stdlib，自带合成夹具）

验证：
  · 四项忽略各自真的生效（标签名 / 调试行 / .locals/.registers / nop）
  · 字符串字面量里的 `:xxx` / `#` 不被当标签或注释
  · 真实指令差异不被误吞（含寄存器操作数差异保留 —— 本工具不归一化寄存器号）
  · `--show-nop` 能关掉 nop 忽略
  · 目录模式能汇总多个 smali 文件、报告仅在一边的文件、退出码正常
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
ND_PATH = os.path.join(ROOT, 'scripts', 'anti-diff', 'tools', 'normdiff.py')

sys.path.insert(0, os.path.join(ROOT, 'scripts', 'anti-diff', 'tools'))
import normdiff  # noqa: E402

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc} {detail}')


def main():
    a = [
        '.locals 3',
        '    .line 10',
        '    const/4 v0, 0x0',
        '    nop',
        '    goto :goto_0',
        '    nop # comment',
        '  :goto_0',
        '    return-void',
    ]
    b = [
        '.registers 8',
        '    const/4 v0, 0x0',
        '    goto :L_other',
        ':L_other',
        '    .prologue',
        '    .end local v1, "x":I',
        '    return-void',
    ]
    check('T1 标签名/调试行/.locals/nop 差异归一化后相同',
          normdiff.norm_method(a) == normdiff.norm_method(b),
          str((normdiff.norm_method(a), normdiff.norm_method(b))))
    check('T2 --show-nop（ignore_nop=False）保留 nop',
          normdiff.norm_method(a, ignore_nop=False) != normdiff.norm_method(b, ignore_nop=False))

    c1 = ['.locals 1', '    const/4 v0, 0x0', '    return v0']
    c2 = ['.locals 1', '    const/4 v0, 0x1', '    return v0']
    check('T3 真实指令差异（字面量）不被吞',
          normdiff.norm_method(c1) != normdiff.norm_method(c2))

    r1 = ['.locals 2', '    const/4 v0, 0x0', '    return v0']
    r2 = ['.locals 2', '    const/4 v1, 0x0', '    return v1']
    check('T4 寄存器编号差异保留（本工具不归一化寄存器操作数）',
          normdiff.norm_method(r1) != normdiff.norm_method(r2))

    s1 = ['.locals 1', '    const-string v0, "a :Lfoo # bar"', '    return-void']
    s2 = ['.locals 1', '    const-string v0, "b :Lfoo # bar"', '    return-void']
    check('T5 字符串内 :xxx / # 不被当标签/注释',
          normdiff.norm_method(s1) != normdiff.norm_method(s2))

    # CLI 目录模式
    with tempfile.TemporaryDirectory() as td:
        da = os.path.join(td, 'a')
        db = os.path.join(td, 'b')
        os.makedirs(os.path.join(da, 'com', 'x'))
        os.makedirs(os.path.join(db, 'com', 'x'))
        f1 = os.path.join('com', 'x', 'A.smali')
        body_a = '.class public Lcom/x/A;\n.method public static m()V\n    .locals 1\n    const/4 v0, 0x0\n    return-void\n.end method\n'
        body_b = '.class public Lcom/x/A;\n.method public static m()V\n    .locals 1\n    const/4 v0, 0x0\n    nop\n    return-void\n.end method\n'
        body_b_diff = body_b.replace('0x0', '0x1')
        with open(os.path.join(da, f1), 'w') as f:
            f.write(body_a)
        with open(os.path.join(db, f1), 'w') as f:
            f.write(body_b)
        # 仅在 A 的文件
        only_a = os.path.join('com', 'x', 'OnlyA.smali')
        with open(os.path.join(da, only_a), 'w') as f:
            f.write('.class public Lcom/x/OnlyA;\n')

        r = subprocess.run(['python3', ND_PATH, da, db], capture_output=True, text=True)
        check('T6 目录模式退出码 0', r.returncode == 0, r.stderr[-200:])
        check('T7 目录模式只有 nop 差异 → 0 个方法有差异',
              '有指令差异的方法数: 0/1' in r.stdout, r.stdout[-300:])
        check('T8 目录模式报告仅在一边的文件',
              '仅在处理前: 1' in r.stdout, r.stdout)

        with open(os.path.join(db, f1), 'w') as f:
            f.write(body_b_diff)
        r2 = subprocess.run(['python3', ND_PATH, da, db], capture_output=True, text=True)
        check('T9 目录模式能抓出真实差异',
              '有指令差异的方法数: 1/1' in r2.stdout, r2.stdout[-300:])

        # 单文件兼容原有用法
        rf = subprocess.run(['python3', ND_PATH,
                             os.path.join(da, f1), os.path.join(db, f1)],
                            capture_output=True, text=True)
        check('T10 单文件兼容模式 rc=0 + 摘要行',
              rf.returncode == 0 and '有指令差异的方法数:' in rf.stdout, rf.stdout[-200:])

    print(f'\n通过 {_pass}，失败 {_fail}')
    return 0 if _fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
