#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_inject_reflect_load.py — inject-reflect-load.py 的回归测试（纯 stdlib）

为什么要有：这个注入器踩过的坑全是**静默失败**，真机上只表现为"删掉第①层
后不崩"，而那个现象有多种解释（nc 没加载 / 反射没执行 / 异常被吞）。

覆盖本轮所有教训：
  · 密文正确性（手算错过两次，现在由 build-guard.sh 编译期自检兜住，
    这里再断言一遍产物里的密文能还原）
  · 每一个 return-void 都插（Compose 的 onCreate 有多条返回路径，
    只插最后一个 → 走提前返回时空路径永不执行）
  · Application + Activity 双覆盖（Application 更早）
  · 幂等
  · 注入语句必须传 Context（p0）—— LoaderInit.load(Context) 靠它取
    nativeLibraryDir，传空寄存器列表会 VerifyError

用法：python3 scripts/inject/tests/test_inject_reflect_load.py
退出码 0 = 全过
"""
import importlib.util
import os
import re
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # 仓库根
TARGET = os.path.join(ROOT, 'scripts', 'inject', 'inject-reflect-load.py')

_spec = importlib.util.spec_from_file_location('inject_reflect_load', TARGET)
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
        print(f'  ❌ {desc}' + (f'  ({detail})' if detail else ''))


ONCREATE_ACT = '''.class public Lcom/t/MainActivity;
.super Landroid/app/Activity;

.method public onCreate(Landroid/os/Bundle;)V
    .locals 2
    if-eqz v0, :cond_3
    return-void
    :cond_3
    invoke-virtual {v0, v1}, Ll/x;->setContent(Ll/y;)V
    return-void
.end method
'''

ONCREATE_APP = '''.class public Lcom/t/App;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 1
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    return-void
.end method
'''

print('═══ 1. Activity.onCreate：每个 return 前都插 ═══')
out, st = M._inject_into_method(ONCREATE_ACT, 'onCreate', M._ONCREATE_ACT_PROTO, M.DESC)
check('状态为 appended x2（两条返回路径）', st == 'appended x2', st)
check('插入 2 处', out.count(f'{M.DESC}->load({M.SIG})V') == 2,
      str(out.count(f'{M.DESC}->load({M.SIG})V')))
# 每处都紧邻 return-void
pairs = re.findall(r'invoke-static \{p0\}, ' + re.escape(M.DESC)
                   + r'->load\(Landroid/content/Context;\)V\n[ \t]*return-void', out)
check('两处都紧挨 return-void', len(pairs) == 2, str(len(pairs)))

print('\n═══ 2. Application.onCreate()V（无参） ═══')
out2, st2 = M._inject_into_method(ONCREATE_APP, 'onCreate', M._ONCREATE_APP_PROTO, M.DESC)
check('状态为 appended x1', st2 == 'appended x1', st2)
check('插入 1 处', out2.count(f'{M.DESC}->load({M.SIG})V') == 1)

print('\n═══ 3. 注入语句必须传 Context（p0）═══')
check('用 {p0} 而不是 {}',
      'invoke-static {p0}' in out and 'invoke-static {}' not in out)
check('签名是 (Landroid/content/Context;)V',
      f'load({M.SIG})V' in out)

print('\n═══ 4. 幂等 ═══')
out3, st3 = M._inject_into_method(out, 'onCreate', M._ONCREATE_ACT_PROTO, M.DESC)
check('再插一次 → already', st3 == 'already', st3)
check('内容不变', out3 == out)

print('\n═══ 5. 边界：没有 return-void 的方法 ═══')
NO_RET = '''.class public Lcom/t/X;
.super Ljava/lang/Object;

.method public foo()V
    .locals 0
.end method
'''
_, st4 = M._inject_into_method(NO_RET, 'foo', '()V', M.DESC)
check('没有 return-void → no-return（不硬插）', st4 == 'no-return', st4)

print('\n═══ 6. 边界：方法不存在 ═══')
_, st5 = M._inject_into_method(ONCREATE_ACT, 'onCreate', M._ONCREATE_APP_PROTO, M.DESC)
check('找不到方法 → no-method', st5 == 'no-method', st5)

print('\n═══ 7. 类名中性（不能带 nc）═══')
check('DESC 里不含 "nc"', 'nc' not in M.DESC.lower(), M.DESC)
check('DESC = Lcom/android/support/loader/LoaderInit;',
      M.DESC == 'Lcom/android/support/loader/LoaderInit;', M.DESC)

print('\n═══ 8. 生成的 smali 里不能有明文 ═══')
stub = M.STUB_SMALI
check('LoaderInit.smali 存在（build-guard.sh 生成过）', os.path.isfile(stub), stub)
if os.path.isfile(stub):
    with open(stub, encoding='utf-8') as fp:
        sm = fp.read()
    for plain in ('"nc"', 'loadLibrary', 'java.lang.System'):
        check(f'smali 无明文 {plain}', plain not in sm)
    # 密文数组在，且能还原
    blocks = re.findall(r'\.array-data 1\n(.*?)\.end array-data', sm, re.S)
    check('有 3 个密文数组', len(blocks) == 3, str(len(blocks)))
    if len(blocks) == 3:
        want = ['java.lang.System', 'load', '/libnc.so']
        for i, blk in enumerate(blocks):
            nums = [int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]{1,2})t', blk)]
            got = ''.join(chr(b ^ 0x5A) for b in nums)
            check(f'密文[{i}] 还原 = {want[i]!r}', got == want[i], f'解出 {got!r}')

print('\n═══ 9. 端到端：解包目录注入 ═══')
with tempfile.TemporaryDirectory() as td:
    # 造最小解包目录：manifest + 两个 smali 类
    os.makedirs(os.path.join(td, 'smali', 'com', 't'))
    with open(os.path.join(td, 'AndroidManifest.xml'), 'w', encoding='utf-8') as fp:
        fp.write('''<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.t">
    <application android:name=".App">
        <activity android:name=".MainActivity">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
    </application>
</manifest>''')
    for name, src in (('App.smali', ONCREATE_APP), ('MainActivity.smali', ONCREATE_ACT)):
        with open(os.path.join(td, 'smali', 'com', 't', name), 'w', encoding='utf-8') as fp:
            fp.write(src)

    result, ok = M.do_inject(td)
    check('注入成功', ok, str(result))
    keys = ' '.join(result.keys())
    check('覆盖了 Application', 'App' in keys, keys)
    check('覆盖了 Activity', 'MainActivity' in keys, keys)
    # 落点在某个 smali*/ 目录下，路径形如 smali/com/.../LoaderInit.smali
    found = None
    for root, _, files in os.walk(td):
        if os.path.basename(M.CLASS_FILE) in files:
            found = os.path.join(root, os.path.basename(M.CLASS_FILE))
            break
    check('LoaderInit.smali 已落盘', found is not None,
          f'找不到 {os.path.basename(M.CLASS_FILE)}')

    # 幂等
    result2, ok2 = M.do_inject(td)
    check('幂等：全部 already',
          all('already' in str(v) for k, v in result2.items()
              if k != 'class_installed'), str(result2))

print(f'\n{"─" * 50}\n通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
