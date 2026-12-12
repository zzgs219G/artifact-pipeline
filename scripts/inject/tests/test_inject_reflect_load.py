#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_inject_reflect_load.py — inject-reflect-load.py 的回归测试（纯 stdlib）

为什么要有：这个注入器踩过的坑全是**静默失败**，真机上只表现为"删掉第①层
后不崩"，而那个现象有多种解释（nc 没加载 / 第③层没执行 / 异常被吞）。

⚠️ 文件名里的 "reflect" 是历史遗留 —— 2026-12-12 起第③层改成【直接调用】
   System.load（反射会走 APEX namespace → JNI_ERR → 崩）。名字不改是为了
   不动 CI 与 workflow；下面凡是写「反射」的地方都是当时的历史背景。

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
check('状态含 appended x2（两条返回路径）', st.startswith('appended x2'), st)
check('插入 2 处', out.count(f'{M.DESC}->load({M.SIG})V') == 2,
      str(out.count(f'{M.DESC}->load({M.SIG})V')))
# ⚠️ 2026-12-11 起不再用 {p0}：改用「方法开头存 this 到新局部寄存器」。
#    真机 VerifyError 事故：p0 在方法末尾可能已被覆盖成别的类型
#    （简盒 xiApplication.onCreate 末尾 p0 = AppLogger），
#    直接传 p0 → verifier 报 "v6 has type AppLogger but expected Context"。
m = re.search(r'^[ \t]*move-object (v\d+), p0[ \t]*$', out, re.M)
check('方法开头有 move-object vN, p0（存 this）', m is not None, out[:200])
new_reg = m.group(1) if m else 'v?'
check('插入的调用用该寄存器而非 p0',
      f'invoke-static {{{new_reg}}}, {M.DESC}->load({M.SIG})V' in out,
      f'期望 {{{new_reg}}}')
# 每处都紧邻 return-void
pairs = re.findall(r'invoke-static \{' + re.escape(new_reg) + r'\}, '
                   + re.escape(M.DESC)
                   + r'->load\(Landroid/content/Context;\)V\n[ \t]*return-void', out)
check('两处都紧挨 return-void', len(pairs) == 2, str(len(pairs)))

print('\n═══ 2. Application.onCreate()V（无参） ═══')
out2, st2 = M._inject_into_method(ONCREATE_APP, 'onCreate', M._ONCREATE_APP_PROTO, M.DESC)
check('状态含 appended x1', st2.startswith('appended x1'), st2)
check('插入 1 处', out2.count(f'{M.DESC}->load({M.SIG})V') == 1)

print('\n═══ 3. 注入语句必须传 Context（局部寄存器，不是 p0）═══')
check('不传空寄存器列表', 'invoke-static {}' not in out)
check('签名是 (Landroid/content/Context;)V',
      f'load({M.SIG})V' in out)
check('用新分配的局部寄存器（不是 p0）',
      not re.search(r'invoke-static \{p0\}, ' + re.escape(M.DESC), out),
      '仍在用 p0 → 真机 VerifyError')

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
    #
    # ⚠️ 2026-12-11：从 3 个变成 5 个 —— 新增 isNativeReady() 需要两个
    #    密文常量（NcLink 类名 + lastJudge 方法名）。断言不写死个数，
    #    改为「每个数组都能正确还原 + 关键明文必须存在于还原结果里」，
    #    这样以后再加常量不用同步改这里（但漏加密文仍会被下面两条抓到）。
    blocks = re.findall(r'\.array-data 1\n(.*?)\.end array-data', sm, re.S)
    check('至少 5 个密文数组（3 加载 + 2 isNativeReady）', len(blocks) >= 5,
          str(len(blocks)))
    decoded = []
    for i, blk in enumerate(blocks):
        nums = [int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]{1,2})t', blk)]
        got = ''.join(chr(b ^ 0x5A) for b in nums)
        decoded.append(got)
    for want in ('java.lang.System', 'load', '/libnc.so',
                 'com.nc.link.NcLink', 'lastJudge'):
        check(f'密文里含 {want!r}', want in decoded, str(decoded))
    # ⚠️ 关键：这些明文字面量绝不能直接出现在 smali 里（否则 grep 就命中）
    for plain in ('com.nc.link.NcLink', 'lastJudge'):
        check(f'smali 无明文 {plain}', plain not in sm)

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

print('\n═══ 10. .registers 形态：新寄存器必须是局部，不能是 vN ═══')
# ⚠️ 这是 2026-12-11 真机 VerifyError 的核心。简盒 xiApplication.onCreate：
#       .registers 7, 无参 → p0 = v6
#       方法末尾 p0 被 sget-object 改成 AppLogger
#       旧实现插 `invoke-static {p0}, LoaderInit->load(Context)V`
#     → verifier: "[0x105] register v6 has type AppLogger but expected Context"
#       → 类加载失败 → 启动即崩
#
# 修法：方法开头 move-object vNEW, p0，return 前用 vNEW。
# ⚠️ vNEW 必须是【局部】寄存器：
#     .registers 7 + 1 = 8 时 p0 = v7，若取 v7 就等于取 p0（等于没修）。
#     正确值是 v6（= 原始 n - params = 7 - 1）。
REG_FORM = '''.class public Lcom/t/RegApp;
.super Landroid/app/Application;

.method public onCreate()V
    .registers 7

    invoke-super {p0}, Landroid/app/Application;->onCreate()V

    sget-object p0, Lcom/t/Logger;->INSTANCE:Lcom/t/Logger;

    invoke-virtual {p0}, Lcom/t/Logger;->init()V

    return-void
.end method
'''
out_r, st_r = M._inject_into_method(REG_FORM, 'onCreate', '()V', M.DESC)
check('.registers 形态注入成功', st_r.startswith('appended x1'), st_r)
check('.registers 7 → 8', '.registers 8' in out_r, out_r[:120])
mr = re.search(r'^[ \t]*move-object (v\d+), p0[ \t]*$', out_r, re.M)
check('有 move-object vN, p0', mr is not None)
if mr:
    got = mr.group(1)
    check('新寄存器是 v6（局部），不是 v7（=p0）', got == 'v6',
          f'got {got} —— 取 v7 等于取 p0，真机必 VerifyError')
    check('插入的调用用 v6 而非 p0',
          f'invoke-static {{v6}}, {M.DESC}->load({M.SIG})V' in out_r)
    check('原方法体里的 p0 引用未被改动',
          'sget-object p0, Lcom/t/Logger;->INSTANCE' in out_r)

print('\n═══ 11. .locals 形态：新寄存器就是 vN ═══')
LOC_FORM = '''.class public Lcom/t/LocApp;
.super Landroid/app/Application;

.method public onCreate()V
    .locals 2

    invoke-super {p0}, Landroid/app/Application;->onCreate()V

    sget-object p0, Lcom/t/Logger;->INSTANCE:Lcom/t/Logger;

    return-void
.end method
'''
out_l, st_l = M._inject_into_method(LOC_FORM, 'onCreate', '()V', M.DESC)
check('.locals 形态注入成功', st_l.startswith('appended x1'), st_l)
check('.locals 2 → 3', '.locals 3' in out_l)
ml = re.search(r'^[ \t]*move-object (v\d+), p0[ \t]*$', out_l, re.M)
check('.locals 形态新寄存器是 v2', ml is not None and ml.group(1) == 'v2',
      ml.group(1) if ml else 'none')

print('\n═══ 12. 带参数的 Activity：参数寄存器个数算对 ═══')
out_a, st_a = M._inject_into_method(ONCREATE_ACT, 'onCreate',
                                    M._ONCREATE_ACT_PROTO, M.DESC)
ma = re.search(r'^[ \t]*move-object (v\d+), p0[ \t]*$', out_a, re.M)
# ONCREATE_ACT 是 .locals 2 + 2 参数 → 新局部 v2
check('Activity 新寄存器 v2', ma is not None and ma.group(1) == 'v2',
      ma.group(1) if ma else 'none')

print('\n═══ 13. 幂等：第二次不改内容 ═══')
for name, src, proto in (('.registers', REG_FORM, '()V'),
                         ('.locals', LOC_FORM, '()V')):
    o1, _ = M._inject_into_method(src, 'onCreate', proto, M.DESC)
    o2, s2 = M._inject_into_method(o1, 'onCreate', proto, M.DESC)
    check(f'{name} 形态幂等', s2 == 'already' and o1 == o2, s2)

print(f'\n{"─" * 50}\n通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
