#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_manifest.py — manifest.py 的回归测试（纯 stdlib）

为什么要有（2026-12-13）：这是本轮抽出的**可复用模块**，目标是
「不绑定 androguard、不绑定 apktool、宿主测试也能跑」。设计约束三条：

  ① 零第三方依赖（AXML 解码由调用方注入，或走纯 stdlib 兜底）
  ② 输入形态收敛（文件路径 / bytes 两个入口）
  ③ 输出是纯数据，不含业务判断

★ 核心验证：**纯 stdlib 兜底解码 与 androguard 路径必须给出相同结果**。
  这是「可复用」的硬指标 —— 如果两者不一致，说明兜底只是半成品。

⚠️ 开发时踩的坑（必须被测试覆盖）：
   ① AXML 里 android 命名空间是**字符串池索引**，不还原成 `android:` 前缀
      → 输出裸 `name=` → parse_text 的正则匹配不到 → app_class/launchers 全丢
   ② 只输出开标签、不输出闭标签 → activity 正则要求成对结构 → activities 为空

用法：python3 scripts/lib/tests/test_manifest.py
退出码 0 = 全过
"""
import os
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, ROOT)

from scripts.lib import manifest as M

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc}' + (f'  ← {detail}' if detail else ''))


print('═══ 1. parse_text：基本形态 ═══')
TEXT = '''<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.demo.app">
  <application android:name=".App">
    <activity android:name=".MainActivity">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <activity android:name="com.demo.app.Second"/>
    <activity android:name=".Disabled" android:enabled="false"/>
  </application>
</manifest>'''
r = M.parse_text(TEXT)
check('package 正确', r.package == 'com.demo.app', r.package)
check('.App → 补全包名', r.app_class == 'Lcom/demo/app/App;', str(r.app_class))
check('launchers 只有 MainActivity',
      r.launchers == ['Lcom/demo/app/MainActivity;'], str(r.launchers))
check('activities 含 MainActivity 与 Second（不含 Disabled）',
      r.activities == ['Lcom/demo/app/MainActivity;', 'Lcom/demo/app/Second;'],
      str(r.activities))
check('app_enabled=True', r.app_enabled is True)

print('\n═══ 2. parse_text：边界形态 ═══')
r = M.parse_text('')
check('空文本 → 不抛，package 为空', r.package == '')
check('空文本 → launchers 为空列表', r.launchers == [])

# 自闭合 activity
r = M.parse_text('<manifest package="a.b"><application><activity android:name="X"/></application></manifest>')
check('自闭合 <activity/> 能识别', r.activities == ['La/b/X;'], str(r.activities))

# 裸类名（无点）→ 补包名
r = M.parse_text('<manifest package="a.b"><application android:name="App"/></manifest>')
check('裸类名 App → La/b/App;', r.app_class == 'La/b/App;', str(r.app_class))

# 全限定名（不含相对前缀）
r = M.parse_text('<manifest package="a.b"><application android:name="x.y.Z"/></manifest>')
check('全限定名 x.y.Z → Lx/y/Z;', r.app_class == 'Lx/y/Z;', str(r.app_class))

# 已是描述符形态 → 幂等
r = M.parse_text('<manifest package="a.b"><application android:name="Lx/y/Z;"/></manifest>')
check('描述符形态幂等', r.app_class == 'Lx/y/Z;', str(r.app_class))

print('\n═══ 3. _to_desc 的四种输入形态 ═══')
check('".App" + 包名', M._to_desc('.App', 'com.a') == 'Lcom/a/App;')
check('"App" + 包名', M._to_desc('App', 'com.a') == 'Lcom/a/App;')
check('"x.y.Z" 全限定', M._to_desc('x.y.Z', 'ignored') == 'Lx/y/Z;')
check('"Lx/y/Z;" 幂等', M._to_desc('Lx/y/Z;', '') == 'Lx/y/Z;')
check('空 → None', M._to_desc('', 'com.a') is None)

print('\n═══ 4. parse：manifest 不存在 → 不抛 ═══')
with tempfile.TemporaryDirectory() as td:
    r = M.parse(td)
    check('空目录 → package 为空', r.package == '')
    check('空目录 → launchers 空列表', r.launchers == [])
    check('read_manifest_bytes 返回 None', M.read_manifest_bytes(td) is None)

print('\n═══ 5. ★ 真实二进制 AXML：纯 stdlib 兜底 vs androguard 必须一致 ═══')
apk = os.path.join(ROOT, 'scripts', '样本.apk')
if os.path.isfile(apk):
    raw = zipfile.ZipFile(apk).read('AndroidManifest.xml')
    check('样本 manifest 是二进制 AXML', M.is_binary_axml(raw))

    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'AndroidManifest.xml'), 'wb') as f:
            f.write(raw)

        # 纯 stdlib 兜底
        r_std = M.parse(td)
        check('兜底：package 正确', r_std.package == 'com.xixin.box', r_std.package)
        check('兜底：app_class 正确',
              r_std.app_class == 'Lcom/xixin/box/xiApplication;', str(r_std.app_class))
        check('兜底：launchers 非空', len(r_std.launchers) > 0, str(r_std.launchers))
        check('兜底：activities 非空', len(r_std.activities) > 0,
              str(len(r_std.activities)))

        # androguard 路径（若可用）
        try:
            sys.path.insert(0, os.path.join(ROOT, 'tools', 'Dex2C'))
            from androguard.core.bytecodes.axml import AXMLPrinter

            def ag(b):
                return AXMLPrinter(b).get_xml().decode('utf-8', 'replace')

            r_ag = M.parse(td, axml_to_text=ag)
            check('★ 两条路径 package 一致', r_std.package == r_ag.package,
                  f'{r_std.package} vs {r_ag.package}')
            check('★ 两条路径 app_class 一致', r_std.app_class == r_ag.app_class,
                  f'{r_std.app_class} vs {r_ag.app_class}')
            check('★ 两条路径 launchers 一致',
                  sorted(r_std.launchers) == sorted(r_ag.launchers),
                  f'{r_std.launchers} vs {r_ag.launchers}')
            check('★ 两条路径 activities 一致',
                  sorted(r_std.activities) == sorted(r_ag.activities),
                  f'{len(r_std.activities)} vs {len(r_ag.activities)}')
        except ImportError:
            print('  ⏭️ 无 androguard，跳过对照（兜底路径已单独验证）')
else:
    print('  ⏭️ 缺 scripts/样本.apk')

print('\n═══ 6. axml_to_text 回调异常时回退到兜底 ═══')
if os.path.isfile(apk):
    raw = zipfile.ZipFile(apk).read('AndroidManifest.xml')
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, 'AndroidManifest.xml'), 'wb') as f:
            f.write(raw)

        def boom(_b):
            raise RuntimeError('模拟 androguard 不可用')

        r = M.parse(td, axml_to_text=boom)
        check('回调抛异常 → 回退兜底，仍能解析出 package',
              r.package == 'com.xixin.box', r.package)

print('\n═══ 7. 文本 XML 走 parse 也能工作 ═══')
with tempfile.TemporaryDirectory() as td:
    with open(os.path.join(td, 'AndroidManifest.xml'), 'w', encoding='utf-8') as f:
        f.write(TEXT)
    r = M.parse(td)
    check('文本 manifest 经 parse 解析正确',
          r.package == 'com.demo.app' and r.launchers == ['Lcom/demo/app/MainActivity;'],
          f'{r.package} {r.launchers}')

print('\n' + '─' * 50)
print(f'通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
