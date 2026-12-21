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

print('\n═══ 5b. axml_to_text 公开 API + STRING 取 rawValue（2026-12-21 修 bug）═══')
check('axml_to_text 是公开 API', hasattr(M, 'axml_to_text'))

if os.path.isfile(apk):
    raw = zipfile.ZipFile(apk).read('AndroidManifest.xml')
    t = M.axml_to_text(raw)
    check('axml_to_text(样本) 非空', bool(t))
    check('axml_to_text 里 package 正确',
          'package="com.xixin.box"' in (t or ''), (t or '')[:120])

    # ⚠️ 2026-12-21 修的真 bug：STRING 类型的值在 **rawValue**（rw）里，不是 data。
    #    真实 aapt 产物 rw == dt（所以一直没暴露）；但 `mk_manifest.py` 手工
    #    编的夹具只有 rw 填对 → 读 dt 会得到 pool[0]（"manifest"）→
    #    javacheck 找不到 LAUNCHER（实测：`package="manifest" launchers=[]`）。
    #    用那份夹具做判据（它 rw != dt）。
    mk = os.path.join(ROOT, 'scripts', 'guard', 'javalink', 'tests', 'mk_manifest.py')
    if os.path.isfile(mk):
        import subprocess, tempfile
        with tempfile.TemporaryDirectory() as td:
            fx = os.path.join(td, 'AndroidManifest.xml')
            rc = subprocess.run(['python3', mk, fx], capture_output=True).returncode
            if rc == 0:
                fxr = open(fx, 'rb').read()
                t2 = M.axml_to_text(fxr)
                check('夹具（rw != dt）：package 取自 rawValue',
                      'package="com.test.jc"' in (t2 or ''), (t2 or '')[:120])
                check('夹具：不得出现 package="manifest"（读 dt 的症状）',
                      'package="manifest"' not in (t2 or ''))
                check('夹具：android:name 是 com.test.jc.App',
                      'com.test.jc.App' in (t2 or ''), (t2 or '')[:160])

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

print('\n═══ 8. ★ activity-alias（换图标机制）+ 自闭合 activity 顺序 bug ═══')
# ⚠️ 2026-12-15 修了两个 bug，这节是它们的回归锚点：
#  ① `_ACTIVITY_RE` 的 `\b` 也匹配 `<activity-alias`（`-` 不是 word 字符）
#     → alias 被当 activity，且拿 alias 自己的名字（它在 dex 里【不存在】）
#     → 48 样本里 20 个 launchers 与 inject-loadlib 不一致，5 个指向不存在的类
#  ② `<activity\b[^>]*>` 的 `[^>]*` 吃进 `/` → 第一个分支能匹配自闭合
#     `<activity .../>` → `.*?` 吞到【下一个】`</activity>`
#     （Nivii动漫 实测吞 2841 字符，launcher 变 CommunityHubActivity）
_ALIAS_XML = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.app">
  <application>
    <activity android:name=".FirstActivity" android:enabled="false">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <activity-alias android:name=".AliasIcon1" android:targetActivity=".FirstActivity"
                    android:enabled="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity-alias>
  </application>
</manifest>"""
ra = M.parse_text(_ALIAS_XML)
check('★ alias 的 launcher 是 targetActivity（不是 alias 自己的名字）',
      ra.launchers == ['Lcom/demo/app/FirstActivity;'], str(ra.launchers))
check('★ alias 不进 activities（它不是 activity）',
      'Lcom/demo/app/AliasIcon1;' not in ra.activities, str(ra.activities))

# 自闭合 activity 不能吞掉后面的元素
_SELFCLOSE_XML = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.app">
  <application>
    <activity android:name=".SelfClosed" android:exported="false"/>
    <activity android:name=".RealLauncher">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
  </application>
</manifest>"""
rs = M.parse_text(_SELFCLOSE_XML)
check('★ 自闭合 activity 后，launcher 是 RealLauncher（不是 SelfClosed）',
      rs.launchers == ['Lcom/demo/app/RealLauncher;'], str(rs.launchers))
check('★ 自闭合 activity 也进 activities（不吞后面）',
      'Lcom/demo/app/SelfClosed;' in rs.activities, str(rs.activities))

# 重复去重（activity 与 alias 指向同一个 targetActivity）
_DUP_XML = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.app">
  <application>
    <activity android:name=".Main">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <activity-alias android:name=".Alias" android:targetActivity=".Main">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity-alias>
  </application>
</manifest>"""
rd = M.parse_text(_DUP_XML)
check('★ activity 与 alias 同指一个类 → launchers 去重（只有 1 个）',
      rd.launchers == ['Lcom/demo/app/Main;'], str(rd.launchers))

print('\n' + '─' * 50)
print(f'通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
